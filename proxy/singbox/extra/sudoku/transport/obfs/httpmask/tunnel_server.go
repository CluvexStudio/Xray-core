package httpmask

import (
	"bufio"
	"bytes"
	crand "crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TunnelServerOptions struct {
	Mode                string
	PathRoot            string
	AuthKey             string
	AuthSkew            time.Duration
	PassThroughOnReject bool
	PullReadTimeout     time.Duration
	SessionTTL          time.Duration
	EarlyHandshake      *TunnelServerEarlyHandshake
}

type TunnelServer struct {
	mode                TunnelMode
	pathRoot            string
	passThroughOnReject bool
	auth                *tunnelAuth

	pullReadTimeout time.Duration
	sessionTTL      time.Duration
	earlyHandshake  *TunnelServerEarlyHandshake

	mu       sync.Mutex
	sessions map[string]*tunnelSession
}

const tunnelHeaderReadTimeout = 15 * time.Second

type tunnelSession struct {
	conn           net.Conn
	lastActive     time.Time
	uplinkClosed   bool
	downlinkClosed bool
	closed         chan struct{}
	closeOnce      sync.Once

	uploadMu        sync.Mutex
	nextUploadSeq   uint64
	pullMu          sync.Mutex
	pull            *sessionPullLease
	downlinkMu      sync.Mutex
	pendingDownlink []byte
}

type sessionPullLease struct {
	cancel   chan struct{}
	done     chan struct{}
	stopOnce sync.Once
	rawConn  net.Conn
}

func newSessionPullLease(rawConn net.Conn) *sessionPullLease {
	return &sessionPullLease{
		cancel:  make(chan struct{}),
		done:    make(chan struct{}),
		rawConn: rawConn,
	}
}

func (p *sessionPullLease) stop() {
	if p != nil {
		p.stopOnce.Do(func() {
			close(p.cancel)
			if p.rawConn != nil {
				_ = p.rawConn.Close()
			}
		})
	}
}

var errUploadSequenceGap = errors.New("upload sequence gap")

type sessionDirection uint8

const (
	sessionUplink sessionDirection = iota
	sessionDownlink
)

func NewTunnelServer(opts TunnelServerOptions) *TunnelServer {
	mode := normalizeTunnelMode(opts.Mode)
	pathRoot := normalizePathRoot(opts.PathRoot)
	auth := newTunnelAuth(opts.AuthKey, opts.AuthSkew)
	timeout := opts.PullReadTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ttl := opts.SessionTTL
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	return &TunnelServer{
		mode:                mode,
		pathRoot:            pathRoot,
		passThroughOnReject: opts.PassThroughOnReject,
		auth:                auth,
		pullReadTimeout:     timeout,
		sessionTTL:          ttl,
		earlyHandshake:      opts.EarlyHandshake,
		sessions:            make(map[string]*tunnelSession),
	}
}

func (s *TunnelServer) HandleConn(rawConn net.Conn) (HandleResult, net.Conn, error) {
	if rawConn == nil {
		return HandleDone, nil, errors.New("nil conn")
	}

	passThrough := func(prefix []byte) (HandleResult, net.Conn, error) {
		return HandlePassThrough, newPreBufferedConn(rawConn, prefix), nil
	}
	passThroughRejected := func(prefix []byte) (HandleResult, net.Conn, error) {
		return HandlePassThrough, newRejectedPreBufferedConn(rawConn, prefix), nil
	}
	rejectOr404 := func(prefix []byte) (HandleResult, net.Conn, error) {
		if s.passThroughOnReject {
			return passThroughRejected(prefix)
		}
		_ = writeSimpleHTTPResponse(rawConn, http.StatusNotFound, "not found")
		_ = rawConn.Close()
		return HandleDone, nil, nil
	}

	_ = rawConn.SetReadDeadline(time.Now().Add(tunnelHeaderReadTimeout))
	var first [4]byte
	n, err := io.ReadFull(rawConn, first[:])
	if err != nil {
		_ = rawConn.SetReadDeadline(time.Time{})
		if n > 0 {
			return passThrough(first[:n])
		}
		return HandleDone, nil, err
	}
	pc := newPreBufferedConn(rawConn, first[:])
	br := bufio.NewReader(pc)

	if !LooksLikeHTTPRequestStart(first[:]) {
		_ = rawConn.SetReadDeadline(time.Time{})
		return HandlePassThrough, pc, nil
	}

	req, headerBytes, buffered, err := readHTTPHeader(br)
	_ = rawConn.SetReadDeadline(time.Time{})
	if err != nil {
		return passThrough(buildInvalidHTTPReplayPrefix(first[:], headerBytes, buffered))
	}

	replayPrefix := buildHTTPReplayPrefix(headerBytes, buffered)

	tunnelHeader := TunnelMode(strings.ToLower(strings.TrimSpace(req.headers["x-sudoku-tunnel"])))
	if looksLikeWebSocketUpgrade(req.headers) {
		tunnelHeader = TunnelModeWS
	}
	if tunnelHeader == "" {
		return passThrough(replayPrefix)
	}

	if s.mode == TunnelModeLegacy {
		return rejectOr404(replayPrefix)
	}

	switch tunnelHeader {
	case TunnelModeStream:
		if s.mode != TunnelModeStream && s.mode != TunnelModeAuto {
			return rejectOr404(replayPrefix)
		}
		return s.handleStream(rawConn, req, headerBytes, buffered)
	case TunnelModePoll:
		if s.mode != TunnelModePoll && s.mode != TunnelModeAuto {
			return rejectOr404(replayPrefix)
		}
		return s.handlePoll(rawConn, req, headerBytes, buffered)
	case TunnelModeWS:
		if s.mode != TunnelModeWS && s.mode != TunnelModeAuto {
			return rejectOr404(replayPrefix)
		}
		return s.handleWS(rawConn, req, headerBytes, buffered)
	default:
		return rejectOr404(replayPrefix)
	}
}

func buildHTTPReplayPrefix(headerBytes, buffered []byte) []byte {
	out := make([]byte, 0, len(headerBytes)+len(buffered))
	out = append(out, headerBytes...)
	out = append(out, buffered...)
	return out
}

func buildInvalidHTTPReplayPrefix(first, headerBytes, buffered []byte) []byte {
	out := make([]byte, 0, len(first)+len(headerBytes)+len(buffered))
	if len(headerBytes) == 0 || !bytes.HasPrefix(headerBytes, first) {
		out = append(out, first...)
	}
	out = append(out, headerBytes...)
	out = append(out, buffered...)
	return out
}

type httpRequestHeader struct {
	method  string
	target  string
	proto   string
	headers map[string]string
}

func readHTTPHeader(r *bufio.Reader) (*httpRequestHeader, []byte, []byte, error) {
	const maxHeaderBytes = 32 * 1024

	var consumed bytes.Buffer
	readLine := func() ([]byte, error) {
		line, err := r.ReadSlice('\n')
		if len(line) > 0 {
			if consumed.Len()+len(line) > maxHeaderBytes {
				return line, fmt.Errorf("http header too large")
			}
			consumed.Write(line)
		}
		return line, err
	}

	line, err := readLine()
	if err != nil {
		return nil, consumed.Bytes(), readAllBuffered(r), err
	}
	lineStr := strings.TrimRight(string(line), "\r\n")
	parts := strings.SplitN(lineStr, " ", 3)
	if len(parts) != 3 {
		return nil, consumed.Bytes(), readAllBuffered(r), fmt.Errorf("invalid request line")
	}
	req := &httpRequestHeader{
		method:  parts[0],
		target:  parts[1],
		proto:   parts[2],
		headers: make(map[string]string),
	}

	for {
		line, err = readLine()
		if err != nil {
			return nil, consumed.Bytes(), readAllBuffered(r), err
		}
		trimmed := strings.TrimRight(string(line), "\r\n")
		if trimmed == "" {
			break
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		if _, exists := req.headers[k]; !exists {
			req.headers[k] = v
		}
	}

	return req, consumed.Bytes(), readAllBuffered(r), nil
}

func readAllBuffered(r *bufio.Reader) []byte {
	n := r.Buffered()
	if n <= 0 {
		return nil
	}
	b, err := r.Peek(n)
	if err != nil {
		return nil
	}
	out := make([]byte, n)
	copy(out, b)
	return out
}

type preBufferedConn struct {
	net.Conn
	buf      []byte
	recorded []byte
	rejected bool
}

func (p *preBufferedConn) CloseWrite() error {
	if p == nil {
		return nil
	}
	return tryCloseWrite(p.Conn)
}

func (p *preBufferedConn) CloseRead() error {
	if p == nil {
		return nil
	}
	return tryCloseRead(p.Conn)
}

func newPreBufferedConn(conn net.Conn, pre []byte) *preBufferedConn {
	cpy := make([]byte, len(pre))
	copy(cpy, pre)
	return &preBufferedConn{Conn: conn, buf: cpy, recorded: cpy}
}

func newRejectedPreBufferedConn(conn net.Conn, pre []byte) *preBufferedConn {
	c := newPreBufferedConn(conn, pre)
	c.rejected = true
	return c
}

func (p *preBufferedConn) IsHTTPMaskRejected() bool { return p.rejected }

func (p *preBufferedConn) GetBufferedAndRecorded() []byte {
	if len(p.recorded) == 0 {
		return nil
	}
	out := make([]byte, len(p.recorded))
	copy(out, p.recorded)
	return out
}

func (p *preBufferedConn) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

type bodyConn struct {
	net.Conn
	reader io.Reader
	writer io.WriteCloser
	tail   io.Writer
	flush  func() error
}

func (c *bodyConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *bodyConn) Write(p []byte) (int, error) {
	n, err := c.writer.Write(p)
	if c.flush != nil {
		_ = c.flush()
	}
	return n, err
}

func (c *bodyConn) CloseWrite() error {
	if c == nil {
		return nil
	}

	var firstErr error
	if c.writer != nil {
		if err := c.writer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if c.tail != nil {
			_, _ = c.tail.Write([]byte("\r\n"))
		} else if c.Conn != nil {
			_, _ = c.Conn.Write([]byte("\r\n"))
		}
		if c.flush != nil {
			_ = c.flush()
		}
		c.writer = nil
	}

	if c.Conn != nil {
		if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
			if err := cw.CloseWrite(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (c *bodyConn) CloseRead() error {
	if c == nil || c.Conn == nil {
		return nil
	}
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func (c *bodyConn) Close() error {
	var firstErr error
	if c.writer != nil {
		if err := c.writer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if c.tail != nil {
			_, _ = c.tail.Write([]byte("\r\n"))
		} else {
			_, _ = c.Conn.Write([]byte("\r\n"))
		}
		if c.flush != nil {
			_ = c.flush()
		}
	}
	if err := c.Conn.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func (s *TunnelServer) rejectOrReply(rawConn net.Conn, headerBytes, buffered []byte, code int, body string) (HandleResult, net.Conn, error) {
	if s.passThroughOnReject {
		prefix := make([]byte, 0, len(headerBytes)+len(buffered))
		prefix = append(prefix, headerBytes...)
		prefix = append(prefix, buffered...)
		return HandlePassThrough, newRejectedPreBufferedConn(rawConn, prefix), nil
	}
	_ = writeSimpleHTTPResponse(rawConn, code, body)
	_ = rawConn.Close()
	return HandleDone, nil, nil
}

func (s *TunnelServer) handleStream(rawConn net.Conn, req *httpRequestHeader, headerBytes []byte, buffered []byte) (HandleResult, net.Conn, error) {
	u, err := url.ParseRequestURI(req.target)
	if err != nil {
		return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
	}

	path, ok := stripPathRoot(s.pathRoot, u.Path)
	if !ok || !s.isAllowedBasePath(path) {
		return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusNotFound, "not found")
	}
	token := u.Query().Get("token")
	closeFlag := u.Query().Get("close") == "1"
	finFlag := u.Query().Get("fin") == "1"

	switch strings.ToUpper(req.method) {
	case http.MethodGet:
		if token == "" && path == "/session" {
			earlyPayload, err := parseEarlyDataQuery(u)
			if err != nil {
				return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
			}
			return s.sessionAuthorize(rawConn, headerBytes, buffered, earlyPayload)
		}
		if token != "" && path == "/stream" {
			if s.passThroughOnReject && !s.sessionHas(token) {
				return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusNotFound, "not found")
			}
			return s.streamPull(rawConn, token)
		}
		return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")

	case http.MethodPost:
		if token != "" && path == "/api/v1/upload" {
			if closeFlag {
				s.sessionClose(token)
				_ = writeSimpleHTTPResponse(rawConn, http.StatusOK, "")
				_ = rawConn.Close()
				return HandleDone, nil, nil
			}
			if finFlag {
				s.sessionCloseWrite(token)
				_ = writeSimpleHTTPResponse(rawConn, http.StatusOK, "")
				_ = rawConn.Close()
				return HandleDone, nil, nil
			}
			if s.passThroughOnReject && !s.sessionHas(token) {
				return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusNotFound, "not found")
			}
			bodyReader, err := newRequestBodyReader(newPreBufferedConn(rawConn, buffered), req.headers)
			if err != nil {
				_ = writeSimpleHTTPResponse(rawConn, http.StatusBadRequest, "bad request")
				_ = rawConn.Close()
				return HandleDone, nil, nil
			}
			sequence, err := parseUploadSequence(u)
			if err != nil {
				return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
			}
			return s.streamPush(rawConn, token, sequence, bodyReader)
		}

		if err := writeTunnelResponseHeader(rawConn); err != nil {
			_ = rawConn.Close()
			return HandleDone, nil, err
		}

		bodyReader, err := newRequestBodyReader(newPreBufferedConn(rawConn, buffered), req.headers)
		if err != nil {
			_ = rawConn.Close()
			return HandleDone, nil, err
		}

		bw := bufio.NewWriterSize(rawConn, 32*1024)
		chunked := httputil.NewChunkedWriter(bw)
		stream := &bodyConn{
			Conn:   rawConn,
			reader: bodyReader,
			writer: chunked,
			tail:   bw,
			flush:  bw.Flush,
		}
		return HandleStartTunnel, stream, nil

	default:
		return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
	}
}

func (s *TunnelServer) isAllowedBasePath(path string) bool {
	for _, p := range paths {
		if path == p {
			return true
		}
	}
	return false
}

func newRequestBodyReader(conn net.Conn, headers map[string]string) (io.Reader, error) {
	br := bufio.NewReaderSize(conn, 32*1024)

	te := strings.ToLower(headers["transfer-encoding"])
	if strings.Contains(te, "chunked") {
		return httputil.NewChunkedReader(br), nil
	}
	if clStr := headers["content-length"]; clStr != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(clStr), 10, 64)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid content-length")
		}
		return io.LimitReader(br, n), nil
	}
	return br, nil
}

func writeTunnelResponseHeader(w io.Writer) error {
	_, err := io.WriteString(w,
		"HTTP/1.1 200 OK\r\n"+
			"Content-Type: application/octet-stream\r\n"+
			"Transfer-Encoding: chunked\r\n"+
			"Cache-Control: no-store\r\n"+
			"Pragma: no-cache\r\n"+
			"Connection: keep-alive\r\n"+
			"X-Accel-Buffering: no\r\n"+
			"\r\n")
	return err
}

func writeSessionPullResponseHeader(w io.Writer) error {
	_, err := io.WriteString(w,
		"HTTP/1.1 200 OK\r\n"+
			"Content-Type: application/octet-stream\r\n"+
			"Transfer-Encoding: chunked\r\n"+
			"Trailer: "+tunnelStreamEOFHeader+"\r\n"+
			"Cache-Control: no-store\r\n"+
			"Pragma: no-cache\r\n"+
			"Connection: keep-alive\r\n"+
			"X-Accel-Buffering: no\r\n"+
			"\r\n")
	return err
}

func writeSimpleHTTPResponse(w io.Writer, code int, body string) error {
	if body == "" {
		body = http.StatusText(code)
	}
	body = strings.TrimRight(body, "\r\n")
	_, err := io.WriteString(w,
		fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			code, http.StatusText(code), len(body), body))
	return err
}

func writeTokenHTTPResponse(w io.Writer, token string, earlyPayload []byte) error {
	token = strings.TrimRight(token, "\r\n")
	body := "token=" + token
	if len(earlyPayload) > 0 {
		body += "\ned=" + base64.RawURLEncoding.EncodeToString(earlyPayload)
	}
	body += "\ncap=" + tunnelUploadSequenceCap
	_, err := io.WriteString(w,
		fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nPragma: no-cache\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			len(body), body))
	return err
}

func (s *TunnelServer) handlePoll(rawConn net.Conn, req *httpRequestHeader, headerBytes []byte, buffered []byte) (HandleResult, net.Conn, error) {
	u, err := url.ParseRequestURI(req.target)
	if err != nil {
		return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
	}

	path, ok := stripPathRoot(s.pathRoot, u.Path)
	if !ok || !s.isAllowedBasePath(path) {
		return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusNotFound, "not found")
	}
	token := u.Query().Get("token")
	closeFlag := u.Query().Get("close") == "1"
	finFlag := u.Query().Get("fin") == "1"
	switch strings.ToUpper(req.method) {
	case http.MethodGet:
		if token == "" && path == "/session" {
			earlyPayload, err := parseEarlyDataQuery(u)
			if err != nil {
				return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
			}
			return s.sessionAuthorize(rawConn, headerBytes, buffered, earlyPayload)
		}
		if path == "/stream" {
			if s.passThroughOnReject && !s.sessionHas(token) {
				return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusNotFound, "not found")
			}
			return s.pollPull(rawConn, token)
		}
		return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
	case http.MethodPost:
		if path != "/api/v1/upload" {
			return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
		}
		if token == "" {
			return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "missing token")
		}
		if closeFlag {
			s.sessionClose(token)
			_ = writeSimpleHTTPResponse(rawConn, http.StatusOK, "")
			_ = rawConn.Close()
			return HandleDone, nil, nil
		}
		if finFlag {
			s.sessionCloseWrite(token)
			_ = writeSimpleHTTPResponse(rawConn, http.StatusOK, "")
			_ = rawConn.Close()
			return HandleDone, nil, nil
		}
		if s.passThroughOnReject && !s.sessionHas(token) {
			return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusNotFound, "not found")
		}
		bodyReader, err := newRequestBodyReader(newPreBufferedConn(rawConn, buffered), req.headers)
		if err != nil {
			return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
		}
		sequence, err := parseUploadSequence(u)
		if err != nil {
			return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
		}
		return s.pollPush(rawConn, token, sequence, bodyReader)
	default:
		return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusBadRequest, "bad request")
	}
}

func (s *TunnelServer) sessionAuthorize(rawConn net.Conn, headerBytes, buffered, earlyPayload []byte) (HandleResult, net.Conn, error) {
	token, err := newSessionToken()
	if err != nil {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusInternalServerError, "internal error")
		_ = rawConn.Close()
		return HandleDone, nil, nil
	}

	c1, c2 := newHalfPipe()
	outConn := net.Conn(c1)
	var responsePayload []byte
	var userHash string
	if len(earlyPayload) > 0 && s.earlyHandshake != nil && s.earlyHandshake.Prepare != nil {
		prepared, err := s.earlyHandshake.Prepare(earlyPayload)
		if err != nil {
			_ = c1.Close()
			_ = c2.Close()
			return s.rejectOrReply(rawConn, headerBytes, buffered, http.StatusNotFound, "not found")
		}
		responsePayload = prepared.ResponsePayload
		userHash = prepared.UserHash
		if prepared.WrapConn != nil {
			wrapped, err := prepared.WrapConn(c1)
			if err != nil {
				_ = c1.Close()
				_ = c2.Close()
				_ = writeSimpleHTTPResponse(rawConn, http.StatusInternalServerError, "internal error")
				_ = rawConn.Close()
				return HandleDone, nil, nil
			}
			if wrapped != nil {
				outConn = wrapEarlyHandshakeConn(wrapped, userHash)
			}
		}
	}

	s.mu.Lock()
	s.sessions[token] = &tunnelSession{conn: c2, closed: make(chan struct{}), lastActive: time.Now(), nextUploadSeq: 1}
	s.mu.Unlock()

	go s.reapLater(token)

	if err := writeTokenHTTPResponse(rawConn, token, responsePayload); err != nil {
		s.sessionClose(token)
		_ = rawConn.Close()
		return HandleDone, nil, err
	}
	_ = rawConn.Close()
	return HandleStartTunnel, outConn, nil
}

func newSessionToken() (string, error) {
	var b [16]byte
	if _, err := crand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (s *TunnelServer) reapLater(token string) {
	ttl := s.sessionTTL
	if ttl <= 0 {
		return
	}

	timer := time.NewTimer(ttl)
	defer timer.Stop()

	for {
		s.mu.Lock()
		sess, ok := s.sessions[token]
		s.mu.Unlock()
		if !ok {
			return
		}

		select {
		case <-timer.C:
		case <-sess.closed:
			return
		}

		s.mu.Lock()
		sess, ok = s.sessions[token]
		if !ok {
			s.mu.Unlock()
			return
		}
		idle := time.Since(sess.lastActive)
		s.mu.Unlock()

		sess.pullMu.Lock()
		active := sess.pull != nil
		sess.pullMu.Unlock()

		s.mu.Lock()
		if s.sessions[token] != sess {
			s.mu.Unlock()
			return
		}
		if idle >= ttl && !active {
			delete(s.sessions, token)
			s.mu.Unlock()
			sess.pullMu.Lock()
			lease := sess.pull
			sess.pullMu.Unlock()
			lease.stop()
			_ = sess.conn.Close()
			return
		}
		next := ttl - idle
		if active && next < ttl {
			next = ttl
		}
		s.mu.Unlock()

		if next < 50*time.Millisecond {
			next = 50 * time.Millisecond
		}
		timer.Reset(next)
	}
}

func (s *TunnelServer) sessionHas(token string) bool {
	s.mu.Lock()
	_, ok := s.sessions[token]
	s.mu.Unlock()
	return ok
}

func (s *TunnelServer) sessionGet(token string) (*tunnelSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[token]
	if !ok {
		return nil, false
	}
	sess.lastActive = time.Now()
	return sess, true
}

func (s *TunnelServer) sessionTouch(token string, sess *tunnelSession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[token]
	if !ok || current != sess {
		return false
	}
	sess.lastActive = time.Now()
	return true
}

func (s *TunnelServer) sessionClose(token string) {
	s.mu.Lock()
	sess, ok := s.sessions[token]
	if ok {
		delete(s.sessions, token)
	}
	s.mu.Unlock()
	if ok {
		if sess.closed != nil {
			sess.closeOnce.Do(func() { close(sess.closed) })
		}
		sess.pullMu.Lock()
		lease := sess.pull
		sess.pullMu.Unlock()
		lease.stop()
		_ = sess.conn.Close()
	}
}

func (s *TunnelServer) sessionCloseWrite(token string) {
	s.sessionHalfClose(token, sessionUplink)
}

func (s *TunnelServer) sessionHalfClose(token string, direction sessionDirection) {
	var (
		conn       net.Conn
		closeWrite bool
	)

	s.mu.Lock()
	sess, ok := s.sessions[token]
	if !ok {
		s.mu.Unlock()
		return
	}
	sess.lastActive = time.Now()
	switch direction {
	case sessionUplink:
		if !sess.uplinkClosed {
			sess.uplinkClosed = true
			closeWrite = true
		}
	case sessionDownlink:
		sess.downlinkClosed = true
	}
	if sess.uplinkClosed && sess.downlinkClosed {
		delete(s.sessions, token)
		if sess.closed != nil {
			sess.closeOnce.Do(func() { close(sess.closed) })
		}
	}
	conn = sess.conn
	s.mu.Unlock()

	if closeWrite {
		_ = tryCloseWrite(conn)
	}
	s.mu.Lock()
	_, stillPresent := s.sessions[token]
	s.mu.Unlock()
	if !stillPresent {
		_ = conn.Close()
	}
}

func parseUploadSequence(u *url.URL) (uint64, error) {
	if u == nil {
		return 0, errors.New("missing upload sequence")
	}
	raw := strings.TrimSpace(u.Query().Get(tunnelUploadSequenceQuery))
	if raw == "" {
		return 0, errors.New("missing upload sequence")
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || value == 0 {
		return 0, errors.New("invalid upload sequence")
	}
	return value, nil
}

func (s *TunnelServer) writeSessionUpload(token string, sess *tunnelSession, sequence uint64, payload []byte) error {
	sess.uploadMu.Lock()
	defer sess.uploadMu.Unlock()

	if !s.sessionTouch(token, sess) {
		return net.ErrClosed
	}
	switch {
	case sequence < sess.nextUploadSeq:
		return nil
	case sequence > sess.nextUploadSeq:
		return errUploadSequenceGap
	}

	if len(payload) > 0 {
		_ = sess.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		err := writeFull(sess.conn, payload)
		_ = sess.conn.SetWriteDeadline(time.Time{})
		if err != nil {
			return err
		}
	}
	sess.nextUploadSeq++
	return nil
}

func writeUploadResult(rawConn net.Conn, err error) (HandleResult, net.Conn, error) {
	if errors.Is(err, errUploadSequenceGap) {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusConflict, "sequence gap")
	} else {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusGone, "gone")
	}
	_ = rawConn.Close()
	return HandleDone, nil, nil
}

func (s *TunnelServer) pollPush(rawConn net.Conn, token string, sequence uint64, body io.Reader) (HandleResult, net.Conn, error) {
	sess, ok := s.sessionGet(token)
	if !ok {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusForbidden, "forbidden")
		_ = rawConn.Close()
		return HandleDone, nil, nil
	}

	payload, err := io.ReadAll(io.LimitReader(body, 1<<20))
	if err != nil {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusBadRequest, "bad request")
		_ = rawConn.Close()
		return HandleDone, nil, nil
	}

	var decodedPayload bytes.Buffer
	for _, line := range bytes.Split(payload, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		decoded := make([]byte, base64.StdEncoding.DecodedLen(len(line)))
		n, decErr := base64.StdEncoding.Decode(decoded, line)
		if decErr != nil {
			_ = writeSimpleHTTPResponse(rawConn, http.StatusBadRequest, "bad request")
			_ = rawConn.Close()
			return HandleDone, nil, nil
		}
		if n == 0 {
			continue
		}
		_, _ = decodedPayload.Write(decoded[:n])
	}

	if err := s.writeSessionUpload(token, sess, sequence, decodedPayload.Bytes()); err != nil {
		if !errors.Is(err, errUploadSequenceGap) {
			s.sessionClose(token)
		}
		return writeUploadResult(rawConn, err)
	}

	_ = writeSimpleHTTPResponse(rawConn, http.StatusOK, "")
	_ = rawConn.Close()
	return HandleDone, nil, nil
}

func (s *TunnelServer) streamPush(rawConn net.Conn, token string, sequence uint64, body io.Reader) (HandleResult, net.Conn, error) {
	sess, ok := s.sessionGet(token)
	if !ok {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusForbidden, "forbidden")
		_ = rawConn.Close()
		return HandleDone, nil, nil
	}

	const maxUploadBytes = 1 << 20
	payload, err := io.ReadAll(io.LimitReader(body, maxUploadBytes+1))
	if err != nil {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusBadRequest, "bad request")
		_ = rawConn.Close()
		return HandleDone, nil, nil
	}
	if len(payload) > maxUploadBytes {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusRequestEntityTooLarge, "too large")
		_ = rawConn.Close()
		return HandleDone, nil, nil
	}

	if err := s.writeSessionUpload(token, sess, sequence, payload); err != nil {
		if !errors.Is(err, errUploadSequenceGap) {
			s.sessionClose(token)
		}
		return writeUploadResult(rawConn, err)
	}

	_ = writeSimpleHTTPResponse(rawConn, http.StatusOK, "")
	_ = rawConn.Close()
	return HandleDone, nil, nil
}

func (s *TunnelServer) streamPull(rawConn net.Conn, token string) (HandleResult, net.Conn, error) {
	return s.sessionPull(rawConn, token, false, func(w io.Writer, p []byte) error {
		return writeFull(w, p)
	})
}

func (s *TunnelServer) pollPull(rawConn net.Conn, token string) (HandleResult, net.Conn, error) {
	enc := make([]byte, base64.StdEncoding.EncodedLen(32*1024))
	return s.sessionPull(rawConn, token, true, func(w io.Writer, p []byte) error {
		if cap(enc) < base64.StdEncoding.EncodedLen(len(p)) {
			enc = make([]byte, base64.StdEncoding.EncodedLen(len(p)))
		}
		line := enc[:base64.StdEncoding.EncodedLen(len(p))]
		base64.StdEncoding.Encode(line, p)
		if err := writeFull(w, line); err != nil {
			return err
		}
		return writeFull(w, []byte{'\n'})
	})
}

func (s *TunnelServer) beginSessionPull(token string, sess *tunnelSession, rawConn net.Conn) (*sessionPullLease, bool) {
	for {
		if !s.sessionTouch(token, sess) {
			return nil, false
		}

		sess.pullMu.Lock()
		previous := sess.pull
		if previous == nil {
			lease := newSessionPullLease(rawConn)
			sess.pull = lease
			sess.pullMu.Unlock()
			return lease, true
		}
		previous.stop()
		sess.pullMu.Unlock()

		_ = sess.conn.SetReadDeadline(time.Now())
		<-previous.done
	}
}

func (s *TunnelServer) endSessionPull(token string, sess *tunnelSession, lease *sessionPullLease) {
	if lease == nil {
		return
	}
	sess.pullMu.Lock()
	if sess.pull == lease {
		sess.pull = nil
	}
	sess.pullMu.Unlock()
	close(lease.done)
}

func (s *TunnelServer) pendingDownlink(sess *tunnelSession) []byte {
	sess.downlinkMu.Lock()
	pending := sess.pendingDownlink
	sess.downlinkMu.Unlock()
	return pending
}

func (s *TunnelServer) storeDownlink(sess *tunnelSession, payload []byte) {
	sess.downlinkMu.Lock()
	if len(sess.pendingDownlink) == 0 {
		sess.pendingDownlink = append(sess.pendingDownlink[:0], payload...)
	}
	sess.downlinkMu.Unlock()
}

func (s *TunnelServer) acknowledgeDownlink(sess *tunnelSession, n int) {
	if n <= 0 {
		return
	}
	sess.downlinkMu.Lock()
	if n >= len(sess.pendingDownlink) {
		sess.pendingDownlink = nil
	} else {
		copy(sess.pendingDownlink, sess.pendingDownlink[n:])
		sess.pendingDownlink = sess.pendingDownlink[:len(sess.pendingDownlink)-n]
	}
	sess.downlinkMu.Unlock()
}

func (s *TunnelServer) sessionPull(rawConn net.Conn, token string, keepalive bool, writePayload func(io.Writer, []byte) error) (HandleResult, net.Conn, error) {
	sess, ok := s.sessionGet(token)
	if !ok {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusForbidden, "forbidden")
		_ = rawConn.Close()
		return HandleDone, nil, nil
	}

	lease, ok := s.beginSessionPull(token, sess, rawConn)
	if !ok {
		_ = writeSimpleHTTPResponse(rawConn, http.StatusForbidden, "forbidden")
		_ = rawConn.Close()
		return HandleDone, nil, nil
	}
	defer s.endSessionPull(token, sess, lease)

	if err := writeSessionPullResponseHeader(rawConn); err != nil {
		_ = rawConn.Close()
		return HandleDone, nil, err
	}

	bw := bufio.NewWriterSize(rawConn, 32*1024)
	cw := httputil.NewChunkedWriter(bw)
	streamEOF := false
	defer func() {
		_ = cw.Close()
		if streamEOF {
			_, _ = fmt.Fprintf(bw, "%s: 1\r\n", tunnelStreamEOFHeader)
		}
		_, _ = bw.WriteString("\r\n")
		_ = bw.Flush()
		_ = rawConn.Close()
	}()

	buf := make([]byte, 32*1024)
	for {
		select {
		case <-lease.cancel:
			return HandleDone, nil, nil
		default:
		}

		payload := s.pendingDownlink(sess)
		var n int
		var err error
		if len(payload) == 0 {
			_ = sess.conn.SetReadDeadline(time.Now().Add(s.pullReadTimeout))
			n, err = sess.conn.Read(buf)
			if n > 0 {
				s.storeDownlink(sess, buf[:n])
				payload = s.pendingDownlink(sess)
			}
		}
		if len(payload) > 0 {
			if !s.sessionTouch(token, sess) {
				return HandleDone, nil, nil
			}
			_ = rawConn.SetWriteDeadline(time.Now().Add(s.pullReadTimeout))
			if writeErr := writePayload(cw, payload); writeErr != nil {
				return HandleDone, nil, nil
			}
			if flushErr := bw.Flush(); flushErr != nil {
				return HandleDone, nil, nil
			}
			_ = rawConn.SetWriteDeadline(time.Time{})
			s.acknowledgeDownlink(sess, len(payload))
		}
		if err == nil {
			continue
		}

		if errors.Is(err, os.ErrDeadlineExceeded) {
			select {
			case <-lease.cancel:
				return HandleDone, nil, nil
			default:
			}
			if keepalive {
				_, _ = cw.Write([]byte("\n"))
				_ = bw.Flush()
				s.sessionTouch(token, sess)
			}
			return HandleDone, nil, nil
		}
		if errors.Is(err, io.EOF) {
			streamEOF = true
			s.sessionHalfClose(token, sessionDownlink)
			return HandleDone, nil, nil
		}
		s.sessionClose(token)
		return HandleDone, nil, nil
	}
}
