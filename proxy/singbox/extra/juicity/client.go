package juicity

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/common/tls"
	qtls "github.com/sagernet/sing-quic"
	congestion_meta1 "github.com/sagernet/sing-quic/congestion_meta1"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

const (
	protocolVersion   byte = 0x00
	commandAuthorize  byte = 0x00
	networkTCP        byte = 0x01
	networkUDP        byte = 0x03
	authenticateLen        = 2 + 16 + 32
	maxPacketFrameLen      = 0xffff
)

type client struct {
	ctx        context.Context
	dialer     N.Dialer
	server     M.Socksaddr
	tlsConfig  tls.Config
	quicConfig *quic.Config
	uuid       [16]byte
	password   string
	congestion string

	access sync.Mutex
	conn   *session
	closed error
}

type session struct {
	quic *quic.Conn
	raw  net.Conn
}

func (s *session) alive() bool {
	return s.quic.Context().Err() == nil
}

func (s *session) close(err error) {
	_ = s.quic.CloseWithError(0, err.Error())
	_ = s.raw.Close()
}

func (c *client) offer(ctx context.Context) (*session, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed != nil {
		return nil, c.closed
	}
	if c.conn != nil && c.conn.alive() {
		return c.conn, nil
	}
	if c.conn != nil {
		c.conn.close(net.ErrClosed)
		c.conn = nil
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	c.conn = conn
	return conn, nil
}

func (c *client) dial(ctx context.Context) (*session, error) {
	udpConn, err := c.dialer.DialContext(ctx, N.NetworkUDP, c.server)
	if err != nil {
		return nil, err
	}
	quicConn, err := qtls.Dial(ctx, udpConn, c.tlsConfig, c.quicConfig, nil)
	if err != nil {
		_ = udpConn.Close()
		return nil, E.Cause(err, "juicity: open connection")
	}
	setCongestion(c.ctx, quicConn, c.congestion)
	conn := &session{quic: quicConn, raw: udpConn}
	go func() {
		if err := c.authenticate(quicConn); err != nil {
			conn.close(E.Cause(err, "juicity: authenticate"))
		}
	}()
	go func() {
		<-quicConn.Context().Done()
		_ = udpConn.Close()
	}()
	return conn, nil
}

func (c *client) authenticate(conn *quic.Conn) error {
	stream, err := conn.OpenUniStream()
	if err != nil {
		return err
	}
	state := conn.ConnectionState()
	token, err := state.TLS.ExportKeyingMaterial(string(c.uuid[:]), []byte(c.password), 32)
	if err != nil {
		return err
	}
	request := make([]byte, 0, authenticateLen)
	request = append(request, protocolVersion, commandAuthorize)
	request = append(request, c.uuid[:]...)
	request = append(request, token...)
	if _, err = stream.Write(request); err != nil {
		return err
	}
	return stream.Close()
}

func (c *client) openStream(ctx context.Context) (*session, *quic.Stream, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		conn, err := c.offer(ctx)
		if err != nil {
			return nil, nil, err
		}
		stream, err := conn.quic.OpenStreamSync(ctx)
		if err == nil {
			return conn, stream, nil
		}
		lastErr = err
		if ctx.Err() != nil || conn.alive() {
			break
		}
	}
	return nil, nil, qtls.WrapError(lastErr)
}

func (c *client) dialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	conn, stream, err := c.openStream(ctx)
	if err != nil {
		return nil, err
	}
	destination = destination.Unwrap()
	header := make([]byte, 0, 1+M.SocksaddrSerializer.AddrPortLen(destination))
	header = append(header, networkTCP)
	header, err = appendSocksaddr(header, destination)
	if err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, err
	}
	if _, err = stream.Write(header); err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, qtls.WrapError(err)
	}
	return &streamConn{
		Stream: stream,
		local:  conn.quic.LocalAddr(),
		remote: destination,
	}, nil
}

func (c *client) reset() {
	c.access.Lock()
	conn := c.conn
	c.conn = nil
	c.access.Unlock()
	if conn != nil {
		conn.close(E.New("network changed"))
	}
}

func (c *client) close(err error) error {
	c.access.Lock()
	c.closed = err
	conn := c.conn
	c.conn = nil
	c.access.Unlock()
	if conn != nil {
		conn.close(err)
	}
	return nil
}

func setCongestion(ctx context.Context, conn *quic.Conn, name string) {
	timeFunc := ntp.TimeFuncFromContext(ctx)
	if timeFunc == nil {
		timeFunc = time.Now
	}
	initialPacketSize := conn.InitialPacketSize()
	switch name {
	case "cubic":
		conn.SetCongestionControl(congestion_meta1.NewCubicSender(congestion_meta1.DefaultClock{TimeFunc: timeFunc}, initialPacketSize, false))
	case "new_reno":
		conn.SetCongestionControl(congestion_meta1.NewCubicSender(congestion_meta1.DefaultClock{TimeFunc: timeFunc}, initialPacketSize, true))
	case "bbr":
		conn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(initialPacketSize, congestion_meta2.ProfileStandard))
	}
}
