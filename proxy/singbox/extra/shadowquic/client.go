package shadowquic

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/metacubex/jls-quic-go"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/ntp"
)

type DialFunc func(ctx context.Context) (*quic.Conn, error)

type ClientOption struct {
	Context              context.Context
	Dial                 DialFunc
	UDPOverStream        bool
	CongestionController string
}

type Client struct {
	option *ClientOption

	mu     sync.Mutex
	conn   *connState
	closed bool
}

func NewClient(option *ClientOption) *Client {
	return &Client{option: option}
}

func (c *Client) getConn(ctx context.Context) (*connState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, net.ErrClosed
	}
	if c.conn != nil && !c.conn.closed() {
		return c.conn, nil
	}
	if c.option == nil || c.option.Dial == nil {
		return nil, errors.New("shadowquic: dial function is nil")
	}
	quicConn, err := c.option.Dial(ctx)
	if err != nil {
		return nil, err
	}
	timeFunc := ntp.TimeFuncFromContext(c.option.Context)
	if timeFunc == nil {
		timeFunc = time.Now
	}
	SetCongestionController(quicConn, c.option.CongestionController, timeFunc)
	c.conn = newConnState(quicConn)
	return c.conn, nil
}

func (c *Client) openStream(ctx context.Context) (*connState, *quic.Stream, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		state, err := c.getConn(ctx)
		if err != nil {
			return nil, nil, err
		}
		stream, err := state.quicConn.OpenStreamSync(ctx)
		if err == nil {
			return state, stream, nil
		}
		lastErr = err
		if ctx.Err() != nil || !state.closed() {
			break
		}
	}
	return nil, nil, lastErr
}

func (c *Client) DialContext(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	state, stream, err := c.openStream(ctx)
	if err != nil {
		return nil, err
	}
	destination = destination.Unwrap()
	conn := NewQuicStreamConn(stream, state.quicConn.LocalAddr(), destination, nil)
	if err = WriteRequest(conn, CommandConnect, destination); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	state, stream, err := c.openStream(ctx)
	if err != nil {
		return nil, err
	}
	mode := udpModeDatagram
	command := CommandAssociateDatagram
	if c.option != nil && c.option.UDPOverStream {
		mode = udpModeStream
		command = CommandAssociateStream
	}
	if err = WriteRequest(stream, command, UnspecifiedAddr()); err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, err
	}
	return newAssociation(state, stream, mode), nil
}

func (c *Client) Reset() {
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if conn != nil {
		_ = conn.closeWithError(0, "network changed")
	}
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.closed = true
	if c.conn != nil {
		return c.conn.closeWithError(0, "client closed")
	}
	return nil
}
