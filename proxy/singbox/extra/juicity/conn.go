package juicity

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

type streamConn struct {
	*quic.Stream
	local  net.Addr
	remote M.Socksaddr
}

func (c *streamConn) Read(b []byte) (int, error) {
	n, err := c.Stream.Read(b)
	return n, qtls.WrapError(err)
}

func (c *streamConn) Write(b []byte) (int, error) {
	n, err := c.Stream.Write(b)
	return n, qtls.WrapError(err)
}

func (c *streamConn) LocalAddr() net.Addr {
	return c.local
}

func (c *streamConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *streamConn) CloseWrite() error {
	return c.Stream.Close()
}

func (c *streamConn) Close() error {
	c.Stream.CancelRead(0)
	return c.Stream.Close()
}

type udpFlow struct {
	stream *quic.Stream
	write  sync.Mutex
}

type udpPacket struct {
	data []byte
	from M.Socksaddr
}

type packetConn struct {
	client *client
	ctx    context.Context
	cancel context.CancelFunc

	access  sync.Mutex
	flows   map[M.Socksaddr]*udpFlow
	packets chan udpPacket
	local   net.Addr

	deadlineAccess  sync.Mutex
	deadline        time.Time
	deadlineChanged chan struct{}
}

func newPacketConn(client *client) *packetConn {
	ctx, cancel := context.WithCancel(client.ctx)
	return &packetConn{
		client:          client,
		ctx:             ctx,
		cancel:          cancel,
		flows:           make(map[M.Socksaddr]*udpFlow),
		packets:         make(chan udpPacket, 128),
		local:           &net.UDPAddr{IP: net.IPv4zero},
		deadlineChanged: make(chan struct{}),
	}
}

func (c *packetConn) flow(destination M.Socksaddr) (*udpFlow, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if flow, found := c.flows[destination]; found {
		return flow, nil
	}
	_, stream, err := c.client.openStream(c.ctx)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 0, 1+M.SocksaddrSerializer.AddrPortLen(destination))
	header = append(header, networkUDP)
	header, err = appendSocksaddr(header, destination)
	if err == nil {
		_, err = stream.Write(header)
	}
	if err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, qtls.WrapError(err)
	}
	flow := &udpFlow{stream: stream}
	c.flows[destination] = flow
	go c.readLoop(destination, flow)
	return flow, nil
}

func (c *packetConn) readLoop(destination M.Socksaddr, flow *udpFlow) {
	defer c.drop(destination, flow)
	reader := bufio.NewReader(flow.stream)
	var lengthBuffer [2]byte
	for {
		from, err := M.SocksaddrSerializer.ReadAddrPort(reader)
		if err != nil {
			return
		}
		if _, err = io.ReadFull(reader, lengthBuffer[:]); err != nil {
			return
		}
		data := make([]byte, binary.BigEndian.Uint16(lengthBuffer[:]))
		if _, err = io.ReadFull(reader, data); err != nil {
			return
		}
		select {
		case c.packets <- udpPacket{data: data, from: from.Unwrap()}:
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *packetConn) drop(destination M.Socksaddr, flow *udpFlow) {
	c.access.Lock()
	if c.flows[destination] == flow {
		delete(c.flows, destination)
	}
	c.access.Unlock()
	flow.stream.CancelRead(0)
	_ = flow.stream.Close()
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.deadlineAccess.Lock()
		deadline, changed := c.deadline, c.deadlineChanged
		c.deadlineAccess.Unlock()
		var (
			timer   *time.Timer
			timeout <-chan time.Time
		)
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timeout = timer.C
		}
		select {
		case packet := <-c.packets:
			if timer != nil {
				timer.Stop()
			}
			return copy(p, packet.data), packet.from.UDPAddr(), nil
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		case <-c.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		}
	}
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > maxPacketFrameLen {
		return 0, E.New("juicity: packet too large")
	}
	destination := M.SocksaddrFromNet(addr).Unwrap()
	if !destination.IsValid() {
		return 0, E.New("juicity: invalid destination ", addr)
	}
	flow, err := c.flow(destination)
	if err != nil {
		return 0, err
	}
	frame := make([]byte, 0, M.SocksaddrSerializer.AddrPortLen(destination)+2+len(p))
	frame, err = appendSocksaddr(frame, destination)
	if err != nil {
		return 0, err
	}
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(p)))
	frame = append(frame, p...)
	flow.write.Lock()
	_, err = flow.stream.Write(frame)
	flow.write.Unlock()
	if err != nil {
		c.drop(destination, flow)
		return 0, qtls.WrapError(err)
	}
	return len(p), nil
}

func (c *packetConn) Close() error {
	c.cancel()
	c.access.Lock()
	flows := c.flows
	c.flows = make(map[M.Socksaddr]*udpFlow)
	c.access.Unlock()
	for _, flow := range flows {
		flow.stream.CancelRead(0)
		_ = flow.stream.Close()
	}
	return nil
}

func (c *packetConn) LocalAddr() net.Addr {
	return c.local
}

func (c *packetConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.deadlineAccess.Lock()
	c.deadline = t
	close(c.deadlineChanged)
	c.deadlineChanged = make(chan struct{})
	c.deadlineAccess.Unlock()
	return nil
}

func (c *packetConn) SetWriteDeadline(time.Time) error {
	return nil
}

func appendSocksaddr(b []byte, addr M.Socksaddr) ([]byte, error) {
	switch {
	case addr.IsIPv4():
		ip := addr.Addr.Unmap().As4()
		b = append(b, 0x01)
		b = append(b, ip[:]...)
	case addr.IsIPv6():
		ip := addr.Addr.As16()
		b = append(b, 0x04)
		b = append(b, ip[:]...)
	case addr.IsFqdn():
		if len(addr.Fqdn) > 255 {
			return nil, E.New("juicity: domain too long")
		}
		b = append(b, 0x03, byte(len(addr.Fqdn)))
		b = append(b, addr.Fqdn...)
	default:
		return nil, E.New("juicity: invalid address")
	}
	return binary.BigEndian.AppendUint16(b, addr.Port), nil
}

var (
	_ net.Conn       = (*streamConn)(nil)
	_ net.PacketConn = (*packetConn)(nil)
)
