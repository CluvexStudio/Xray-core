package shadowquic

import (
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/jls-quic-go"
	M "github.com/sagernet/sing/common/metadata"
)

const packetInputQueue = 128

type association struct {
	parent  *connState
	mode    udpMode
	control *quic.Stream

	input chan receivedPacket

	mu         sync.Mutex
	sendIDs    map[M.Socksaddr]uint16
	sendIDSet  map[uint16]struct{}
	recvIDSet  map[uint16]struct{}
	uniStreams map[M.Socksaddr]*quic.SendStream

	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error

	readDeadline  pipeDeadline
	writeDeadline pipeDeadline
}

func newAssociation(parent *connState, control *quic.Stream, mode udpMode) *association {
	a := &association{
		parent:        parent,
		mode:          mode,
		control:       control,
		input:         make(chan receivedPacket, packetInputQueue),
		sendIDs:       make(map[M.Socksaddr]uint16),
		sendIDSet:     make(map[uint16]struct{}),
		recvIDSet:     make(map[uint16]struct{}),
		uniStreams:    make(map[M.Socksaddr]*quic.SendStream),
		closed:        make(chan struct{}),
		readDeadline:  makePipeDeadline(),
		writeDeadline: makePipeDeadline(),
	}
	go a.readControl()
	go func() {
		select {
		case <-parent.ctx.Done():
			_ = a.Close()
		case <-a.closed:
		}
	}()
	return a
}

func (a *association) readControl() {
	defer a.Close()

	for {
		addr, id, err := ReadUDPControl(a.control)
		if err != nil {
			return
		}
		a.mu.Lock()
		a.recvIDSet[id] = struct{}{}
		a.mu.Unlock()
		a.parent.storeRecv(id, a, addr)
	}
}

func (a *association) deliver(packet receivedPacket) {
	select {
	case a.input <- packet:
	case <-a.closed:
	default:
	}
}

func (a *association) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-a.input:
		return copy(p, packet.data), packet.addr, nil
	case <-a.closed:
		return 0, nil, net.ErrClosed
	case <-a.readDeadline.wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (a *association) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if len(p) > maxUDPPacketSize {
		return 0, errPacketTooLarge
	}
	select {
	case <-a.closed:
		return 0, net.ErrClosed
	case <-a.writeDeadline.wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}

	socksAddr, err := AddrFromNetAddr(addr)
	if err != nil {
		return 0, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	id, exists := a.sendIDs[socksAddr]
	if !exists {
		id, err = a.parent.allocSendID()
		if err != nil {
			return 0, err
		}
		if err = WriteUDPControl(a.control, socksAddr, id); err != nil {
			a.parent.releaseSendIDs(map[uint16]struct{}{id: {}})
			return 0, err
		}
		a.sendIDs[socksAddr] = id
		a.sendIDSet[id] = struct{}{}
	}

	switch a.mode {
	case udpModeStream:
		stream := a.uniStreams[socksAddr]
		if stream == nil {
			stream, err = a.parent.quicConn.OpenUniStreamSync(a.parent.ctx)
			if err != nil {
				return 0, err
			}
			if err = WritePacketStreamHeader(stream, id); err != nil {
				_ = stream.Close()
				return 0, err
			}
			a.uniStreams[socksAddr] = stream
		}
		if err = WritePacketStreamPayload(stream, p); err != nil {
			return 0, err
		}
	default:
		packet, err := EncodeDatagram(id, p)
		if err != nil {
			return 0, err
		}
		if err = a.parent.quicConn.SendDatagram(packet); err != nil {
			return 0, err
		}
	}

	return len(p), nil
}

func (a *association) Close() error {
	a.closeOnce.Do(func() {
		close(a.closed)
		a.closeErr = a.close()
	})
	return a.closeErr
}

func (a *association) close() error {
	a.control.CancelRead(0)
	_ = a.control.SetWriteDeadline(time.Now())

	a.mu.Lock()
	sendIDSet := make(map[uint16]struct{}, len(a.sendIDSet))
	for id := range a.sendIDSet {
		sendIDSet[id] = struct{}{}
	}
	recvIDSet := make(map[uint16]struct{}, len(a.recvIDSet))
	for id := range a.recvIDSet {
		recvIDSet[id] = struct{}{}
	}
	for _, stream := range a.uniStreams {
		_ = stream.Close()
	}
	a.mu.Unlock()

	a.parent.releaseSendIDs(sendIDSet)
	a.parent.removeRecvIDs(a, recvIDSet)
	return a.control.Close()
}

func (a *association) LocalAddr() net.Addr {
	return a.parent.quicConn.LocalAddr()
}

func (a *association) SetDeadline(t time.Time) error {
	a.readDeadline.set(t)
	a.writeDeadline.set(t)
	return nil
}

func (a *association) SetReadDeadline(t time.Time) error {
	a.readDeadline.set(t)
	return nil
}

func (a *association) SetWriteDeadline(t time.Time) error {
	a.writeDeadline.set(t)
	return nil
}

type pipeDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func makePipeDeadline() pipeDeadline {
	return pipeDeadline{cancel: make(chan struct{})}
}

func (d *pipeDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel
	}
	d.timer = nil

	closed := isClosedChan(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		cancel := d.cancel
		d.timer = time.AfterFunc(dur, func() {
			close(cancel)
		})
		return
	}
	if !closed {
		close(d.cancel)
	}
}

func (d *pipeDeadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

var _ net.PacketConn = (*association)(nil)
