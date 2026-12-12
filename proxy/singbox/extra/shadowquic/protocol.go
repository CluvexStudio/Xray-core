package shadowquic

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"

	M "github.com/sagernet/sing/common/metadata"
)

const (
	CommandConnect           byte = 0x01
	CommandBind              byte = 0x02
	CommandAssociateDatagram byte = 0x03
	CommandAssociateStream   byte = 0x04
	CommandAuthenticate      byte = 0x05
	CommandExtension         byte = 0xff
)

const maxUDPPacketSize = 0xffff

var (
	errInvalidAddress  = errors.New("shadowquic: invalid address")
	errInvalidDatagram = errors.New("shadowquic: invalid datagram")
	errPacketTooLarge  = errors.New("shadowquic: packet too large")
)

func UnspecifiedAddr() M.Socksaddr {
	return M.SocksaddrFrom(netip.IPv4Unspecified(), 0)
}

func AddrFromNetAddr(addr net.Addr) (M.Socksaddr, error) {
	if addr == nil {
		return M.Socksaddr{}, errInvalidAddress
	}
	socksAddr := M.SocksaddrFromNet(addr).Unwrap()
	if !socksAddr.IsValid() {
		return M.Socksaddr{}, errInvalidAddress
	}
	return socksAddr, nil
}

func AddrToNetAddr(addr M.Socksaddr) net.Addr {
	if addr.IsIP() {
		return addr.UDPAddr()
	}
	return addr
}

func appendAddr(b []byte, addr M.Socksaddr) ([]byte, error) {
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
			return nil, errInvalidAddress
		}
		b = append(b, 0x03, byte(len(addr.Fqdn)))
		b = append(b, addr.Fqdn...)
	default:
		return nil, errInvalidAddress
	}
	return binary.BigEndian.AppendUint16(b, addr.Port), nil
}

func WriteRequest(w io.Writer, command byte, addr M.Socksaddr) error {
	request, err := appendAddr([]byte{command}, addr)
	if err != nil {
		return err
	}
	_, err = w.Write(request)
	return err
}

func WriteUDPControl(w io.Writer, addr M.Socksaddr, id uint16) error {
	control, err := appendAddr(nil, addr)
	if err != nil {
		return err
	}
	control = binary.BigEndian.AppendUint16(control, id)
	_, err = w.Write(control)
	return err
}

func ReadUDPControl(r io.Reader) (M.Socksaddr, uint16, error) {
	addr, err := M.SocksaddrSerializer.ReadAddrPort(r)
	if err != nil {
		return M.Socksaddr{}, 0, err
	}
	id, err := ReadUint16(r)
	if err != nil {
		return M.Socksaddr{}, 0, err
	}
	return addr.Unwrap(), id, nil
}

func EncodeDatagram(id uint16, payload []byte) ([]byte, error) {
	if len(payload) > maxUDPPacketSize {
		return nil, errPacketTooLarge
	}
	packet := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(packet[:2], id)
	copy(packet[2:], payload)
	return packet, nil
}

func DecodeDatagram(packet []byte) (uint16, []byte, error) {
	if len(packet) < 2 {
		return 0, nil, errInvalidDatagram
	}
	return binary.BigEndian.Uint16(packet[:2]), packet[2:], nil
}

func WritePacketStreamHeader(w io.Writer, id uint16) error {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], id)
	_, err := w.Write(buf[:])
	return err
}

func WritePacketStreamPayload(w io.Writer, payload []byte) error {
	if len(payload) > maxUDPPacketSize {
		return errPacketTooLarge
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[2:], payload)
	_, err := w.Write(frame)
	return err
}

func ReadUint16(r io.Reader) (uint16, error) {
	var buf [2]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(buf[:]), nil
}
