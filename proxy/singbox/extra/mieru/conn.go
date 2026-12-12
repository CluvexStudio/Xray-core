package mieru

import (
	"context"
	"net"
	"net/netip"
	"sync"

	mierucommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	_ mierucommon.Dialer       = mieruDialer{}
	_ mierucommon.PacketDialer = mieruDialer{}
	_ mierucommon.DNSResolver  = (*resolver)(nil)
	_ N.NetPacketConn          = (*packetConn)(nil)
)

type mieruDialer struct {
	dialer N.Dialer
}

func (d mieruDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, M.ParseSocksaddr(address))
}

func (d mieruDialer) ListenPacket(ctx context.Context, network, laddr, raddr string) (net.PacketConn, error) {
	return d.dialer.ListenPacket(ctx, M.ParseSocksaddr(raddr))
}

type resolver struct {
	router  adapter.DNSRouter
	options adapter.DNSQueryOptions
}

func newResolver(ctx context.Context, outboundDialer N.Dialer, domainResolver *option.DomainResolveOptions) (*resolver, error) {
	router := service.FromContext[adapter.DNSRouter](ctx)
	if router == nil {
		return nil, E.New("mieru: missing DNS router")
	}
	if resolveDialer, isResolveDialer := outboundDialer.(dialer.ResolveDialer); isResolveDialer {
		return &resolver{router: router, options: resolveDialer.QueryOptions()}, nil
	}
	options, err := dialer.NewDNSQueryOptions(ctx, domainResolver, false)
	if err != nil {
		return nil, err
	}
	return &resolver{router: router, options: options}, nil
}

func (r *resolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	options := r.options
	switch network {
	case "ip4":
		options.Strategy = C.DomainStrategyIPv4Only
	case "ip6":
		options.Strategy = C.DomainStrategyIPv6Only
	}
	addresses, err := r.router.Lookup(ctx, host, options)
	if err != nil {
		return nil, err
	}
	return common.Map(addresses, func(address netip.Addr) net.IP {
		return address.AsSlice()
	}), nil
}

type packetConn struct {
	*mierucommon.UDPAssociateWrapper
	access sync.Mutex
}

func newPacketConn(conn net.Conn) *packetConn {
	return &packetConn{
		UDPAssociateWrapper: mierucommon.NewUDPAssociateWrapper(mierucommon.NewPacketOverStreamTunnel(conn), mierucommon.UDPAssociateReadFromFQDN{}),
	}
}

func (c *packetConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, addr, err := c.UDPAssociateWrapper.ReadFrom(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	return M.SocksaddrFromNet(addr).Unwrap(), nil
}

func (c *packetConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	_, err := c.WriteTo(buffer.Bytes(), destination)
	return err
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr).Unwrap()
	if !destination.IsValid() {
		return 0, E.New("mieru: invalid destination: ", addr)
	}
	c.access.Lock()
	defer c.access.Unlock()
	return c.UDPAssociateWrapper.WriteTo(p, destination)
}
