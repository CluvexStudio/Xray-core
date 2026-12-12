package mieru

import (
	"context"
	"net"
	"os"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const Type = "mieru"

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger log.ContextLogger
	client mieruclient.Client
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	profile, err := buildProfile(tag, options)
	if err != nil {
		return nil, err
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
	})
	if err != nil {
		return nil, err
	}
	config := &mieruclient.ClientConfig{
		Profile:      profile,
		Dialer:       mieruDialer{outboundDialer},
		PacketDialer: mieruDialer{outboundDialer},
		DNSConfig:    &mierucommon.ClientDNSConfig{BypassDialerDNS: true},
	}
	if options.ServerIsDomain() && usesPacketTransport(profile) {
		config.Resolver, err = newResolver(ctx, outboundDialer, options.DomainResolver)
		if err != nil {
			return nil, err
		}
	}
	client := mieruclient.NewClient()
	err = client.Store(config)
	if err != nil {
		return nil, E.Cause(err, "mieru")
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:  logger,
		client:  client,
	}, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	err := h.client.Start()
	if err != nil {
		return E.Cause(err, "start mieru client")
	}
	scope.Add(h.client.Stop)
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.DialContext(ctx, netAddrSpec(N.NetworkTCP, destination))
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		packetConn, err := h.listenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(packetConn, destination), nil
	}
	return nil, os.ErrInvalid
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.listenPacket(ctx, destination)
}

func (h *Outbound) listenPacket(ctx context.Context, destination M.Socksaddr) (*packetConn, error) {
	conn, err := h.client.DialContext(ctx, netAddrSpec(N.NetworkUDP, destination))
	if err != nil {
		return nil, err
	}
	return newPacketConn(conn), nil
}

func netAddrSpec(network string, destination M.Socksaddr) mierumodel.NetAddrSpec {
	destination = destination.Unwrap()
	spec := mierumodel.NetAddrSpec{Net: network}
	spec.Port = int(destination.Port)
	if destination.IsFqdn() {
		spec.FQDN = destination.Fqdn
	} else {
		spec.IP = destination.Addr.AsSlice()
	}
	return spec
}

func usesPacketTransport(profile *mierupb.ClientProfile) bool {
	for _, server := range profile.GetServers() {
		for _, binding := range server.GetPortBindings() {
			if binding.GetProtocol() == mierupb.TransportProtocol_UDP {
				return true
			}
		}
	}
	return false
}
