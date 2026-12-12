package trusttunnel

import (
	"context"
	"net"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const Type = "trusttunnel"

type Options struct {
	option.DialerOptions
	option.ServerOptions
	option.OutboundTLSOptionsContainer
	Username                string             `json:"username,omitempty"`
	Password                string             `json:"password,omitempty"`
	Network                 option.NetworkList `json:"network,omitempty"`
	HealthCheck             bool               `json:"health_check,omitempty"`
	QUIC                    bool               `json:"quic,omitempty"`
	CongestionController    string             `json:"congestion_controller,omitempty"`
	DisablePathMTUDiscovery bool               `json:"disable_path_mtu_discovery,omitempty"`
	Multiplex               *MultiplexOptions  `json:"multiplex,omitempty"`
}

type MultiplexOptions struct {
	Enabled        bool `json:"enabled,omitempty"`
	MaxConnections int  `json:"max_connections,omitempty"`
	MinStreams     int  `json:"min_streams,omitempty"`
	MaxStreams     int  `json:"max_streams,omitempty"`
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger    log.ContextLogger
	dnsRouter adapter.DNSRouter
	client    Dialer
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
	})
	if err != nil {
		return nil, err
	}
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        common.PtrValueOrDefault(options.TLS),
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, err
	}
	clientOptions := ClientOptions{
		Dialer:                  outboundDialer,
		TLSConfig:               tlsConfig,
		Server:                  options.ServerOptions.Build(),
		Username:                options.Username,
		Password:                options.Password,
		QUIC:                    options.QUIC,
		DisablePathMTUDiscovery: options.DisablePathMTUDiscovery,
		CongestionControl:       options.CongestionController,
		HealthCheck:             options.HealthCheck,
	}
	var client Dialer
	if options.Multiplex != nil && options.Multiplex.Enabled {
		clientOptions.MaxConnections = options.Multiplex.MaxConnections
		clientOptions.MinStreams = options.Multiplex.MinStreams
		clientOptions.MaxStreams = options.Multiplex.MaxStreams
		client, err = NewMultiplexClient(ctx, clientOptions)
	} else {
		client, err = NewClient(ctx, clientOptions)
	}
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(Type, tag, options.Network.Build(), options.DialerOptions),
		logger:    logger,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		client:    client,
	}, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(h.client.Close)
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.Dial(ctx, destination.String())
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

func (h *Outbound) listenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	var origin M.Socksaddr
	if destination.IsFqdn() {
		if h.dnsRouter == nil {
			return nil, E.New("trusttunnel: no DNS router to resolve ", destination.Fqdn)
		}
		addresses, err := h.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		if len(addresses) == 0 {
			return nil, E.New("trusttunnel: no address for ", destination.Fqdn)
		}
		origin = M.SocksaddrFrom(addresses[0], destination.Port)
	}
	packetConn, err := h.client.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	if origin.IsValid() {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), origin, destination), nil
	}
	return packetConn, nil
}
