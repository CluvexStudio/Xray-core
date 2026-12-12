package shadowquic

import (
	"context"
	"net"

	"github.com/metacubex/jls-quic-go"
	tls "github.com/metacubex/jls-tls"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

const Type = "shadowquic"

const (
	defaultStreamReceiveWindow     = 15728640
	defaultConnectionReceiveWindow = 67108864
	defaultMaxOpenStreams          = 1024
	defaultMaxDatagramFrameSize    = 1400
	defaultInitialPacketSize       = 1300
)

type Options struct {
	option.DialerOptions
	option.ServerOptions
	Username             string                     `json:"username,omitempty"`
	Password             string                     `json:"password,omitempty"`
	ServerName           string                     `json:"server_name,omitempty"`
	ALPN                 badoption.Listable[string] `json:"alpn,omitempty"`
	ZeroRTT              bool                       `json:"zero_rtt,omitempty"`
	UDPOverStream        bool                       `json:"udp_over_stream,omitempty"`
	CongestionControl    string                     `json:"congestion_control,omitempty"`
	QUICVersions         badoption.Listable[string] `json:"quic_versions,omitempty"`
	MaxDatagramFrameSize int                        `json:"max_datagram_frame_size,omitempty"`
	Network              option.NetworkList         `json:"network,omitempty"`
	option.QUICOptions
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, NewOutbound)
}

var (
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.Lifecycle               = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger logger.ContextLogger
	client *Client
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	if options.Server == "" || options.ServerPort == 0 {
		return nil, E.New("shadowquic: missing server address")
	}
	if options.Username == "" || options.Password == "" {
		return nil, E.New("shadowquic: missing username or password")
	}
	switch options.CongestionControl {
	case "":
		options.CongestionControl = "bbr"
	case "bbr", "cubic", "new_reno":
	default:
		return nil, E.New("shadowquic: unknown congestion control: ", options.CongestionControl)
	}
	serverName := options.ServerName
	if serverName == "" {
		serverName = options.Server
	}
	tlsConfig := &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h3"},
		JLSConfig: &tls.JLSConfig{
			Enable: true,
			User: tls.JLSUser{
				Username: options.Username,
				Password: options.Password,
			},
		},
	}
	if timeFunc := ntp.TimeFuncFromContext(ctx); timeFunc != nil {
		tlsConfig.Time = timeFunc
	}
	if len(options.ALPN) > 0 {
		tlsConfig.NextProtos = options.ALPN
	}
	if options.ZeroRTT {
		tlsConfig.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	}
	versions := DefaultQUICVersions()
	if len(options.QUICVersions) > 0 {
		parsed, err := ParseQUICVersions(options.QUICVersions)
		if err != nil {
			return nil, err
		}
		versions = parsed
	}
	quicConfig := &quic.Config{
		Versions:                       versions,
		InitialStreamReceiveWindow:     defaultStreamReceiveWindow / 10,
		MaxStreamReceiveWindow:         defaultStreamReceiveWindow,
		InitialConnectionReceiveWindow: defaultConnectionReceiveWindow / 10,
		MaxConnectionReceiveWindow:     defaultConnectionReceiveWindow,
		MaxIncomingStreams:             defaultMaxOpenStreams,
		MaxIncomingUniStreams:          defaultMaxOpenStreams,
		MaxDatagramFrameSize:           defaultMaxDatagramFrameSize,
		InitialPacketSize:              defaultInitialPacketSize,
		DisablePathMTUDiscovery:        options.DisablePathMTUDiscovery,
		EnableDatagrams:                true,
	}
	if window := options.StreamReceiveWindow.Value(); window > 0 {
		quicConfig.InitialStreamReceiveWindow = window
		quicConfig.MaxStreamReceiveWindow = window
	}
	if window := options.ConnectionReceiveWindow.Value(); window > 0 {
		quicConfig.InitialConnectionReceiveWindow = window
		quicConfig.MaxConnectionReceiveWindow = window
	}
	if options.MaxConcurrentStreams > 0 {
		quicConfig.MaxIncomingStreams = int64(options.MaxConcurrentStreams)
		quicConfig.MaxIncomingUniStreams = int64(options.MaxConcurrentStreams)
	}
	if options.MaxDatagramFrameSize > 0 {
		quicConfig.MaxDatagramFrameSize = int64(options.MaxDatagramFrameSize)
	}
	if options.InitialPacketSize > 0 {
		quicConfig.InitialPacketSize = uint16(options.InitialPacketSize)
	}
	if period := options.KeepAlivePeriod.Build(); period > 0 {
		quicConfig.KeepAlivePeriod = period
	}
	if timeout := options.IdleTimeout.Build(); timeout > 0 {
		quicConfig.MaxIdleTimeout = timeout
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	server := options.ServerOptions.Build()
	early := options.ZeroRTT
	client := NewClient(&ClientOption{
		Context:              ctx,
		UDPOverStream:        options.UDPOverStream,
		CongestionController: options.CongestionControl,
		Dial: func(ctx context.Context) (*quic.Conn, error) {
			return dialQUIC(ctx, outboundDialer, server, tlsConfig, quicConfig, early)
		},
	})
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, options.Network.Build(), options.DialerOptions),
		logger:  logger,
		client:  client,
	}, nil
}

func dialQUIC(ctx context.Context, dialer N.Dialer, server M.Socksaddr, tlsConfig *tls.Config, quicConfig *quic.Config, early bool) (*quic.Conn, error) {
	udpConn, err := dialer.DialContext(ctx, N.NetworkUDP, server)
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{Conn: bufio.NewUnbindPacketConn(udpConn)}
	transport.SetCreatedConn(true)
	transport.SetSingleUse(true)
	var quicConn *quic.Conn
	if early {
		quicConn, err = transport.DialEarly(ctx, udpConn.RemoteAddr(), tlsConfig, quicConfig)
	} else {
		quicConn, err = transport.Dial(ctx, udpConn.RemoteAddr(), tlsConfig, quicConfig)
	}
	if err != nil {
		_ = transport.Close()
		_ = udpConn.Close()
		return nil, E.Cause(err, "shadowquic: open connection")
	}
	return quicConn, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.DialContext(ctx, destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		packetConn, err := h.client.ListenPacket(ctx)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(packetConn, destination), nil
	default:
		return nil, E.New("unsupported network: ", network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.client.ListenPacket(ctx)
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.client.Reset()
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		return h.client.Close()
	})
	return nil
}
