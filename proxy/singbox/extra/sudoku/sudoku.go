package sudoku

import (
	"context"
	"net"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/proxy/singbox/extra/sudoku/transport"
)

const Type = "sudoku"

type Options struct {
	option.DialerOptions
	option.ServerOptions
	Key                string           `json:"key"`
	AEADMethod         string           `json:"aead_method,omitempty"`
	PaddingMin         *int             `json:"padding_min,omitempty"`
	PaddingMax         *int             `json:"padding_max,omitempty"`
	TableType          string           `json:"table_type,omitempty"`
	EnablePureDownlink *bool            `json:"enable_pure_downlink,omitempty"`
	CustomTable        string           `json:"custom_table,omitempty"`
	CustomTables       []string         `json:"custom_tables,omitempty"`
	Multiplex          string           `json:"multiplex,omitempty"`
	HTTPMask           *HTTPMaskOptions `json:"http_mask,omitempty"`
}

type HTTPMaskOptions struct {
	Enabled   bool   `json:"enabled,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Host      string `json:"host,omitempty"`
	PathRoot  string `json:"path_root,omitempty"`
	Multiplex string `json:"multiplex,omitempty"`
	option.OutboundTLSOptionsContainer
}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, NewOutbound)
}

var _ adapter.InterfaceUpdateListener = (*Outbound)(nil)

type Outbound struct {
	outbound.Adapter
	logger    logger.ContextLogger
	client    *transport.Client
	tlsConfig tls.Config
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	if options.Server == "" {
		return nil, E.New("missing server address")
	}
	if options.ServerPort == 0 {
		return nil, E.New("missing server port")
	}
	if options.Key == "" {
		return nil, E.New("missing key")
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}

	defaultConf := transport.DefaultConfig()
	tableType, err := transport.NormalizeTableType(options.TableType)
	if err != nil {
		return nil, err
	}
	paddingMin, paddingMax := transport.ResolvePadding(options.PaddingMin, options.PaddingMax, defaultConf.PaddingMin, defaultConf.PaddingMax)
	enablePureDownlink := transport.DerefBool(options.EnablePureDownlink, defaultConf.EnablePureDownlink)

	disableHTTPMask := defaultConf.DisableHTTPMask
	httpMaskMode := defaultConf.HTTPMaskMode
	var httpMaskHost string
	var pathRoot string
	multiplex := defaultConf.Multiplex
	if mode := strings.TrimSpace(options.Multiplex); mode != "" {
		multiplex = mode
	}
	if hm := options.HTTPMask; hm != nil {
		disableHTTPMask = !hm.Enabled
		if hm.Mode != "" {
			httpMaskMode = hm.Mode
		}
		httpMaskHost = hm.Host
		pathRoot = strings.TrimSpace(hm.PathRoot)
		if mode := strings.TrimSpace(hm.Multiplex); mode != "" {
			multiplex = mode
		}
	}

	baseConf := transport.ProtocolConfig{
		ServerAddress:           options.ServerOptions.Build().String(),
		Key:                     options.Key,
		AEADMethod:              defaultConf.AEADMethod,
		PaddingMin:              paddingMin,
		PaddingMax:              paddingMax,
		EnablePureDownlink:      enablePureDownlink,
		HandshakeTimeoutSeconds: defaultConf.HandshakeTimeoutSeconds,
		DisableHTTPMask:         disableHTTPMask,
		HTTPMaskMode:            httpMaskMode,
		HTTPMaskHost:            httpMaskHost,
		HTTPMaskPathRoot:        pathRoot,
		Multiplex:               multiplex,
	}
	if options.AEADMethod != "" {
		baseConf.AEADMethod = options.AEADMethod
	}

	tables, err := transport.NewClientTablesWithCustomPatterns(transport.ClientAEADSeed(options.Key), tableType, options.CustomTable, options.CustomTables)
	if err != nil {
		return nil, E.Cause(err, "build table(s)")
	}
	if len(tables) == 1 {
		baseConf.Table = tables[0]
	} else {
		baseConf.Tables = tables
	}
	err = baseConf.Validate()
	if err != nil {
		return nil, err
	}

	var tlsConfig tls.Config
	if hm := options.HTTPMask; !disableHTTPMask && hm != nil && hm.TLS != nil && hm.TLS.Enabled {
		tlsConfig, err = tls.NewClientWithOptions(tls.ClientOptions{
			Context:        ctx,
			Logger:         logger,
			ServerAddress:  options.Server,
			Options:        *hm.TLS,
			DomainResolver: options.DomainResolver,
		})
		if err != nil {
			return nil, err
		}
		baseConf.HTTPMaskTLSEnabled = true
	}

	client, err := transport.NewClient(transport.ClientOptions{
		Dialer:    outboundDialer,
		TLSConfig: tlsConfig,
		Config:    baseConf,
	})
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:    logger,
		client:    client,
		tlsConfig: tlsConfig,
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.DialContext(ctx, N.NetworkTCP, destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		conn, err := h.client.DialContext(ctx, N.NetworkUDP, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(transport.NewUoTPacketConn(conn), destination), nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	conn, err := h.client.DialContext(ctx, N.NetworkUDP, destination)
	if err != nil {
		return nil, err
	}
	return bufio.NewBindPacketConn(transport.NewUoTPacketConn(conn), destination), nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		h.client.Close()
		return common.Close(h.tlsConfig)
	})
	return nil
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	err := h.client.ResetConnections()
	if err != nil {
		h.logger.ErrorContext(ctx, E.Cause(err, "reset connections"))
	}
}
