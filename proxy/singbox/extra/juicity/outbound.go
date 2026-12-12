package juicity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const Type = "juicity"

type Options struct {
	option.DialerOptions
	option.ServerOptions
	UUID                  string             `json:"uuid,omitempty"`
	Password              string             `json:"password,omitempty"`
	CongestionControl     string             `json:"congestion_control,omitempty"`
	PinnedCertChainSHA256 string             `json:"pinned_certchain_sha256,omitempty"`
	Network               option.NetworkList `json:"network,omitempty"`
	option.OutboundTLSOptionsContainer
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
	client *client
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	if options.Server == "" || options.ServerPort == 0 {
		return nil, E.New("juicity: missing server address")
	}
	userUUID, err := uuid.Parse(options.UUID)
	if err != nil {
		return nil, E.Cause(err, "juicity: invalid uuid")
	}
	switch options.CongestionControl {
	case "":
		options.CongestionControl = "bbr"
	case "bbr", "cubic", "new_reno":
	default:
		return nil, E.New("juicity: unknown congestion control: ", options.CongestionControl)
	}
	tlsOptions := common.PtrValueOrDefault(options.TLS)
	tlsOptions.Enabled = true
	if len(tlsOptions.ALPN) == 0 {
		tlsOptions.ALPN = []string{"h3"}
	}
	if tlsOptions.MinVersion == "" {
		tlsOptions.MinVersion = "1.3"
	}
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        tlsOptions,
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, err
	}
	if options.PinnedCertChainSHA256 != "" {
		pinned, err := decodeHash(options.PinnedCertChainSHA256)
		if err != nil {
			return nil, err
		}
		stdConfig, err := tlsConfig.STDConfig()
		if err != nil {
			return nil, E.Cause(err, "juicity: pinned_certchain_sha256 needs the go tls engine")
		}
		stdConfig.InsecureSkipVerify = true
		stdConfig.VerifyConnection = nil
		stdConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if !bytes.Equal(certChainHash(rawCerts), pinned) {
				return E.New("juicity: pinned certificate chain hash mismatch")
			}
			return nil
		}
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	quicConfig := &quic.Config{
		InitialStreamReceiveWindow:     2 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 32 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		KeepAlivePeriod:                10 * time.Second,
		HandshakeIdleTimeout:           8 * time.Second,
		DisablePathMTUDiscovery:        !(runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "darwin"),
	}
	qtls.ApplyQUICOptions(quicConfig, qtls.QUICOptions{
		IdleTimeout:             options.IdleTimeout.Build(),
		KeepAlivePeriod:         options.KeepAlivePeriod.Build(),
		StreamReceiveWindow:     options.StreamReceiveWindow.Value(),
		ConnectionReceiveWindow: options.ConnectionReceiveWindow.Value(),
		MaxConcurrentStreams:    options.MaxConcurrentStreams,
		InitialPacketSize:       options.InitialPacketSize,
		DisablePathMTUDiscovery: options.DisablePathMTUDiscovery,
	})
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(Type, tag, options.Network.Build(), options.DialerOptions),
		logger:  logger,
		client: &client{
			ctx:        ctx,
			dialer:     outboundDialer,
			server:     options.ServerOptions.Build(),
			tlsConfig:  tlsConfig,
			quicConfig: quicConfig,
			uuid:       userUUID,
			password:   options.Password,
			congestion: options.CongestionControl,
		},
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.dialConn(ctx, destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		return bufio.NewBindPacketConn(newPacketConn(h.client), destination), nil
	default:
		return nil, E.New("unsupported network: ", network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return newPacketConn(h.client), nil
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.client.reset()
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		return h.client.close(os.ErrClosed)
	})
	return nil
}

func decodeHash(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	for _, decode := range []func(string) ([]byte, error){
		base64.URLEncoding.DecodeString,
		base64.StdEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		hex.DecodeString,
	} {
		if hash, err := decode(value); err == nil && len(hash) == sha256.Size {
			return hash, nil
		}
	}
	return nil, E.New("juicity: invalid pinned_certchain_sha256")
}

func certChainHash(rawCerts [][]byte) []byte {
	var chainHash []byte
	for _, cert := range rawCerts {
		certHash := sha256.Sum256(cert)
		if chainHash == nil {
			chainHash = certHash[:]
			continue
		}
		next := sha256.Sum256(append(chainHash, certHash[:]...))
		chainHash = next[:]
	}
	return chainHash
}
