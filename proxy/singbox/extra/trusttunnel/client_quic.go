//go:build with_quic

package trusttunnel

import (
	"context"
	stdtls "crypto/tls"
	"net/http"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	qtls "github.com/sagernet/sing-quic"
	congestion_meta1 "github.com/sagernet/sing-quic/congestion_meta1"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

func newHTTP3RoundTripper(ctx context.Context, options ClientOptions) (http.RoundTripper, error) {
	setCongestion, err := congestionControl(ctx, options.CongestionControl)
	if err != nil {
		return nil, err
	}
	if len(options.TLSConfig.NextProtos()) == 0 {
		options.TLSConfig.SetNextProtos([]string{http3.NextProtoH3})
	}
	return &http3.Transport{
		QUICConfig: &quic.Config{
			MaxIdleTimeout:          DefaultSessionTimeout * 2,
			KeepAlivePeriod:         DefaultHealthCheckTimeout,
			DisablePathMTUDiscovery: options.DisablePathMTUDiscovery,
		},
		Dial: func(ctx context.Context, addr string, _ *stdtls.Config, config *quic.Config) (*quic.Conn, error) {
			udpConn, err := options.Dialer.DialContext(ctx, N.NetworkUDP, options.Server)
			if err != nil {
				return nil, err
			}
			conn, err := qtls.DialEarly(ctx, udpConn, options.TLSConfig, config, nil)
			if err != nil {
				_ = udpConn.Close()
				return nil, err
			}
			setCongestion(conn)
			return conn, nil
		},
	}, nil
}

func congestionControl(ctx context.Context, name string) (func(conn *quic.Conn), error) {
	timeFunc := ntp.TimeFuncFromContext(ctx)
	if timeFunc == nil {
		timeFunc = time.Now
	}
	switch name {
	case "", "bbr":
		return func(conn *quic.Conn) {
			conn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(conn.InitialPacketSize(), congestion_meta2.ProfileStandard))
		}, nil
	case "cubic":
		return func(conn *quic.Conn) {
			conn.SetCongestionControl(congestion_meta1.NewCubicSender(congestion_meta1.DefaultClock{TimeFunc: timeFunc}, conn.InitialPacketSize(), false))
		}, nil
	case "reno", "new_reno":
		return func(conn *quic.Conn) {
			conn.SetCongestionControl(congestion_meta1.NewCubicSender(congestion_meta1.DefaultClock{TimeFunc: timeFunc}, conn.InitialPacketSize(), true))
		}, nil
	}
	return nil, E.New("trusttunnel: unknown congestion controller: ", name)
}
