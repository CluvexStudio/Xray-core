package mieru

import (
	"strconv"
	"strings"

	mierutp "github.com/enfein/mieru/v3/apis/trafficpattern"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"google.golang.org/protobuf/proto"
)

type Options struct {
	option.DialerOptions
	option.ServerOptions
	ServerPorts    badoption.Listable[string] `json:"server_ports,omitempty"`
	Transport      string                     `json:"transport,omitempty"`
	Username       string                     `json:"username,omitempty"`
	Password       string                     `json:"password,omitempty"`
	Multiplexing   string                     `json:"multiplexing,omitempty"`
	HandshakeMode  string                     `json:"handshake_mode,omitempty"`
	TrafficPattern string                     `json:"traffic_pattern,omitempty"`
	MTU            uint32                     `json:"mtu,omitempty"`
}

func buildProfile(tag string, options Options) (*mierupb.ClientProfile, error) {
	if options.Server == "" {
		return nil, E.New("mieru: missing server address")
	}
	if options.Username == "" {
		return nil, E.New("mieru: missing username")
	}
	if options.Password == "" {
		return nil, E.New("mieru: missing password")
	}
	transport, err := parseTransport(options.Transport)
	if err != nil {
		return nil, err
	}
	server := &mierupb.ServerEndpoint{}
	if options.ServerIsDomain() {
		server.DomainName = proto.String(options.Server)
	} else {
		server.IpAddress = proto.String(options.Server)
	}
	if options.ServerPort != 0 {
		server.PortBindings = append(server.PortBindings, &mierupb.PortBinding{
			Port:     proto.Int32(int32(options.ServerPort)),
			Protocol: transport.Enum(),
		})
	}
	for _, ports := range options.ServerPorts {
		portRange, err := parsePortRange(ports)
		if err != nil {
			return nil, err
		}
		server.PortBindings = append(server.PortBindings, &mierupb.PortBinding{
			PortRange: proto.String(portRange),
			Protocol:  transport.Enum(),
		})
	}
	if len(server.PortBindings) == 0 {
		return nil, E.New("mieru: missing server_port or server_ports")
	}
	if tag == "" {
		tag = Type
	}
	profile := &mierupb.ClientProfile{
		ProfileName: proto.String(tag),
		User: &mierupb.User{
			Name:     proto.String(options.Username),
			Password: proto.String(options.Password),
		},
		Servers: []*mierupb.ServerEndpoint{server},
	}
	if options.MTU != 0 {
		profile.Mtu = proto.Int32(int32(options.MTU))
	}
	if options.Multiplexing != "" {
		level, err := parseEnum("multiplexing", options.Multiplexing, "MULTIPLEXING_", mierupb.MultiplexingLevel_value)
		if err != nil {
			return nil, err
		}
		profile.Multiplexing = &mierupb.MultiplexingConfig{Level: mierupb.MultiplexingLevel(level).Enum()}
	}
	if options.HandshakeMode != "" {
		mode, err := parseEnum("handshake_mode", options.HandshakeMode, "HANDSHAKE_", mierupb.HandshakeMode_value)
		if err != nil {
			return nil, err
		}
		profile.HandshakeMode = mierupb.HandshakeMode(mode).Enum()
	}
	if options.TrafficPattern != "" {
		pattern, err := mierutp.Decode(options.TrafficPattern)
		if err != nil {
			return nil, E.Cause(err, "mieru: decode traffic_pattern")
		}
		err = mierutp.Validate(pattern)
		if err != nil {
			return nil, E.Cause(err, "mieru: invalid traffic_pattern")
		}
		profile.TrafficPattern = pattern
	}
	return profile, nil
}

func parseTransport(transport string) (mierupb.TransportProtocol, error) {
	switch strings.ToUpper(strings.TrimSpace(transport)) {
	case "", "TCP":
		return mierupb.TransportProtocol_TCP, nil
	case "UDP":
		return mierupb.TransportProtocol_UDP, nil
	}
	return 0, E.New("mieru: unknown transport: ", transport)
}

func parsePortRange(ports string) (string, error) {
	ports = strings.TrimSpace(ports)
	separator := strings.IndexAny(ports, "-:")
	if separator < 0 {
		port, err := parsePort(ports)
		if err != nil {
			return "", err
		}
		return strconv.Itoa(port) + "-" + strconv.Itoa(port), nil
	}
	begin, err := parsePort(ports[:separator])
	if err != nil {
		return "", err
	}
	end, err := parsePort(ports[separator+1:])
	if err != nil {
		return "", err
	}
	if begin > end {
		return "", E.New("mieru: invalid port range: ", ports)
	}
	return strconv.Itoa(begin) + "-" + strconv.Itoa(end), nil
}

func parsePort(port string) (int, error) {
	value, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil || value < 1 || value > 65535 {
		return 0, E.New("mieru: invalid port: ", port)
	}
	return value, nil
}

func parseEnum(name string, value string, prefix string, values map[string]int32) (int32, error) {
	key := strings.ToUpper(strings.TrimSpace(value))
	if !strings.HasPrefix(key, prefix) {
		key = prefix + key
	}
	number, loaded := values[key]
	if !loaded {
		return 0, E.New("mieru: unknown ", name, ": ", value)
	}
	return number, nil
}
