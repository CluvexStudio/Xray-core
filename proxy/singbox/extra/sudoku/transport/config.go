package transport

import (
	"fmt"
	"strings"

	"github.com/xtls/xray-core/proxy/singbox/extra/sudoku/transport/obfs/sudoku"
)

type ProtocolConfig struct {
	ServerAddress string

	Key string

	AEADMethod string

	Table *sudoku.Table

	Tables []*sudoku.Table

	PaddingMin int
	PaddingMax int

	EnablePureDownlink bool

	TargetAddress string

	HandshakeTimeoutSeconds int

	DisableHTTPMask bool

	HTTPMaskMode string

	HTTPMaskTLSEnabled bool

	HTTPMaskHost string

	HTTPMaskPathRoot string

	Multiplex string

	HTTPMaskMultiplex string
}

func (c *ProtocolConfig) Validate() error {
	if c.Table == nil && len(c.Tables) == 0 {
		return fmt.Errorf("table cannot be nil (or provide tables)")
	}
	for i, t := range c.Tables {
		if t == nil {
			return fmt.Errorf("tables[%d] cannot be nil", i)
		}
	}

	if c.Key == "" {
		return fmt.Errorf("key cannot be empty")
	}

	switch c.AEADMethod {
	case "aes-128-gcm", "chacha20-poly1305", "none":
	default:
		return fmt.Errorf("invalid aead-method: %s, must be one of: aes-128-gcm, chacha20-poly1305, none", c.AEADMethod)
	}

	if c.PaddingMin < 0 || c.PaddingMin > 100 {
		return fmt.Errorf("padding-min must be between 0 and 100, got %d", c.PaddingMin)
	}
	if c.PaddingMax < 0 || c.PaddingMax > 100 {
		return fmt.Errorf("padding-max must be between 0 and 100, got %d", c.PaddingMax)
	}
	if c.PaddingMax < c.PaddingMin {
		return fmt.Errorf("padding-max (%d) must be >= padding-min (%d)", c.PaddingMax, c.PaddingMin)
	}

	if c.HandshakeTimeoutSeconds < 0 {
		return fmt.Errorf("handshake-timeout must be >= 0, got %d", c.HandshakeTimeoutSeconds)
	}

	switch strings.ToLower(strings.TrimSpace(c.HTTPMaskMode)) {
	case "", "legacy", "stream", "poll", "auto", "ws":
	default:
		return fmt.Errorf("invalid http-mask-mode: %s, must be one of: legacy, stream, poll, auto, ws", c.HTTPMaskMode)
	}

	if v := strings.TrimSpace(c.HTTPMaskPathRoot); v != "" {
		v = strings.Trim(v, "/")
		if v == "" || strings.Contains(v, "/") {
			return fmt.Errorf("invalid http-mask-path-root: must be a single path segment")
		}
		for i := 0; i < len(v); i++ {
			ch := v[i]
			switch {
			case ch >= 'a' && ch <= 'z':
			case ch >= 'A' && ch <= 'Z':
			case ch >= '0' && ch <= '9':
			case ch == '_' || ch == '-':
			default:
				return fmt.Errorf("invalid http-mask-path-root: contains invalid character %q", ch)
			}
		}
	}

	if _, err := NormalizeMultiplexMode(c.Multiplex); err != nil {
		return fmt.Errorf("invalid multiplex: %w", err)
	}
	if _, err := NormalizeMultiplexMode(c.HTTPMaskMultiplex); err != nil {
		return fmt.Errorf("invalid http-mask-multiplex: %w", err)
	}

	return nil
}

func (c *ProtocolConfig) ValidateClient() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.ServerAddress == "" {
		return fmt.Errorf("server address cannot be empty")
	}
	if c.TargetAddress == "" {
		return fmt.Errorf("target address cannot be empty")
	}
	return nil
}

func DefaultConfig() *ProtocolConfig {
	return &ProtocolConfig{
		AEADMethod:              "chacha20-poly1305",
		PaddingMin:              10,
		PaddingMax:              30,
		EnablePureDownlink:      true,
		HandshakeTimeoutSeconds: 5,
		HTTPMaskMode:            "legacy",
		Multiplex:               "off",
	}
}

func NormalizeMultiplexMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "off":
		return "off", nil
	case "auto":
		return "auto", nil
	case "on":
		return "on", nil
	default:
		return "", fmt.Errorf("%q, must be one of: off, auto, on", mode)
	}
}

func (c *ProtocolConfig) MultiplexMode() string {
	if c == nil {
		return "off"
	}
	for _, mode := range []string{c.HTTPMaskMultiplex, c.Multiplex} {
		if strings.TrimSpace(mode) == "" {
			continue
		}
		normalized, err := NormalizeMultiplexMode(mode)
		if err == nil {
			return normalized
		}
		return "off"
	}
	return "off"
}

func (c *ProtocolConfig) SessionMuxEnabled() bool {
	return c.MultiplexMode() == "on"
}

func DerefInt(v *int, def int) int {
	if v == nil {
		return def
	}
	return *v
}

func DerefBool(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func ResolvePadding(min, max *int, defMin, defMax int) (int, int) {
	paddingMin := DerefInt(min, defMin)
	paddingMax := DerefInt(max, defMax)
	switch {
	case min == nil && max != nil && paddingMax < paddingMin:
		paddingMin = paddingMax
	case max == nil && min != nil && paddingMax < paddingMin:
		paddingMax = paddingMin
	}
	return paddingMin, paddingMax
}

func NormalizeTableType(tableType string) (string, error) {
	normalized, err := sudoku.NormalizeASCIIMode(tableType)
	if err != nil {
		return "", fmt.Errorf("table-type must be prefer_ascii, prefer_entropy, up_ascii_down_entropy, or up_entropy_down_ascii")
	}
	return normalized, nil
}

func (c *ProtocolConfig) tableCandidates() []*sudoku.Table {
	if c == nil {
		return nil
	}
	if len(c.Tables) > 0 {
		return c.Tables
	}
	if c.Table != nil {
		return []*sudoku.Table{c.Table}
	}
	return nil
}
