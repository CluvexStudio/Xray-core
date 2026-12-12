//go:build !with_quic

package trusttunnel

import (
	"context"
	"net/http"

	C "github.com/sagernet/sing-box/constant"
)

func newHTTP3RoundTripper(ctx context.Context, options ClientOptions) (http.RoundTripper, error) {
	return nil, C.ErrQUICNotIncluded
}
