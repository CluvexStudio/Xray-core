package extra

import (
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/xtls/xray-core/proxy/singbox/extra/juicity"
	"github.com/xtls/xray-core/proxy/singbox/extra/mieru"
	"github.com/xtls/xray-core/proxy/singbox/extra/shadowquic"
	"github.com/xtls/xray-core/proxy/singbox/extra/sudoku"
	"github.com/xtls/xray-core/proxy/singbox/extra/trusttunnel"
)

func Register(registry *outbound.Registry) {
	juicity.Register(registry)
	mieru.Register(registry)
	shadowquic.Register(registry)
	sudoku.Register(registry)
	trusttunnel.Register(registry)
}
