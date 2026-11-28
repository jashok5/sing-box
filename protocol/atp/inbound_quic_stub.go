//go:build !with_quic

package atp

import (
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
)

func (h *Inbound) startQUIC(scope *adapter.Scope) error {
	return C.ErrQUICNotIncluded
}
