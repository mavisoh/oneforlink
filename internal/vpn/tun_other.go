//go:build !windows

package vpn

import (
	"errors"

	atrust "github.com/mythologyli/zju-connect/client/atrust"
)

func (e *Engine) startGlobalMode(c *atrust.Client) (tunSession, error) {
	_ = c
	return nil, errors.New("全局 TUN 模式仅支持 Windows")
}
