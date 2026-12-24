package vpn

import (
	atrust "github.com/mythologyli/zju-connect/client/atrust"
	"github.com/mythologyli/zju-connect/underlay"

	"github.com/oneforlink/oneforlink/internal/cfg"
)

type AuthKind struct {
	AuthType    string `json:"authType"`
	LoginDomain string `json:"loginDomain"`
	AuthName    string `json:"authName"`
}

// AuthInfo 查询服务器支持的认证方式。
func AuthInfo(c cfg.Config) ([]AuthKind, error) {
	d, err := underlay.New(underlay.Options{AutoDetect: true})
	if err != nil {
		return nil, err
	}
	defer d.Close()
	list, err := atrust.GetAuthInfoList(c.Server.Address, c.Server.Port, "", true, "", "")
	if err != nil {
		return nil, err
	}
	out := make([]AuthKind, 0, len(list))
	for _, a := range list {
		out = append(out, AuthKind{AuthType: a.AuthType, LoginDomain: a.LoginDomain, AuthName: a.AuthName})
	}
	return out, nil
}
