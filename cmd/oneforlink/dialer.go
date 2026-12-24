package main

import (
	"context"
	"fmt"
	"net"

	"github.com/oneforlink/oneforlink/internal/easyconnect"
	"github.com/oneforlink/oneforlink/internal/proxy"
	"github.com/oneforlink/oneforlink/internal/univpn"
	"github.com/oneforlink/oneforlink/internal/vpn"
)

// serviceDialer routes each destination to the service that owns it:
//   - destinations inside the configured UniVPN subnets go through the native
//     L2TP/PPP stack;
//   - destinations owned by EasyConnect (configured subnets or resources
//     the server pushed) go through its TCP tunnel;
//   - everything else goes through the aTrust TCP tunnel (with the existing
//     direct fallback for unmatched resources).
//
// All three services can be connected at the same time. When several
// channels claim a target, UniVPN wins over EasyConnect, which wins
// over aTrust.
type serviceDialer struct {
	atrust *vpn.Engine
	uni    *univpn.Manager
	ec     *easyconnect.Manager
}

func (d *serviceDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	uniOwned := d.uni != nil && d.uni.OwnsTarget(host)
	if uniOwned && d.uni.Connected() {
		return d.uni.DialContext(ctx, network, addr)
	}
	ecOwned := d.ec != nil && d.ec.OwnsTarget(host)
	if ecOwned && d.ec.Connected() {
		return d.ec.DialContext(ctx, network, addr)
	}

	conn, err := d.atrust.DialContext(ctx, network, addr)
	if err == nil {
		return conn, nil
	}
	if uniOwned {
		if d.uni.Connected() {
			return d.uni.DialContext(ctx, network, addr)
		}
		return nil, fmt.Errorf("目标 %s 属于 UniVPN 网段，但 UniVPN 未连接（aTrust：%v）", host, err)
	}
	if ecOwned {
		if d.ec.Connected() {
			return d.ec.DialContext(ctx, network, addr)
		}
		return nil, fmt.Errorf("目标 %s 属于 EasyConnect 网段/资源，但 EasyConnect 未连接（aTrust：%v）", host, err)
	}
	return nil, err
}

var _ proxy.Dialer = (*serviceDialer)(nil)
