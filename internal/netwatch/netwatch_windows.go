package netwatch

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	startOnce sync.Once
	startErr  error
)

// Start 向系统登记网络变化通知，只生效一次，直到进程退出。
func Start(logf func(level, text string)) error {
	startOnce.Do(func() {
		sig, err := snapshot()
		if err != nil {
			startErr = err
			return
		}
		std.mu.Lock()
		std.logf = logf
		std.sig = sig
		std.online = sig != ""
		std.mu.Unlock()

		cb := windows.NewCallback(func(_, _, _ uintptr) uintptr {
			std.poke(false)
			return 0
		})
		var h1, h2 windows.Handle
		if err := windows.NotifyIpInterfaceChange(windows.AF_INET, cb, nil, false, &h1); err != nil {
			startErr = fmt.Errorf("登记网络变化通知失败：%w", err)
		} else if err := windows.NotifyUnicastIpAddressChange(windows.AF_INET, cb, nil, false, &h2); err != nil {
			_ = windows.CancelMibChangeNotify2(h1)
			startErr = fmt.Errorf("登记地址变化通知失败：%w", err)
		}
		if startErr != nil {
			// 收不到恢复通知就不能进入离线状态，否则会一直等下去。
			std.mu.Lock()
			std.online = true
			std.mu.Unlock()
			return
		}
		go std.run(snapshot, settle, settleMax)
		std.poke(false) // 补上读取快照和登记之间可能错过的变化
	})
	return startErr
}

// 物理上网接口的类型：以太网、PPP 拨号、WiFi、移动宽带。WinTun、Clash 等
// 虚拟网卡是 53，不在其中，所以我们自己建网卡不会触发重连。
func uplinkType(t uint32) bool {
	switch t {
	case 6, 23, 71, 243, 244:
		return true
	}
	return false
}

// snapshot 汇总所有带 IPv4 地址和网关的物理网卡，作为当前网络的标识。
func snapshot() (string, error) {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 << 10)
	for try := 0; try < 4; try++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if errors.Is(err, windows.ERROR_NO_DATA) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		var parts []string
		for a := first; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp || !uplinkType(a.IfType) ||
				(a.FirstGatewayAddress == nil && a.IfType != 23) {
				continue
			}
			var ips []string
			for u := a.FirstUnicastAddress; u != nil; u = u.Next {
				// 169.254.x.x 表示还没拿到地址。
				if ip := u.Address.IP(); ip != nil && !ip.IsLinkLocalUnicast() {
					ips = append(ips, ip.String())
				}
			}
			if len(ips) == 0 {
				continue
			}
			sort.Strings(ips)
			gw := ""
			if a.FirstGatewayAddress != nil {
				gw = a.FirstGatewayAddress.Address.IP().String()
			}
			parts = append(parts, fmt.Sprintf("%d|%s|%s", a.IfIndex, strings.Join(ips, ","), gw))
		}
		sort.Strings(parts)
		return strings.Join(parts, ";"), nil
	}
	return "", windows.ERROR_BUFFER_OVERFLOW
}
