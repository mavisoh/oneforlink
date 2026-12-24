package underlay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/internal/platformdialer"
	"github.com/mythologyli/zju-connect/log"
)

// 本机开着 Clash/mihomo/FlClash 这类 fake-IP TUN 时，系统 DNS（以及被
// 劫持的 53 端口）会把 VPN 服务器域名解析成 198.18.0.0/15 的假地址。
// underlay 连接绑定在物理网卡上、绕过了 TUN，拿着假地址直连只会一直
// 超时。这里在拨号前把域名换成真实地址：系统解析得到真实 IPv4 就直接
// 用；得到 fake-IP 或解析失败时，改用绑定同一物理网卡的 HTTPS DNS。

const realAddrTTL = 30 * time.Minute

type realAddrEntry struct {
	ip      string
	expires time.Time
}

var (
	realAddrMu    sync.Mutex
	realAddrCache = map[string]realAddrEntry{}
	fakeIPWarned  = map[string]bool{}
)

// IsFakeIP reports whether ip lies in 198.18.0.0/15, the range Clash-style
// proxies hand out as fake-IP answers.
func IsFakeIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

// dohEndpoints are addressed by IP so that reaching them needs no DNS.
var dohEndpoints = []string{"https://223.5.5.5/resolve", "https://8.8.8.8/resolve"}

var lookupDoHFunc = lookupDoH

// realAddressResolution can be switched off by tests that dial fake hosts.
var realAddressResolution = true

func (d *Dialer) resolveRealAddress(ctx context.Context, address, interfaceName string) string {
	if !realAddressResolution {
		return address
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || net.ParseIP(host) != nil {
		return address
	}

	realAddrMu.Lock()
	if e, ok := realAddrCache[host]; ok && time.Now().Before(e.expires) {
		realAddrMu.Unlock()
		return net.JoinHostPort(e.ip, port)
	}
	realAddrMu.Unlock()

	var fake net.IP
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	ips, lookupErr := newUnderlayResolver(interfaceName, d.localDNSServer).LookupIPAddr(lookupCtx, host)
	cancel()
	if lookupErr == nil {
		for _, ip := range ips {
			v4 := ip.IP.To4()
			if v4 == nil {
				continue
			}
			if IsFakeIP(v4) {
				if fake == nil {
					fake = v4
				}
				continue
			}
			remember(host, v4.String())
			return net.JoinHostPort(v4.String(), port)
		}
		if fake == nil {
			// Only IPv6 (or nothing usable): keep the hostname untouched.
			return address
		}
	}

	real, dohErr := lookupDoHFunc(ctx, host, interfaceName)
	if real != nil {
		realAddrMu.Lock()
		warned := fakeIPWarned[host]
		fakeIPWarned[host] = true
		realAddrMu.Unlock()
		if !warned {
			if fake != nil {
				log.Printf("VPN server %s resolved to fake-IP %s by system DNS; using real address %s via HTTPS DNS", host, fake, real)
			} else {
				log.Printf("VPN server %s resolved via HTTPS DNS to %s (system DNS failed: %v)", host, real, lookupErr)
			}
		}
		remember(host, real.String())
		return net.JoinHostPort(real.String(), port)
	}
	if fake != nil {
		log.Printf("VPN server %s only resolves to fake-IP %s; HTTPS DNS failed: %v", host, fake, dohErr)
	}
	return address
}

func remember(host, ip string) {
	realAddrMu.Lock()
	realAddrCache[host] = realAddrEntry{ip: ip, expires: time.Now().Add(realAddrTTL)}
	realAddrMu.Unlock()
}

// lookupDoH queries public JSON DNS-over-HTTPS endpoints over the underlay
// interface, which bypasses the local TUN and its port-53 hijack.
func lookupDoH(ctx context.Context, host, interfaceName string) (net.IP, error) {
	dohCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	bound := &platformdialer.Dialer{InterfaceName: interfaceName}
	client := &http.Client{Transport: &http.Transport{
		DialContext:       bound.DialContext,
		ForceAttemptHTTP2: false,
	}}
	defer client.CloseIdleConnections()

	var lastErr error
	for _, endpoint := range dohEndpoints {
		req, err := http.NewRequestWithContext(dohCtx, http.MethodGet, endpoint+"?name="+url.QueryEscape(host)+"&type=A", nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTPS DNS returned HTTP %d", resp.StatusCode)
			continue
		}
		var out struct {
			Status int `json:"Status"`
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			lastErr = err
			continue
		}
		if out.Status != 0 {
			lastErr = fmt.Errorf("HTTPS DNS status %d", out.Status)
			continue
		}
		for _, answer := range out.Answer {
			if answer.Type != 1 {
				continue
			}
			if ip := net.ParseIP(answer.Data); ip != nil && ip.To4() != nil && !IsFakeIP(ip) {
				return ip.To4(), nil
			}
		}
		lastErr = errors.New("HTTPS DNS returned no A record")
	}
	if lastErr == nil {
		lastErr = errors.New("no HTTPS DNS endpoint available")
	}
	return nil, lastErr
}
