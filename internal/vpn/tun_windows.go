//go:build windows

package vpn

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	atrust "github.com/mythologyli/zju-connect/client/atrust"
	"github.com/mythologyli/zju-connect/resolve"
	"github.com/mythologyli/zju-connect/service"
	ztun "github.com/mythologyli/zju-connect/stack/tun"

	"github.com/oneforlink/oneforlink/internal/tunnel"
)

// startGlobalMode 在管理员权限下为已建立的 aTrust 会话创建虚拟网卡。
func (e *Engine) startGlobalMode(c *atrust.Client) (tunSession, error) {
	if !tunnel.IsElevated() {
		return nil, fmt.Errorf("需要管理员权限")
	}
	return startATrustTUN(c, e.logf)
}

// atrustTUN 是 aTrust 的“官方客户端同款”全局模式：WinTun 虚拟网卡 +
// zju-connect 的用户态转发栈，系统按资源列表把流量直接送进虚拟网卡。
// 与 TCP 隧道模式相比，浏览器/任意程序无需配置代理即可访问校内资源。
type atrustTUN struct {
	stack    *ztun.Stack
	resolver *resolve.Resolver
	dns      *dns.Server
	ip       string

	closeOnce sync.Once
}

func startATrustTUN(c *atrust.Client, logf func(level, format string, args ...any)) (*atrustTUN, error) {
	ip, err := c.IP()
	if err != nil {
		return nil, fmt.Errorf("读取虚拟 IP 失败：%w", err)
	}
	if ip.To4() == nil {
		return nil, fmt.Errorf("虚拟 IP 不是 IPv4：%v", ip)
	}

	ipResources, err := c.IPResources()
	if err != nil {
		return nil, fmt.Errorf("读取 IP 资源失败：%w", err)
	}
	domainResources, err := c.DomainResources()
	if err != nil {
		return nil, fmt.Errorf("读取域名资源失败：%w", err)
	}
	dnsResource, _ := c.DNSResource()
	ipSet, _ := c.IPSet()

	remoteDNS, _ := c.DNSServer()
	remoteDNS = strings.TrimSpace(remoteDNS)
	useRemoteDNS := remoteDNS != "" && net.ParseIP(remoteDNS) != nil
	if !useRemoteDNS {
		remoteDNS = "223.5.5.5"
	}
	secondaryDNS := "114.114.114.114"
	if servers, serr := c.DNSServers(); serr == nil {
		for _, s := range servers {
			s = strings.TrimSpace(s)
			if s != "" && s != remoteDNS && net.ParseIP(s) != nil {
				secondaryDNS = s
				break
			}
		}
	}

	stack, err := ztun.NewStackNamed(c, true, false, ipResources, ztun.OneForLinkATrustName, ztun.OneForLinkATrustGUID)
	if err != nil {
		return nil, fmt.Errorf("创建虚拟网卡失败：%w", err)
	}

	resolver := resolve.NewResolver(stack, remoteDNS, secondaryDNS, 3600, domainResources, dnsResource, useRemoteDNS)
	localDNS := service.NewDnsServer(resolver, []string{remoteDNS, secondaryDNS})
	stack.SetupResolve(localDNS)
	stack.SetupIPPool(resolver.IPPool)

	var routes []string
	if ipSet != nil {
		for _, prefix := range ipSet.Prefixes() {
			if prefix.IP().Is4() {
				routes = append(routes, prefix.String())
			}
		}
	}
	// 资源列表通常有几百条前缀。CreateIpForwardEntry2 单次调用要进入
	// 内核路由表，串行执行会让“连接”多等十几秒；路由之间互不依赖，
	// 用小型工作池并发安装，既保持精确分流，又把等待压到最低。
	routeStart := time.Now()
	if failed := addRoutesConcurrent(stack, routes, 32); failed > 0 {
		logf("warn", "aTrust 路由安装完成：%d 条，其中 %d 条失败，用时 %s", len(routes), failed, time.Since(routeStart).Round(time.Millisecond))
	} else {
		logf("info", "aTrust 路由安装完成：%d 条，用时 %s", len(routes), time.Since(routeStart).Round(time.Millisecond))
	}

	go stack.Run()

	t := &atrustTUN{stack: stack, resolver: resolver, ip: ip.To4().String()}

	// Windows 会把发往虚拟网卡的 DNS 查询投递到该网卡 IP 的 53 端口。
	// 绑定失败不影响 L3 数据面（适配器 DNS 已被指到本机 TUN IP），
	// 但域名解析会退化，所以只记录告警。
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		resp, herr := localDNS.HandleDnsMsg(ctx, req)
		if herr != nil || resp == nil {
			resp = new(dns.Msg)
			resp.SetRcode(req, dns.RcodeServerFailure)
		}
		_ = w.WriteMsg(resp)
	})
	srv := &dns.Server{Addr: net.JoinHostPort(t.ip, "53"), Net: "udp", Handler: mux}
	pc, lerr := net.ListenPacket("udp4", srv.Addr)
	if lerr != nil {
		logf("warn", "TUN DNS 监听 %s:53 失败（域名解析可能不可用）：%v", t.ip, lerr)
	} else {
		srv.PacketConn = pc
		t.dns = srv
		go func() {
			if serr := srv.ActivateAndServe(); serr != nil && !t.isClosed() {
				logf("warn", "TUN DNS 服务退出：%v", serr)
			}
		}()
	}

	logf("info", "aTrust 全局模式已启用（虚拟网卡 %s，地址 %s，%d 条路由）", ztun.OneForLinkATrustName, t.ip, len(routes))
	return t, nil
}

// addRoutesConcurrent 并发安装拆分路由。每个 AddRoute 都是独立的
// CreateIpForwardEntry2 调用，不共享可变状态，因此可以用工作池。
// 返回失败的条数（日志里只按数量汇总，避免几百条告警刷屏）。
func addRoutesConcurrent(stack *ztun.Stack, routes []string, workers int) int {
	if len(routes) == 0 {
		return 0
	}
	if workers > len(routes) {
		workers = len(routes)
	}
	if workers < 1 {
		workers = 1
	}
	ch := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	failed := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for prefix := range ch {
				if err := stack.AddRoute(prefix); err != nil {
					mu.Lock()
					failed++
					mu.Unlock()
				}
			}
		}()
	}
	for _, prefix := range routes {
		ch <- prefix
	}
	close(ch)
	wg.Wait()
	return failed
}

func (t *atrustTUN) isClosed() bool { return t.stack == nil || t.stack.Closed() }

func (t *atrustTUN) Close() {
	t.closeOnce.Do(func() {
		if t.dns != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = t.dns.ShutdownContext(ctx)
			cancel()
		}
		if t.resolver != nil {
			t.resolver.Close()
		}
		if t.stack != nil {
			t.stack.Close()
		}
	})
}
