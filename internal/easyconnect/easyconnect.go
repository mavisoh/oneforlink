// Package easyconnect is OneForLink's Sangfor EasyConnect (SSL VPN)
// channel. The wire protocol itself — login (TwfID), token, resource
// list, TCP tunnel and L3 tunnel — is provided by the vendored
// zju-connect easyconnect client (third_party/zju-connect, AGPL-3.0);
// this package adapts it to OneForLink's config, routing and UI, the
// same way internal/univpn adapts the native L2TP/PPP stack.
//
// Server, account and subnets are entirely user-configured; nothing is
// preset for any school. Current limits (see README roadmap): password
// login (+ optional TOTP secret / SMS code prompt), TCP-tunnel dialing
// for the proxy/forwards, and an experimental WinTun L3 mode when the
// server allocates a virtual IP and subnets are configured. CAS/OAuth
// external login, client certificates and graphical captchas are not
// wired up yet.
package easyconnect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	zclient "github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/authchallenge"
	zec "github.com/mythologyli/zju-connect/client/easyconnect"
	"github.com/mythologyli/zju-connect/underlay"

	"github.com/oneforlink/oneforlink/internal/cfg"
	"github.com/oneforlink/oneforlink/internal/protocol"
	"github.com/oneforlink/oneforlink/internal/tunnel"
)

type State string

const (
	StateNotInstalled  State = "not-installed"
	StateStopped       State = "stopped"
	StateConnecting    State = "connecting"
	StateConnected     State = "connected"
	StateDisconnecting State = "disconnecting"
	StateError         State = "error"
)

// Status is the JSON shape consumed by the web UI (mirrors univpn.Status).
type Status struct {
	State     State     `json:"state"`
	Message   string    `json:"message"`
	Installed bool      `json:"installed"`
	Connected bool      `json:"connected"`
	VirtualIP string    `json:"virtualIP"`
	Routes    []string  `json:"routes"`
	Since     time.Time `json:"since"`
	Error     string    `json:"error,omitempty"`
	Server    string    `json:"server,omitempty"`
	Username  string    `json:"username,omitempty"`
	// Mode 为 "tun" 表示正在通过 WinTun 虚拟网卡承载系统流量，
	// "proxy" 表示只提供本机代理/端口转发拨号。
	Mode string `json:"mode,omitempty"`
	// TCPOnly 表示服务端未分配虚拟 IP，只能用 TCP 隧道。
	TCPOnly bool `json:"tcpOnly,omitempty"`
}

// AskCodeFunc prompts the user for an SMS/TOTP code during login.
type AskCodeFunc func(message string, canSkip bool) (code string, skip bool, err error)

type Manager struct {
	store   *cfg.Store
	emit    func(Status)
	logf    func(level, text string)
	askCode AskCodeFunc

	mu        sync.Mutex
	client    *zec.Client
	underlay  *underlay.Dialer
	tun       *tunnel.Device
	l3        io.ReadWriteCloser
	busy      bool
	busyState State
	busyMsg   string
	errMsg    string
	since     time.Time
	virtualIP string
	tcpOnly   bool
	resources []zclient.IPResource
	domains   zclient.DomainResources
	dnsRes    map[string][]net.IP
}

func New(store *cfg.Store, emit func(Status), logf func(level, text string), askCode AskCodeFunc) *Manager {
	return &Manager{store: store, emit: emit, logf: logf, askCode: askCode}
}

func (m *Manager) ID() string   { return "easyconnect" }
func (m *Manager) Name() string { return "EasyConnect" }

func (m *Manager) Log(level, format string, args ...any) {
	if m.logf != nil {
		m.logf(level, fmt.Sprintf(format, args...))
	}
}

func (m *Manager) emitStatus() {
	if m.emit != nil {
		m.emit(m.Status())
	}
}

func (m *Manager) Status() Status {
	c := m.store.Get()
	server := strings.TrimSpace(c.EasyConnect.Server)
	username := strings.TrimSpace(c.EasyConnect.Username)
	st := Status{
		Installed: c.EasyConnect.Enabled && server != "" && username != "",
		Server:    server,
		Username:  username,
		Routes:    append([]string(nil), c.EasyConnect.Subnets...),
	}

	m.mu.Lock()
	connected := m.client != nil
	busy, busyState, busyMsg, errMsg := m.busy, m.busyState, m.busyMsg, m.errMsg
	since, vip, tcpOnly, tunDev := m.since, m.virtualIP, m.tcpOnly, m.tun
	m.mu.Unlock()

	switch {
	case !c.EasyConnect.Enabled:
		st.State = StateStopped
		st.Message = "EasyConnect 已禁用"
	case connected:
		st.Connected = true
		st.State = StateConnected
		st.Message = "EasyConnect 已连接"
		st.VirtualIP = vip
		st.Since = since
		st.TCPOnly = tcpOnly
		if tunDev != nil {
			st.Mode = "tun"
		} else {
			st.Mode = "proxy"
		}
	case busy:
		st.State = busyState
		if st.State == "" {
			st.State = StateConnecting
		}
		st.Message = busyMsg
		if st.Message == "" {
			st.Message = "正在处理 EasyConnect…"
		}
	case errMsg != "":
		st.State = StateError
		st.Message = errMsg
		st.Error = errMsg
	case !st.Installed:
		st.State = StateNotInstalled
		st.Message = "请在设置中填写 EasyConnect 网关和账号"
	default:
		st.State = StateStopped
		st.Message = "未连接"
	}
	return st
}

func (m *Manager) Snapshot() protocol.Snapshot {
	st := m.Status()
	return protocol.Snapshot{
		ID: m.ID(), Name: m.Name(), State: string(st.State),
		Message: st.Message, Connected: st.Connected,
		VirtualIP: st.VirtualIP, Server: st.Server,
		Username: st.Username, Mode: st.Mode, Since: st.Since,
	}
}

func (m *Manager) Connected() bool { return m.Status().Connected }

// OwnsTarget reports whether host belongs to the configured EasyConnect
// subnets or to the IP/domain resources the server pushed after login.
func (m *Manager) OwnsTarget(host string) bool {
	c := m.store.Get()
	if !c.EasyConnect.Enabled {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			for _, s := range c.EasyConnect.Subnets {
				if _, n, err := net.ParseCIDR(strings.TrimSpace(s)); err == nil && n.Contains(v4) {
					return true
				}
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			for _, r := range m.resources {
				if ipInRange(v4, r.IPMin, r.IPMax) {
					return true
				}
			}
		}
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for domain := range m.domains {
		d := strings.ToLower(strings.TrimPrefix(domain, "*."))
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	_, ok := m.dnsRes[host]
	return ok
}

func ipInRange(ip, lo, hi net.IP) bool {
	lo4, hi4 := lo.To4(), hi.To4()
	if lo4 == nil || hi4 == nil {
		return false
	}
	return ipInRange32(ip, lo4, hi4)
}

func ipInRange32(ip, lo, hi net.IP) bool {
	v := ipv4ToUint32(ip)
	return v >= ipv4ToUint32(lo) && v <= ipv4ToUint32(hi)
}

func ipv4ToUint32(ip net.IP) uint32 {
	ip = ip.To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

// serverHostPort normalizes the configured gateway to host:port.
func serverHostPort(server string, port int) string {
	h := strings.TrimSpace(server)
	h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	if port <= 0 {
		port = 443
	}
	return net.JoinHostPort(h, strconv.Itoa(port))
}

// Connect logs in and establishes the EasyConnect session. It is
// synchronous; callers normally run it in a goroutine.
func (m *Manager) Connect(ctx context.Context) error {
	c := m.store.Get()
	if !c.EasyConnect.Enabled {
		return errors.New("EasyConnect 服务未启用")
	}
	server := strings.TrimSpace(c.EasyConnect.Server)
	username := strings.TrimSpace(c.EasyConnect.Username)
	password := cfg.UnprotectSecret(c.EasyConnect.Password)
	if server == "" || username == "" {
		return m.fail(errors.New("请先在设置中填写 EasyConnect 网关和账号"))
	}
	if password == "" {
		return m.fail(errors.New("请先在设置中填写 EasyConnect 密码"))
	}

	m.mu.Lock()
	if m.client != nil {
		m.mu.Unlock()
		return nil
	}
	if m.busy {
		m.mu.Unlock()
		return errors.New("EasyConnect 正在连接中")
	}
	m.busy, m.busyState, m.busyMsg, m.errMsg = true, StateConnecting, "正在登录 EasyConnect…", ""
	m.mu.Unlock()
	m.emitStatus()

	d, err := underlay.New(underlay.Options{AutoDetect: true})
	if err != nil {
		return m.fail(fmt.Errorf("初始化网络出口失败：%w", err))
	}
	client := zec.NewClient(zec.Options{
		Server: serverHostPort(server, c.EasyConnect.Port),
		Auth: zec.AuthOptions{
			Username:   username,
			Password:   password,
			TOTPSecret: cfg.UnprotectSecret(c.EasyConnect.TOTPSecret),
		},
		Resources:      zec.ResourceOptions{Fetch: true, IncludeDomains: true},
		UnderlayDialer: d,
		ChallengeHandler: authchallenge.HandlerFuncs{
			Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
				if m.askCode == nil {
					return authchallenge.CodeResponse{}, errors.New("服务器要求验证码，但没有可用界面")
				}
				code, skip, err := m.askCode(ch.Message, ch.CanSkipSecondaryAuth)
				if err != nil {
					return authchallenge.CodeResponse{}, err
				}
				return authchallenge.CodeResponse{Code: code, SkipSecondaryAuth: skip}, nil
			},
			TextCaptcha: func(authchallenge.TextCaptchaChallenge) (authchallenge.TextCaptchaResponse, error) {
				return authchallenge.TextCaptchaResponse{}, errors.New("服务器要求图形验证码，暂不支持，请改用官方客户端完成一次登录")
			},
			ClickCaptcha: func(authchallenge.ClickCaptchaChallenge) (authchallenge.ClickCaptchaResponse, error) {
				return authchallenge.ClickCaptchaResponse{}, errors.New("服务器要求点选验证码，暂不支持，请改用官方客户端完成一次登录")
			},
			ExternalLogin: func(authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
				return authchallenge.ExternalLoginResponse{}, errors.New("EasyConnect 的 CAS/OAuth 外部登录暂未接入，请使用账号密码登录")
			},
		},
	})

	// Setup 没有 ctx 参数：放进 goroutine，超时/取消时关闭 client 打断它。
	setupCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Setup() }()
	select {
	case err = <-done:
	case <-setupCtx.Done():
		client.Close()
		_ = d.Close()
		return m.fail(fmt.Errorf("EasyConnect 登录超时或已取消：%w", setupCtx.Err()))
	}
	if err != nil {
		client.Close()
		_ = d.Close()
		return m.fail(fmt.Errorf("EasyConnect 登录失败：%w", err))
	}

	vip := ""
	if ip, ipErr := client.IP(); ipErr == nil && ip != nil {
		vip = ip.String()
	}
	resources, _ := client.IPResources()
	domains, _ := client.DomainResources()
	dnsRes, _ := client.DNSResource()

	// 实验性 TUN：服务端分配了虚拟 IP、配置了分流网段且有管理员权限时，
	// 把 L3 隧道接到 WinTun 虚拟网卡；任何一步失败都退回代理模式。
	var tunDev *tunnel.Device
	var l3 io.ReadWriteCloser
	if c.TUN.Enabled && vip != "" && len(c.EasyConnect.Subnets) > 0 {
		if !tunnel.IsElevated() {
			m.Log("warn", "EasyConnect 全局 TUN 模式需要管理员权限，本次使用本机代理")
		} else if werr := tunnel.EnsureWintun(cfg.ExeDir()); werr != nil {
			m.Log("warn", "EasyConnect 全局 TUN 模式不可用：%v", werr)
		} else {
			dnsServers, _ := client.DNSServers()
			dev, terr := tunnel.Create(tunnel.EasyConnectName, tunnel.EasyConnectGUID, net.ParseIP(vip), c.EasyConnect.Subnets, dnsServers)
			if terr != nil {
				m.Log("warn", "创建 EasyConnect 虚拟网卡失败，改用本机代理：%v", terr)
			} else if conn, lerr := client.NewL3Conn(); lerr != nil {
				m.Log("warn", "建立 EasyConnect L3 隧道失败，改用本机代理：%v", lerr)
				_ = dev.Close()
			} else {
				tunDev, l3 = dev, conn
			}
		}
	}

	m.mu.Lock()
	m.client, m.underlay, m.tun, m.l3 = client, d, tunDev, l3
	m.busy, m.busyState, m.busyMsg, m.errMsg = false, "", "", ""
	m.since, m.virtualIP, m.tcpOnly = time.Now(), vip, client.CanUseTCPTunnel()
	m.resources, m.domains, m.dnsRes = resources, domains, dnsRes
	m.mu.Unlock()
	m.emitStatus()

	if tunDev != nil {
		m.Log("info", "EasyConnect 已连接（全局 TUN 模式，实验性），虚拟 IP %s", vip)
		go m.pumpTUN(l3, tunDev)
	} else if vip != "" {
		m.Log("info", "EasyConnect 已连接，虚拟 IP %s", vip)
	} else {
		m.Log("info", "EasyConnect 已连接（服务端未分配虚拟 IP，使用 TCP 隧道）")
	}
	return nil
}

func (m *Manager) fail(err error) error {
	m.mu.Lock()
	m.busy, m.busyState, m.busyMsg = false, "", ""
	m.errMsg = err.Error()
	m.mu.Unlock()
	m.Log("warn", "%v", err)
	m.emitStatus()
	return err
}

// pumpTUN 在虚拟网卡与 EasyConnect L3 隧道之间双向搬运 IP 包。
func (m *Manager) pumpTUN(l3 io.ReadWriteCloser, dev *tunnel.Device) {
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				return
			}
			if n == 0 || buf[0]>>4 != 4 {
				continue
			}
			if _, err := l3.Write(buf[:n]); err != nil {
				m.Log("warn", "EasyConnect L3 发送失败：%v", err)
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, err := l3.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		if _, err := dev.Write(buf[:n]); err != nil {
			return
		}
	}
}

func (m *Manager) Disconnect(ctx context.Context) error {
	m.mu.Lock()
	client, d, tunDev, l3 := m.client, m.underlay, m.tun, m.l3
	m.client, m.underlay, m.tun, m.l3 = nil, nil, nil, nil
	m.since, m.virtualIP, m.tcpOnly = time.Time{}, "", false
	m.resources, m.domains, m.dnsRes = nil, nil, nil
	m.busy, m.busyState, m.busyMsg, m.errMsg = false, "", "", ""
	m.mu.Unlock()

	if l3 != nil {
		_ = l3.Close()
	}
	if tunDev != nil {
		_ = tunDev.Close()
	}
	if client != nil {
		client.Close()
	}
	if d != nil {
		_ = d.Close()
	}
	m.emitStatus()
	return nil
}

// DialContext dials through the EasyConnect TCP tunnel. Only TCP is
// supported in proxy mode; UDP needs the TUN/L3 path.
func (m *Manager) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" {
		return nil, fmt.Errorf("EasyConnect 代理模式只支持 TCP（%s 不支持，UDP 请开启全局 TUN）", network)
	}
	m.mu.Lock()
	client := m.client
	dnsRes := m.dnsRes
	m.mu.Unlock()
	if client == nil {
		return nil, errors.New("EasyConnect 未连接")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("无效端口：%s", portStr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if ips := dnsRes[strings.ToLower(host)]; len(ips) > 0 {
			ip = ips[0]
		} else {
			ips, lookupErr := net.DefaultResolver.LookupIP(ctx, "ip4", host)
			if lookupErr != nil || len(ips) == 0 {
				return nil, fmt.Errorf("解析 %s 失败：%v", host, lookupErr)
			}
			ip = ips[0]
		}
	}
	return client.DialTCP(ctx, &net.TCPAddr{IP: ip.To4(), Port: port})
}

var _ protocol.Channel = (*Manager)(nil)
