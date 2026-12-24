// Package univpn implements the Leagsoft UniVPN gateway protocol natively:
// L2TPv2 over UDP with PPP CHAP-MD5 authentication, IPv4CP address
// negotiation and a userspace TCP/IP stack. It does not start or control the
// vendor client.
package univpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oneforlink/oneforlink/internal/cfg"
	"github.com/oneforlink/oneforlink/internal/netwatch"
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

// Status is the JSON shape consumed by the web UI.
type Status struct {
	State     State     `json:"state"`
	Message   string    `json:"message"`
	Installed bool      `json:"installed"`
	Running   bool      `json:"running"`
	Connected bool      `json:"connected"`
	Exe       string    `json:"exe"`
	Adapter   string    `json:"adapter"`
	VirtualIP string    `json:"virtualIP"`
	Routes    []string  `json:"routes"`
	Since     time.Time `json:"since"`
	Error     string    `json:"error,omitempty"`
	Server    string    `json:"server,omitempty"`
	Username  string    `json:"username,omitempty"`
	// Mode 为 "tun" 表示正在通过 WinTun 虚拟网卡承载系统流量。
	Mode string `json:"mode,omitempty"`
	// OfficialClient 表示检测到官方 UniVPN 进程仍在运行。它只用于提示：
	// 同一账号同时在线时，网关可能拒绝原生会话。
	OfficialClient bool `json:"officialClient,omitempty"`
}

type Manager struct {
	store *cfg.Store
	emit  func(Status)
	logf  func(level, text string)

	mu        sync.Mutex
	client    *l2tpClient
	stack     *netStack
	tun       *tunnel.Device
	busy      bool
	busyState State
	busyMsg   string
	errMsg    string
	retryMsg  string
	since     time.Time
	last      string

	// wantConnected 表示用户的意图：true 时掉线后自动重连，手动断开或
	// 关闭服务时置为 false。reconnectStop 用于唤醒正在等待的重连循环。
	wantConnected bool
	reconnectStop chan struct{}
}

func New(store *cfg.Store, emit func(Status), logf func(level, text string)) *Manager {
	return &Manager{store: store, emit: emit, logf: logf}
}

func (m *Manager) Log(level, format string, args ...any) {
	if m.logf != nil {
		m.logf(level, fmt.Sprintf(format, args...))
	}
}

func (m *Manager) logfWrap(level, format string, args ...any) {
	m.Log(level, format, args...)
}

func (m *Manager) emitStatus() {
	if m.emit != nil {
		m.emit(m.Status())
	}
}

func (m *Manager) setBusy(msg string, state State) {
	m.mu.Lock()
	m.busy = true
	m.busyState = state
	m.busyMsg = msg
	m.errMsg = ""
	m.mu.Unlock()
	m.emitStatus()
}

func (m *Manager) clearBusy(err error) {
	m.mu.Lock()
	m.busy = false
	m.busyState = ""
	m.busyMsg = ""
	if err != nil {
		m.errMsg = err.Error()
	}
	m.mu.Unlock()
	m.emitStatus()
}

// Status returns a fresh snapshot. It is safe to call from the monitor and
// from the UI without touching the network stack.
func (m *Manager) Status() Status {
	c := m.store.Get()
	server := strings.TrimSpace(c.UniVPN.Server)
	username := strings.TrimSpace(c.UniVPN.Username)
	st := Status{
		Installed:      c.UniVPN.Enabled && server != "" && username != "",
		Adapter:        "L2TP/PPP",
		Server:         server,
		Username:       username,
		Routes:         append([]string(nil), c.UniVPN.Subnets...),
		OfficialClient: officialClientRunning(),
	}

	m.mu.Lock()
	lc, ns, tunDev, busy, busyState, busyMsg, errMsg, retryMsg, since := m.client, m.stack, m.tun, m.busy, m.busyState, m.busyMsg, m.errMsg, m.retryMsg, m.since
	m.mu.Unlock()

	connected := lc != nil && (ns != nil || tunDev != nil) && lc.Alive()
	switch {
	case !c.UniVPN.Enabled:
		st.State = StateStopped
		st.Message = "UniVPN 已禁用"
	case connected:
		st.Connected = true
		st.Running = true
		st.State = StateConnected
		st.Message = "UniVPN 已连接"
		st.VirtualIP = lc.LocalIP().String()
		st.Since = since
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
			st.Message = "正在处理 UniVPN…"
		}
	case errMsg != "":
		st.State = StateError
		st.Message = errMsg
		if retryMsg != "" {
			st.Message = retryMsg
		}
		st.Error = errMsg
	case !st.Installed:
		st.State = StateNotInstalled
		st.Message = "请在设置中填写 UniVPN 网关和用户名"
	default:
		st.State = StateStopped
		st.Message = "未连接"
	}
	return st
}

func (m *Manager) Connected() bool {
	return m.Status().Connected
}

// OwnsTarget reports whether ip belongs to one of the configured UniVPN
// subnets. Hostnames are resolved by DialContext, so this fast path only
// covers literal addresses.
func (m *Manager) OwnsTarget(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	c := m.store.Get()
	if !c.UniVPN.Enabled {
		return false
	}
	for _, s := range c.UniVPN.Subnets {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(s)); err == nil && n.Contains(v4) {
			return true
		}
	}
	return false
}

// Connect establishes the native L2TP/PPP tunnel. It is synchronous; callers
// normally run it in a goroutine. Once connected, drops are retried
// automatically until Disconnect is called.
func (m *Manager) Connect(ctx context.Context) error {
	m.mu.Lock()
	m.wantConnected = true
	if m.reconnectStop != nil {
		close(m.reconnectStop)
		m.reconnectStop = nil
	}
	m.mu.Unlock()
	err := m.connect(ctx)
	// 首次连接遇到临时性失败（网关丢包、PPP 超时）时也进入退避重试，
	// 而不是把错误丢给用户；配置缺失和密码错误已在 connect 里撤销意图。
	if err != nil && m.desired() && !errors.Is(err, errClientClosed) && !errors.Is(err, errAuthentication) {
		m.startReconnect()
	}
	return err
}

// desired reports whether the user still wants the tunnel to be up.
func (m *Manager) desired() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wantConnected
}

func (m *Manager) connect(ctx context.Context) error {
	c := m.store.Get()
	if !c.UniVPN.Enabled {
		m.mu.Lock()
		m.wantConnected = false
		m.mu.Unlock()
		return errors.New("UniVPN 服务未启用")
	}
	server := strings.TrimSpace(c.UniVPN.Server)
	username := strings.TrimSpace(c.UniVPN.Username)
	if server == "" || username == "" {
		err := errors.New("请先在设置中填写 UniVPN 网关和用户名")
		m.mu.Lock()
		m.wantConnected = false
		m.errMsg = err.Error()
		m.mu.Unlock()
		m.Log("warn", "%v", err)
		m.emitStatus()
		return err
	}
	password := cfg.UnprotectSecret(c.UniVPN.Password)
	if password == "" {
		err := errors.New("请先在设置中填写 UniVPN 密码")
		m.mu.Lock()
		m.wantConnected = false
		m.errMsg = err.Error()
		m.mu.Unlock()
		m.Log("warn", "%v", err)
		m.emitStatus()
		return err
	}
	if officialClientRunning() {
		m.Log("warn", "检测到官方 UniVPN 客户端正在运行；同一账号可能被服务端互踢，建议先退出官方客户端")
	}

	m.mu.Lock()
	if !m.wantConnected {
		m.mu.Unlock()
		return errClientClosed
	}
	if m.client != nil && m.client.Alive() {
		m.mu.Unlock()
		return nil
	}
	if m.busy {
		m.mu.Unlock()
		return errors.New("UniVPN 正在连接或断开，请稍候")
	}
	m.busy = true
	m.busyState = StateConnecting
	m.busyMsg = "正在连接 UniVPN…"
	m.errMsg = ""
	m.retryMsg = ""
	m.mu.Unlock()
	m.emitStatus()

	lc := newL2TPClient(server, c.UniVPN.Port, username, password, m.logfWrap)
	if err := lc.connect(ctx); err != nil {
		lc.fail(err)
		if errors.Is(err, errAuthentication) {
			m.mu.Lock()
			m.wantConnected = false
			m.mu.Unlock()
		}
		if !m.desired() {
			m.clearBusy(nil)
			return err
		}
		m.clearBusy(err)
		m.Log("warn", "UniVPN 连接失败：%v", err)
		return err
	}
	if !m.desired() {
		lc.fail(errClientClosed)
		m.clearBusy(nil)
		return errClientClosed
	}

	// 与官方客户端一致：连接成功后创建虚拟网卡并安装到内网的分流路由。
	// 失败时退回用户态协议栈（仅代理/端口转发可用）。
	var dev *tunnel.Device
	var ns *netStack
	var err error
	if c.TUN.Enabled {
		if !tunnel.IsElevated() {
			m.Log("warn", "UniVPN 全局 TUN 模式需要管理员权限，本次使用本机代理")
		} else if werr := tunnel.EnsureWintun(cfg.ExeDir()); werr != nil {
			m.Log("warn", "UniVPN 全局 TUN 模式不可用：%v", werr)
		} else {
			var dns []string
			if d := lc.DNS(); d != nil && !d.IsUnspecified() {
				dns = []string{d.String()}
			}
			dev, err = tunnel.Create(tunnel.UniVPNName, tunnel.UniVPNGUID, lc.LocalIP(), c.UniVPN.Subnets, dns)
			if err != nil {
				m.Log("warn", "创建 UniVPN 虚拟网卡失败，改用本机代理：%v", err)
				dev = nil
			}
		}
	}
	if dev == nil {
		ns, err = newNetStack(lc, lc.LocalIP())
		if err != nil {
			lc.fail(err)
			if m.desired() {
				m.clearBusy(err)
				m.Log("warn", "UniVPN 数据面初始化失败：%v", err)
			} else {
				m.clearBusy(nil)
			}
			return err
		}
	}
	if !m.desired() {
		lc.fail(errClientClosed)
		if dev != nil {
			_ = dev.Close()
		}
		if ns != nil {
			ns.Close()
		}
		m.clearBusy(nil)
		return errClientClosed
	}

	m.mu.Lock()
	m.client = lc
	m.stack = ns
	m.tun = dev
	m.since = time.Now()
	m.busy = false
	m.busyState = ""
	m.busyMsg = ""
	m.errMsg = ""
	m.retryMsg = ""
	m.mu.Unlock()
	m.emitStatus()
	if dev != nil {
		m.Log("info", "UniVPN 已连接（全局 TUN 模式），虚拟 IP %s", lc.LocalIP())
		go m.pumpTUN(lc, dev)
	} else {
		m.Log("info", "UniVPN 已连接，虚拟 IP %s", lc.LocalIP())
	}
	go m.watch(lc, ns, dev)
	return nil
}

// pumpTUN 在虚拟网卡与 L2TP/PPP 之间双向搬运 IP 包。TUN 模式下系统
// 负责 TCP/IP，OneForLink 只做二层到三层的桥接。
func (m *Manager) pumpTUN(lc *l2tpClient, dev *tunnel.Device) {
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
			if err := lc.sendIP(buf[:n]); err != nil {
				// 发送失败后这条转发不会再恢复，直接断开交给自动重连。
				lc.fail(fmt.Errorf("发送失败，网络可能已变化：%w", err))
				return
			}
		}
	}()

	for {
		select {
		case <-lc.done:
			return
		case pkt := <-lc.ipCh:
			if _, err := dev.Write(pkt); err != nil {
				if lc.Alive() {
					m.Log("warn", "UniVPN TUN 写入失败：%v", err)
				}
				return
			}
		}
	}
}

func (m *Manager) watch(lc *l2tpClient, ns *netStack, tunDev *tunnel.Device) {
	<-lc.done
	err := lc.Err()

	m.mu.Lock()
	if m.client != lc {
		m.mu.Unlock()
		return
	}
	m.client = nil
	m.stack = nil
	m.tun = nil
	m.since = time.Time{}
	m.busy = false
	retry := m.wantConnected && !errors.Is(err, errClientClosed)
	if errors.Is(err, errClientClosed) {
		m.errMsg = ""
	} else {
		m.errMsg = err.Error()
	}
	m.retryMsg = ""
	m.mu.Unlock()

	if tunDev != nil {
		tunDev.Close()
	}
	if ns != nil {
		ns.Close()
	}
	if errors.Is(err, errClientClosed) {
		m.Log("info", "UniVPN 连接已关闭")
	} else {
		m.Log("warn", "UniVPN 连接已断开：%v", err)
	}
	m.emitStatus()
	if retry {
		m.startReconnect()
	}
}

// startReconnect launches at most one background reconnect loop. A new
// Connect or Disconnect closes the stop channel so the loop exits promptly.
func (m *Manager) startReconnect() {
	m.mu.Lock()
	if m.reconnectStop != nil || !m.wantConnected {
		m.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	m.reconnectStop = stop
	m.mu.Unlock()
	go m.reconnectLoop(stop)
}

func (m *Manager) reconnectLoop(stop chan struct{}) {
	defer func() {
		m.mu.Lock()
		if m.reconnectStop == stop {
			m.reconnectStop = nil
		}
		m.mu.Unlock()
	}()

	const firstDelay, maxDelay = 2 * time.Second, 60 * time.Second
	delay := firstDelay
	changed := netwatch.Changed()
	for attempt := 1; ; attempt++ {
		m.mu.Lock()
		if !m.wantConnected || m.reconnectStop != stop {
			m.mu.Unlock()
			return
		}
		m.retryMsg = fmt.Sprintf("连接已断开，%d 秒后自动重连（第 %d 次）", int(delay/time.Second), attempt)
		if !netwatch.Online() {
			m.retryMsg = "当前没有网络，联网后自动重连"
		}
		m.mu.Unlock()
		m.emitStatus()

		// 没有网络时停在这里，不消耗重试；联网或换网后立即继续。
		ok, netChanged := netwatch.Wait(stop, changed, delay)
		if !ok {
			return
		}
		if netChanged {
			delay = firstDelay
		}

		m.mu.Lock()
		wanted := m.wantConnected && m.reconnectStop == stop
		m.mu.Unlock()
		if !wanted {
			return
		}
		c := m.store.Get()
		if !c.UniVPN.Enabled || strings.TrimSpace(c.UniVPN.Server) == "" ||
			strings.TrimSpace(c.UniVPN.Username) == "" || cfg.UnprotectSecret(c.UniVPN.Password) == "" {
			m.mu.Lock()
			m.retryMsg = ""
			m.mu.Unlock()
			m.Log("warn", "UniVPN 自动重连已停止：服务已关闭或配置不完整")
			m.emitStatus()
			return
		}

		m.Log("info", "UniVPN 正在自动重连（第 %d 次）", attempt)
		changed = netwatch.Changed()
		// 连接途中又换了网络时放弃这一次，不等它超时。
		cctx, cancel := context.WithCancel(context.Background())
		go func(ch <-chan struct{}) {
			select {
			case <-ch:
				cancel()
			case <-cctx.Done():
			}
		}(changed)
		err := m.connect(cctx)
		cancel()
		if err == nil {
			m.mu.Lock()
			wanted := m.wantConnected
			m.mu.Unlock()
			if wanted {
				m.Log("info", "UniVPN 自动重连成功")
				return
			}
			_ = m.Disconnect(context.Background())
			return
		}

		m.mu.Lock()
		wanted = m.wantConnected
		m.mu.Unlock()
		if !wanted {
			return
		}
		delay = min(delay*2, maxDelay)
	}
}

func (m *Manager) Disconnect(ctx context.Context) error {
	m.mu.Lock()
	m.wantConnected = false
	if m.reconnectStop != nil {
		close(m.reconnectStop)
		m.reconnectStop = nil
	}
	m.retryMsg = ""
	lc, ns, tunDev := m.client, m.stack, m.tun
	if lc == nil {
		m.errMsg = ""
		m.mu.Unlock()
		m.emitStatus()
		return nil
	}
	m.busy = true
	m.busyState = StateDisconnecting
	m.busyMsg = "正在断开 UniVPN…"
	m.mu.Unlock()
	m.emitStatus()

	lc.disconnect()
	if tunDev != nil {
		tunDev.Close()
	}
	if ns != nil {
		ns.Close()
	}

	m.mu.Lock()
	if m.client == lc {
		m.client = nil
		m.stack = nil
		m.tun = nil
		m.since = time.Time{}
	}
	m.busy = false
	m.busyState = ""
	m.busyMsg = ""
	m.errMsg = ""
	m.mu.Unlock()
	m.emitStatus()
	m.Log("info", "UniVPN 已断开")
	return nil
}

// DialContext implements proxy.Dialer for destinations routed to UniVPN.
func (m *Manager) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("端口无效：%s", portStr)
	}

	m.mu.Lock()
	lc, ns, tunDev := m.client, m.stack, m.tun
	m.mu.Unlock()
	if lc == nil || (ns == nil && tunDev == nil) || !lc.Alive() {
		return nil, errors.New("UniVPN 未连接")
	}

	// TUN 模式下系统路由已经把内网目标送进虚拟网卡，直接用系统拨号即可。
	if tunDev != nil {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	ip := net.ParseIP(host)
	if ip == nil {
		ip, err = m.resolve(ctx, ns, lc, host)
		if err != nil {
			return nil, err
		}
	}
	ip = ip.To4()
	if ip == nil {
		return nil, fmt.Errorf("%s 没有可用的 IPv4 地址", host)
	}

	switch network {
	case "tcp", "tcp4":
		return ns.dialTCP(ctx, ip, port)
	case "udp", "udp4":
		return ns.dialUDP(ctx, ip, port)
	default:
		return nil, fmt.Errorf("UniVPN 不支持网络类型 %s", network)
	}
}

// resolve uses the DNS server learned from IPCP inside the tunnel first, then
// falls back to the system resolver.
func (m *Manager) resolve(ctx context.Context, ns *netStack, lc *l2tpClient, host string) (net.IP, error) {
	lookup := func(r *net.Resolver) net.IP {
		ips, err := r.LookupIPAddr(ctx, host)
		if err != nil {
			return nil
		}
		for _, a := range ips {
			if v4 := a.IP.To4(); v4 != nil && !v4.IsUnspecified() {
				return v4
			}
		}
		return nil
	}
	if dns := lc.DNS(); dns != nil && !dns.IsUnspecified() {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return ns.dialUDP(ctx, dns.To4(), 53)
			},
		}
		if ip := lookup(r); ip != nil {
			return ip, nil
		}
	}
	if ip := lookup(net.DefaultResolver); ip != nil {
		return ip, nil
	}
	return nil, fmt.Errorf("解析 %s 失败（UniVPN DNS %s）", host, lc.DNS())
}

// Monitor polls the OS-independent state and emits changes.
func (m *Manager) Monitor(ctx context.Context) {
	m.emitStatus()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		st := m.Status()
		key := fmt.Sprintf("%s|%v|%s|%s|%s|%v|%s", st.State, st.Connected, st.VirtualIP, strings.Join(st.Routes, ","), st.Error, st.OfficialClient, st.Mode)
		m.mu.Lock()
		changed := key != m.last
		m.last = key
		m.mu.Unlock()
		if changed && m.emit != nil {
			m.emit(st)
		}
	}
}
