package vpn

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	zclient "github.com/mythologyli/zju-connect/client"
	atrust "github.com/mythologyli/zju-connect/client/atrust"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/client/authchallenge"
	"github.com/mythologyli/zju-connect/resolve"
	"github.com/mythologyli/zju-connect/underlay"

	"github.com/oneforlink/oneforlink/internal/cfg"
	"github.com/oneforlink/oneforlink/internal/netwatch"
)

var (
	// errSessionStale 表示当前 SID / 会话已经失效。调用方应先尝试 SIDTicket
	// 恢复，再决定是否弹网页登录。
	errSessionStale  = errors.New("缓存的登录状态已失效")
	errAccountOnline = errors.New("账号仍在其它设备在线")
	errLoginRequired = errors.New("需要登录")
	// errPortalUnavailable 表示 aTrust 服务器暂时不可用（5xx、超时、断开）。
	errPortalUnavailable = errors.New("aTrust 服务器暂时不可用")
	ErrNotConnected  = errors.New("VPN 尚未连接")
	ErrLoginCanceled = errors.New("已取消登录")
)

// 隧道鉴权里上报的 SSH 客户端进程。官方 Windows 客户端上报的是实际发起
// 连接的下游进程（ssh.exe / MobaXterm.exe）；服务端若启用可信应用策略会
// 参考它。端口 22 以及用户常见的 SSH 转发端口都按 ssh.exe 处理。
func isSSHPort(port int) bool {
	switch port {
	case 22, 9009, 9013, 9014, 22022, 2222:
		return true
	default:
		return false
	}
}

func sshProcessPath() string {
	return `C:\Windows\System32\OpenSSH\ssh.exe`
}

type Engine struct {
	store *cfg.Store
	sess  *sessionStore
	ui    LoginUI
	emit  func(Event)

	mu        sync.Mutex
	status    Status
	client    *atrust.Client
	dialer    *underlay.Dialer
	tun       tunSession
	cancel    context.CancelFunc
	gen       int
	connected bool

	// ssoOpened 记录本次登录是否已经打开过网页登录页。
	ssoOpened atomic.Bool
	// quietLogin 表示当前是后台自动登录，不要把窗口弹到最前面。
	quietLogin atomic.Bool
}

// tunSession 是全局虚拟网卡模式的句柄；平台不支持时为 nil。
type tunSession interface {
	Close()
}

func New(store *cfg.Store, dataDir string, emit func(Event), ui LoginUI) *Engine {
	return &Engine{
		store: store,
		sess:  newSessionStore(dataDir),
		ui:    ui,
		emit:  emit,
		status: Status{
			State:   StateDisconnected,
			Message: "未连接",
		},
	}
}

func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status
}

// SessionInfo 返回缓存里的用户名以及是否保存了免登录票据。
// 界面用它显示“下次连接将静默登录”，不暴露 SID 等敏感材料。
func (e *Engine) SessionInfo() (username string, hasTicket bool) {
	sf, err := e.sess.load()
	if err != nil || sf == nil {
		return "", false
	}
	return sf.Username, sf.SIDTicket != ""
}

func (e *Engine) setStatus(s State, msg string) {
	e.mu.Lock()
	e.status.State = s
	e.status.Message = msg
	e.status.RetryAt = nil
	if s != StateConnected {
		e.status.Warning = ""
	}
	if s == StateConnected {
		e.status.Since = time.Now()
	}
	st := e.status
	e.mu.Unlock()
	e.emit(Event{Kind: "status", Status: st})
}

func (e *Engine) setWarning(warning string) {
	e.mu.Lock()
	e.status.Warning = warning
	st := e.status
	e.mu.Unlock()
	e.emit(Event{Kind: "status", Status: st})
}

func (e *Engine) logf(level, format string, args ...any) {
	e.emit(Event{Kind: "log", Level: level, Text: fmt.Sprintf(format, args...), Status: e.Status()})
}

// Connect 是用户主动点击“连接/登录”：必要时会打开内嵌 SSO 页面。
func (e *Engine) Connect() { e.connect(true, false) }

// ConnectAuto 用于启动时的自动连接：只尝试票据/SID/密码等静默恢复。
// 如果必须人工网页登录且未开启 AutoLogin，就停在 needs-login，不弹页面。
func (e *Engine) ConnectAuto() { e.connect(false, false) }

func (e *Engine) connect(interactive, quiet bool) {
	cfgNow := e.store.Get()
	if cfgNow.Server.Address == "" {
		e.setStatus(StateError, "未配置服务器地址")
		return
	}

	e.mu.Lock()
	if e.cancel != nil {
		e.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.gen++
	gen := e.gen
	e.mu.Unlock()

	e.teardown()

	e.mu.Lock()
	e.status = Status{
		State:   StateConnecting,
		Message: "正在连接…",
	}
	st := e.status
	e.mu.Unlock()
	e.emit(Event{Kind: "status", Status: st})

	go e.connectLoop(ctx, gen, interactive, quiet)
}

func (e *Engine) connectLoop(ctx context.Context, gen int, interactive, quiet bool) {
	cfgNow := e.store.Get()
	backoff := 2 * time.Second
	attempt := 0
	staleAttempts := 0
	loginFailures := 0

	for {
		if ctx.Err() != nil {
			return
		}
		attempt++
		e.mu.Lock()
		if gen != e.gen {
			e.mu.Unlock()
			return
		}
		e.status.Attempt = attempt
		e.mu.Unlock()
		e.setStatus(StateConnecting, fmt.Sprintf("正在连接…（第 %d 次尝试）", attempt))

		// 没有网络时不尝试，联网后再继续，也不计入失败次数。
		changed := netwatch.Changed()
		if cfgNow.Behavior.AutoReconnect && !netwatch.Online() {
			e.setStatus(StateConnecting, "当前没有网络，联网后自动连接…")
			if ok, _ := netwatch.Wait(ctx.Done(), changed, 0); !ok {
				return
			}
			changed = netwatch.Changed()
			e.setStatus(StateConnecting, "正在连接…")
		}
		// 只有用户主动触发的第一次尝试才把窗口弹到最前面。
		e.quietLogin.Store(quiet || attempt > 1)
		err := e.tryConnect(ctx, gen, interactive)
		if ctx.Err() != nil || errors.Is(err, context.Canceled) {
			return
		}
		if err == nil {
			e.mu.Lock()
			if gen != e.gen {
				e.mu.Unlock()
				return
			}
			e.connected = true
			e.mu.Unlock()

			// 控制面（HTTP 会话、虚拟 IP）成功不代表数据面可用。用一条真实
			// 业务连接验证 TCP 隧道，避免界面显示“已连接”而 SSH 实际不通。
			probeErr := e.sessionProbe(ctx)
			if ctx.Err() != nil {
				return
			}
			if probeErr != nil && isSessionInvalid(probeErr) {
				e.logf("warn", "会话已被服务端注销：%v", probeErr)
				e.teardown()
				e.sess.clearLoginState()
				staleAttempts++
				if staleAttempts >= 2 {
					// 票据也没有把会话救回来：下一次必须走完整登录。
					e.logf("warn", "保存的登录票据也无法恢复会话，需要重新登录")
					e.sess.clearTicket()
				}
				if attempt < 6 {
					continue
				}
				e.setStatus(StateError, "登录状态失效，请重新登录")
				return
			}

			ip := ""
			user := cfgNow.Auth.Username
			e.mu.Lock()
			if gen != e.gen {
				e.mu.Unlock()
				return
			}
			if e.client != nil {
				if parsed, ierr := e.client.IP(); ierr == nil {
					ip = parsed.String()
				}
			}
			if sf, serr := e.sess.load(); serr == nil && sf.Username != "" {
				user = sf.Username
			}
			e.status.IP = ip
			e.status.Username = user
			e.mu.Unlock()

			if probeErr != nil {
				e.logf("warn", "隧道已建立，但目标探测失败：%v", probeErr)
				e.setStatus(StateConnected, "已连接（目标探测失败，详见日志）")
				e.setWarning(probeErr.Error())
			} else {
				e.setStatus(StateConnected, "已连接")
			}
			if ip != "" {
				e.logf("info", "隧道建立成功，虚拟 IP %s", ip)
			} else {
				e.logf("info", "隧道建立成功")
			}
			e.startKeepalive(ctx, gen)
			return
		}

		// 用户取消 SSO：不要自动重试，否则会反复弹出登录页。
		if errors.Is(err, ErrLoginCanceled) {
			e.setStatus(StateNeedsLogin, "需要登录")
			return
		}

		// “账号仍在别处在线”不是登录失败：官方客户端退出后门户可能还会
		// 保留会话一段时间。耐心等待旧会话过期，不要弹出“登录失败”。
		if errors.Is(err, errAccountOnline) || isAccountOnline(err) {
			e.logf("warn", "门户提示账号仍在其它设备在线，等待旧会话释放后重试…")
			e.setStatus(StateConnecting, "账号仍在其它设备在线，等待旧会话释放后重试…")
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
			continue
		}

		// 启动时的自动连接不会主动弹登录页：需要人工登录时停在 needs-login，
		// 等用户点“登录”再打开内嵌 SSO 页面。
		if errors.Is(err, errLoginRequired) {
			e.setStatus(StateNeedsLogin, "需要登录（点击“登录”继续）")
			return
		}

		var loginErr loginAttemptError
		if errors.As(err, &loginErr) {
			loginFailures++
			e.logf("warn", "%v", loginErr.err)
			// 服务器并发已满时立刻再试没有意义，还会反复弹出登录页。
			// 改为按设定间隔在后台检查，有空位再登录。
			if full := isPortalFull(loginErr.err); full || (loginFailures >= 2 && isPortalUnavailable(loginErr.err)) {
				msg := "学校 aTrust 服务器暂时不可用，当前无法登录"
				if full {
					msg = "学校 aTrust 服务器提示“已达到用户并发数上限”，当前无法登录"
				}
				if !e.waitForPortal(ctx, msg) {
					return
				}
				loginFailures = 0
				backoff = 2 * time.Second
				continue
			}
			if loginFailures >= 2 || !cfgNow.Behavior.AutoReconnect {
				e.setStatus(StateError, loginErr.err.Error())
				return
			}
		}

		if errors.Is(err, errSessionStale) {
			staleAttempts++
			e.logf("warn", "会话已失效（第 %d 次），先尝试用保存的登录票据恢复", staleAttempts)
			e.sess.clearLoginState()
			if staleAttempts >= 2 {
				e.sess.clearTicket()
			}
			backoff = time.Second
			if attempt < 6 {
				continue
			}
			e.setStatus(StateError, "登录状态失效，请重新登录")
			return
		}

		if !cfgNow.Behavior.AutoReconnect {
			e.setStatus(StateError, err.Error())
			return
		}
		e.logf("warn", "连接失败：%v（%s 后重试）", err, backoff)
		if errors.Is(err, errPortalUnavailable) || isPortalUnavailable(err) {
			e.setStatus(StateConnecting, fmt.Sprintf("aTrust 服务器暂时不可用，%s 后自动重试…", backoff))
		}
		ok, netChanged := netwatch.Wait(ctx.Done(), changed, backoff)
		if !ok {
			return
		}
		if netChanged {
			backoff = 2 * time.Second
		} else if backoff < 60*time.Second {
			backoff *= 2
		}
	}
}

// tryConnect 尝试用最少的人工步骤建立一个可用会话：
//  1. SIDTicket 恢复（静默、最快，进程重启后也能用）；
//  2. 已缓存 SID/Cookie/资源列表的 resume；
//  3. 网页 SSO 或本地密码登录（需要用户时才会走到这里）。
func (e *Engine) tryConnect(ctx context.Context, gen int, interactive bool) error {
	cfgNow := e.store.Get()

	d, err := underlay.New(underlay.Options{AutoDetect: true})
	if err != nil {
		return fmt.Errorf("初始化网络出口失败：%w", err)
	}

	sf, _ := e.sess.load()
	ticket := ""
	if sf != nil {
		ticket = sf.SIDTicket
	}
	canResume := sf != nil && sf.sidFromCookies() != "" && len(sf.Resource) > 0
	restoredByTicket := false

	// 1. SIDTicket 恢复。它是长期票据，门户会换给客户端一个新的 SID。
	if sf != nil && ticket != "" {
		restored, rerr := e.restoreByTicket(ctx, cfgNow, d, sf)
		if rerr == nil {
			sf = restored
			restoredByTicket = true
		} else {
			e.logf("warn", "用登录票据恢复会话失败：%v", rerr)
			if errors.Is(rerr, auth.ErrStaleTicket) || errors.Is(rerr, auth.ErrRestoreNotConfirmed) || isSessionInvalid(rerr) || isRestoreRejected(rerr) {
				// 票据本身被拒，清掉它，本次直接走登录。
				e.sess.clearTicket()
				sf.SIDTicket = ""
				sf.SID = ""
				sf.Cookies = nil
				sf.Resource = nil
				_ = e.sess.save(sf)
				sf = nil
				canResume = false
			} else {
				// 网络/服务端临时故障：让外层退避重试，别急着弹登录页。
				_ = d.Close()
				return fmt.Errorf("恢复登录状态失败：%w", rerr)
			}
		}
	}

	// 2. 正常的 SID + Cookie + 资源列表 resume。
	// resume 前先续期一次并顺手续一张新票据：即使旧票据已过期，只要当前
	// SID 还有效，就能把免登录能力续下去，而不是等下次启动才发现票据失效。
	if !restoredByTicket && canResume {
		if merr := e.mintTicket(ctx, cfgNow, d, sf); merr != nil {
			if isSessionInvalid(merr) {
				e.logf("warn", "缓存的会话已失效：%v", merr)
				e.sess.clearLoginState()
				sf.SID = ""
				sf.Cookies = nil
				sf.Resource = nil
				sf.SIDTicket = ""
				canResume = false
			} else {
				e.logf("warn", "刷新会话失败（继续尝试建立隧道）：%v", merr)
			}
		}
	}
	if !restoredByTicket && !canResume {
		// 静默模式下不打开 SSO 页面；本地密码模式或 AutoLogin 才允许继续。
		if !interactive && !cfgNow.Auth.AutoLogin && !canPasswordLogin(cfgNow) {
			_ = d.Close()
			return errLoginRequired
		}
		sf, err = e.login(ctx, cfgNow, d)
		if err != nil {
			_ = d.Close()
			return err
		}
	}

	clientData, err := sf.clientData()
	if err != nil {
		_ = d.Close()
		return err
	}

	buildClient := func() *atrust.Client {
		c := atrust.NewClient(atrust.ClientOptions{
			Session: atrust.SessionOptions{
				Username:        sf.Username,
				SID:             sf.sidFromCookies(),
				DeviceID:        sf.DeviceID,
				MACAddresses:    sf.MACs,
				SignKey:         sf.SignKey,
				SIDTicket:       sf.SIDTicket,
				ProcessPlatform: "Windows",
			},
			UnderlayDialer: d,
		})
		c.SetSessionInvalidCallback(func(err error) {
			e.logf("warn", "会话保活失败：%v", err)
			go e.Reconnect("会话保活失败")
		})
		return c
	}

	buildSetup := func(c *atrust.Client) atrust.SetupOptions {
		return atrust.SetupOptions{
			ServerAddress:            cfgNow.Server.Address,
			ServerPort:               cfgNow.Server.Port,
			ClientData:               clientData,
			ResourceData:             sf.Resource,
			TCPTunnelOnly:            false,
			BestNodesRefreshInterval: time.Duration(cfgNow.Tunnel.NodeRefreshSec) * time.Second,
			SessionRefreshInterval:   time.Duration(cfgNow.Tunnel.SessionRefreshSec) * time.Second,
			SaveClientData: func(b []byte) error {
				var cd auth.ClientAuthData
				if jerr := json.Unmarshal(b, &cd); jerr != nil {
					return jerr
				}
				cur, _ := e.sess.load()
				if cur == nil {
					cur = sf
				}
				cur.Cookies = cd.Cookies
				if sid := sidFromCookies(cd.Cookies); sid != "" {
					cur.SID = sid
				}
				if cd.SignKey != "" {
					cur.SignKey = cd.SignKey
				}
				if cd.SIDTicket != "" {
					cur.SIDTicket = cd.SIDTicket
				}
				if cur.Resource == nil {
					cur.Resource = sf.Resource
				}
				return e.sess.save(cur)
			},
		}
	}

	c := buildClient()
	_, err = c.SetupContext(ctx, buildSetup(c))
	if err != nil {
		c.Close()
		_ = d.Close()
		if isSessionInvalid(err) {
			return errSessionStale
		}
		return fmt.Errorf("建立隧道失败：%w", err)
	}

	e.mu.Lock()
	if gen != e.gen {
		e.mu.Unlock()
		c.Close()
		_ = d.Close()
		return context.Canceled
	}
	e.client = c
	e.dialer = d
	e.mu.Unlock()

	// 与官方客户端一致：连接成功后创建虚拟网卡并接管资源路由。
	// TUN 失败不影响 TCP 隧道/代理模式，记录告警后继续。
	if cfgNow.TUN.Enabled {
		ts, terr := e.startGlobalMode(c)
		if terr != nil {
			e.logf("warn", "aTrust 全局 TUN 模式启用失败，继续使用本机代理：%v", terr)
		} else if ts != nil {
			e.mu.Lock()
			if gen != e.gen {
				e.mu.Unlock()
				ts.Close()
				return context.Canceled
			}
			e.tun = ts
			e.status.Mode = "tun"
			st := e.status
			e.mu.Unlock()
			e.emit(Event{Kind: "status", Status: st})
		}
	}
	return nil
}

// restoreByTicket 用保存的 sidTicket 换回一个全新会话，并刷新资源列表。
// 整个过程没有任何用户交互，这是“登录一次后免页面”的主要通路。
func (e *Engine) restoreByTicket(ctx context.Context, cfgNow cfg.Config, d *underlay.Dialer, sf *sessionFile) (*sessionFile, error) {
	host := hostPort(cfgNow)
	s := auth.NewSession(host, nil, d.DialContext)
	e.logf("info", "尝试用保存的登录票据恢复会话…")
	res, err := s.RestoreByTicket(ctx, sf.SIDTicket)
	if err != nil {
		return nil, err
	}
	resource, err := s.ClientResource()
	if err != nil {
		return nil, fmt.Errorf("恢复会话后获取资源列表失败：%w", err)
	}
	snapshot, err := s.Snapshot()
	if err != nil {
		return nil, err
	}

	ticket := sf.SIDTicket
	if fresh, terr := s.TicketExchange(ctx); terr == nil && fresh != "" {
		ticket = fresh
		// ticketExchange 可能顺带轮换 sid Cookie；以交换后的快照为准。
		if snap, serr := s.Snapshot(); serr == nil {
			snapshot = snap
		}
	} else if terr != nil {
		e.logf("warn", "更新登录票据失败（继续使用旧票据）：%v", terr)
	}

	sf.SID = snapshot.SID
	sf.Cookies = snapshot.Cookies
	sf.Username = res.Username
	sf.Resource = resource
	sf.SIDTicket = ticket
	if err := e.sess.save(sf); err != nil {
		e.logf("warn", "保存恢复后的登录状态失败：%v", err)
	}
	e.logf("info", "已用保存的登录票据恢复会话（无需网页登录），用户 %s", res.Username)
	return sf, nil
}

// mintTicket 在已有 SID/Cookie（但还没有 sidTicket）时先续期一次会话，
// 再补一张长期票据。Refresh 用 needTicket=1，会真正续期并可能轮换 SID。
func (e *Engine) mintTicket(ctx context.Context, cfgNow cfg.Config, d *underlay.Dialer, sf *sessionFile) error {
	host := hostPort(cfgNow)
	s := auth.NewSession(host, nil, d.DialContext)
	s.Restore(sf.DeviceID, sf.sidFromCookies(), sf.Cookies)
	res, err := s.Refresh(ctx)
	if err != nil {
		return err
	}
	sf.SID = res.SID
	sf.Cookies = res.Cookies
	if err := e.sess.save(sf); err != nil {
		e.logf("warn", "保存续期后的会话失败：%v", err)
	}

	ticket, terr := s.TicketExchange(ctx)
	if terr != nil {
		e.logf("warn", "补领免登录票据失败（不影响本次连接）：%v", terr)
		return nil
	}
	if snap, serr := s.Snapshot(); serr == nil {
		sf.SID = snap.SID
		sf.Cookies = snap.Cookies
	}
	sf.SIDTicket = ticket
	if err := e.sess.save(sf); err != nil {
		e.logf("warn", "保存免登录票据失败：%v", err)
	}
	e.logf("info", "已补领免登录票据（下次连接可跳过 SSO 页面）")
	return nil
}

func (e *Engine) login(ctx context.Context, cfgNow cfg.Config, d *underlay.Dialer) (*sessionFile, error) {
	host := hostPort(cfgNow)
	// 登录页打开期间就进入“连接中”，而不是停在“等待登录”：否则内嵌
	// 登录页自动提交后返回主界面，会看起来像从未开始登录。
	e.setStatus(StateConnecting, "正在进行网页登录…")

	e.ssoOpened.Store(false)
	s := auth.NewSession(host, nil, d.DialContext)

	old, _ := e.sess.load()
	deviceID := ""
	macs := macAddresses()
	signKey := ""
	if old != nil {
		deviceID = old.DeviceID
		if len(old.MACs) > 0 {
			macs = old.MACs
		}
		signKey = old.SignKey
	}
	if deviceID == "" {
		deviceID = strings.ToUpper(randomHex(32))
	}

	opts := auth.LoginOptions{
		DeviceID:         deviceID,
		MACAddresses:     macs,
		ChallengeHandler: e,
	}

	var method auth.LoginMethod
	if cfgNow.Auth.Mode == "psw" {
		pwd := cfg.UnprotectSecret(cfgNow.Auth.Password)
		if pwd == "" {
			return nil, fmt.Errorf("密码登录模式需要先填写密码")
		}
		if cfgNow.Auth.Username == "" {
			return nil, fmt.Errorf("密码登录模式需要先填写用户名")
		}
		method = auth.PasswordLogin{Username: cfgNow.Auth.Username, Password: pwd, Domain: "local"}
	} else {
		method = auth.CASLogin{Domain: cfgNow.Auth.CASDomain}
	}

	res, err := s.Login(method, opts)
	if err != nil {
		if isAccountOnline(err) {
			return nil, fmt.Errorf("%w：%v", errAccountOnline, err)
		}
		// 登录页还没打开就遇到 5xx / 超时，是服务器或网络暂时不可用，
		// 不是登录失败：交给外层退避重试，不计入登录失败次数。
		if !e.ssoOpened.Load() && isPortalUnavailable(err) {
			return nil, fmt.Errorf("%w：%w", errPortalUnavailable, err)
		}
		return nil, loginAttemptError{fmt.Errorf("登录失败：%w", err)}
	}

	resource, err := s.ClientResource()
	if err != nil {
		return nil, loginAttemptError{fmt.Errorf("获取资源列表失败：%w", err)}
	}
	snapshot, err := s.Snapshot()
	if err != nil {
		return nil, loginAttemptError{fmt.Errorf("登录态无效：%w", err)}
	}

	// 会话还活着的时候顺手换一张长期票据，下次启动就能静默恢复。
	sidTicket := ""
	if ticket, terr := s.TicketExchange(ctx); terr == nil {
		sidTicket = ticket
		e.logf("info", "已获取免登录票据（下次连接可跳过 SSO 页面）")
		// ticketExchange 可能轮换 sid Cookie；重新取快照再落盘。
		if snap, serr := s.Snapshot(); serr == nil {
			snapshot = snap
		}
	} else {
		e.logf("warn", "获取免登录票据失败（不影响本次连接）：%v", terr)
	}

	sf := &sessionFile{
		DeviceID:  deviceID,
		Username:  res.Username,
		SID:       snapshot.SID,
		SIDTicket: sidTicket,
		SignKey:   signKey,
		Cookies:   snapshot.Cookies,
		MACs:      macs,
		Resource:  resource,
	}
	if err := e.sess.save(sf); err != nil {
		e.logf("warn", "保存登录状态失败：%v", err)
	}
	e.logf("info", "登录成功：%s", res.Username)
	return sf, nil
}

// ---------- authchallenge.Handler ----------

func (e *Engine) HandleExternalLogin(ch authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
	cfgNow := e.store.Get()
	host := hostPort(cfgNow)
	raw := ch.LoginURL
	if raw == "" {
		raw = "/passport/v1/public/casLogin"
	}
	u, perr := url.Parse(raw)
	if perr != nil {
		return authchallenge.ExternalLoginResponse{}, fmt.Errorf("登录地址无效：%w", perr)
	}
	if !u.IsAbs() {
		if !strings.HasPrefix(u.Path, "/") {
			u.Path = "/" + u.Path
		}
		u.Scheme = "https"
		u.Host = host
	}
	q := u.Query()
	q.Set("clientType", "SDPBrowserClient")
	q.Set("platform", "Windows")
	q.Set("lang", "zh-CN")
	u.RawQuery = q.Encode()

	e.logf("info", "打开统一身份认证登录页")
	e.ssoOpened.Store(true)
	var callback string
	var err error
	if e.ui == nil {
		return authchallenge.ExternalLoginResponse{}, ErrLoginCanceled
	}
	callback, err = e.ui.Login(u.String(), e.quietLogin.Load())
	e.ui.LoginDone()
	if err != nil || callback == "" {
		return authchallenge.ExternalLoginResponse{}, ErrLoginCanceled
	}
	ticket := extractTicket(callback)
	if ticket == "" {
		return authchallenge.ExternalLoginResponse{}, errors.New("回调地址中没有 ticket")
	}
	// 页面已经拿到回调票据，后续是获取资源、建立隧道；主界面此时已
	// 重新加载，必须显示“连接中”而不是旧的“等待登录”。
	e.setStatus(StateConnecting, "登录成功，正在建立隧道…")
	domain := cfgNow.Auth.CASDomain
	if domain == "" {
		domain = "CAS票据"
	}
	rebuilt := "https://" + host + "/passport/v1/auth/cas?sfDomain=" + url.QueryEscape(domain) + "&ticket=" + url.QueryEscape(ticket)
	return authchallenge.ExternalLoginResponse{CallbackURL: rebuilt}, nil
}

func (e *Engine) HandleCodeChallenge(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
	if e.ui == nil {
		return authchallenge.CodeResponse{}, errors.New("需要输入验证码，但没有可用界面")
	}
	code, skip, err := e.ui.AskCode(ch.Message, ch.CanSkipSecondaryAuth)
	if err != nil {
		return authchallenge.CodeResponse{}, err
	}
	return authchallenge.CodeResponse{Code: code, SkipSecondaryAuth: skip}, nil
}

func (e *Engine) HandleTextCaptcha(ch authchallenge.TextCaptchaChallenge) (authchallenge.TextCaptchaResponse, error) {
	return authchallenge.TextCaptchaResponse{}, errors.New("服务器要求图形验证码，请改用官方客户端完成一次登录")
}

func (e *Engine) HandleClickCaptcha(ch authchallenge.ClickCaptchaChallenge) (authchallenge.ClickCaptchaResponse, error) {
	return authchallenge.ClickCaptchaResponse{}, errors.New("服务器要求点选验证码，请改用官方客户端完成一次登录")
}

// ---------- 保活与重连 ----------

func (e *Engine) startKeepalive(ctx context.Context, gen int) {
	go e.watchNetwork(ctx)
	cfgNow := e.store.Get()
	if !cfgNow.Keepalive.Enabled || len(cfgNow.Keepalive.Targets) == 0 {
		return
	}
	interval := time.Duration(cfgNow.Keepalive.IntervalSec) * time.Second
	timeout := time.Duration(cfgNow.Keepalive.DialTimeoutMS) * time.Millisecond

	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		fails := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			// 没有网络时探测必然失败，不计数；恢复后由 watchNetwork 检查。
			if !netwatch.Online() {
				continue
			}
			ok := false
			sessionDead := false
			for _, target := range cfgNow.Keepalive.Targets {
				dctx, cancel := context.WithTimeout(ctx, timeout)
				conn, err := e.dialTunnel(dctx, "tcp", target)
				cancel()
				if err == nil {
					// 读一次对端主动发送的协议欢迎字节（SSH/TLS/HTTP 都会先发），
					// 让保活不仅是“建连”，而是在隧道里真正产生业务数据。
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Read(make([]byte, 128))
					_ = conn.Close()
					ok = true
					continue
				}
				if isSessionInvalid(err) {
					sessionDead = true
					e.logf("warn", "保活探测发现会话已失效：%v", err)
					continue
				}
				if isTargetSideError(err) {
					// 隧道把请求送到了目标，只是目标端口不可用：隧道本身是活的。
					ok = true
					continue
				}
				if ctx.Err() == nil {
					e.logf("warn", "保活探测 %s 失败：%v", target, err)
				}
			}
			if sessionDead {
				go e.Reconnect("会话失效")
				return
			}
			if ok {
				if fails > 0 {
					e.logf("info", "保活恢复正常")
				}
				fails = 0
				continue
			}
			fails++
			if fails >= 2 {
				e.logf("warn", "连续保活失败，触发重连")
				go e.Reconnect("保活失败")
				return
			}
		}
	}()
}

// watchNetwork 在换网、断网恢复或睡眠唤醒后立即检查隧道：还能用就不动，
// 避免无谓的重新登录；不通才重连。
func (e *Engine) watchNetwork(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-netwatch.Changed():
		}
		err := e.quickProbe(ctx, 4*time.Second)
		if err != nil && !isSessionInvalid(err) && ctx.Err() == nil {
			err = e.quickProbe(ctx, 6*time.Second) // 刚换网时偶尔丢包，再确认一次
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			e.logf("info", "网络变化后 aTrust 隧道仍然可用")
			continue
		}
		if !netwatch.Online() {
			continue // 又断网了，等恢复后再检查
		}
		e.logf("warn", "网络变化后 aTrust 隧道不可用：%v", err)
		go e.Reconnect("网络已变化")
		return
	}
}

// quickProbe 同时探测所有保活目标，任何一个通过就返回 nil。
func (e *Engine) quickProbe(ctx context.Context, timeout time.Duration) error {
	targets := e.store.Get().Keepalive.Targets
	if len(targets) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	results := make(chan error, len(targets))
	for _, target := range targets {
		go func() { results <- e.probeTunnel(ctx, target) }()
	}
	var last error
	for range targets {
		err := <-results
		if err == nil || isSessionInvalid(err) {
			return err
		}
		last = err
	}
	return last
}

// sessionProbe 用真实的隧道 TCP 连接验证会话和数据面。
// 依次尝试保活目标与所有启用转发，任何一个成功即认为可用；会话失效
// 单独优先返回，避免被其它目标的“目标不可达”掩盖。
func (e *Engine) sessionProbe(ctx context.Context) error {
	cfgNow := e.store.Get()
	seen := map[string]bool{}
	var targets []string
	appendTarget := func(t string) {
		if t == "" || seen[t] {
			return
		}
		seen[t] = true
		targets = append(targets, t)
	}
	for _, t := range cfgNow.Keepalive.Targets {
		appendTarget(t)
	}
	for _, f := range cfgNow.Forwards {
		if f.Enabled {
			appendTarget(f.Target)
		}
	}
	if len(targets) == 0 {
		return nil
	}

	var errs []string
	for _, target := range targets {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := e.probeTunnel(dctx, target)
		cancel()
		if err == nil {
			return nil
		}
		if isSessionInvalid(err) {
			return err
		}
		errs = append(errs, fmt.Sprintf("%s: %v", target, err))
	}
	return fmt.Errorf("所有目标均未通过隧道：%s", strings.Join(errs, "；"))
}

func (e *Engine) Reconnect(reason string) {
	e.logf("info", "重新连接：%s", reason)
	// 内部触发的重连不主动弹登录页；AutoLogin 开启时仍会自动登录。
	e.connect(false, true)
}

// canPasswordLogin 判断能否在不打开浏览器的前提下完成登录。
func canPasswordLogin(c cfg.Config) bool {
	return c.Auth.Mode == "psw" &&
		strings.TrimSpace(c.Auth.Username) != "" &&
		cfg.UnprotectSecret(c.Auth.Password) != ""
}

// Disconnect 只关闭本地隧道，不注销门户会话。
// 下次 Connect 可以用 SIDTicket 静默恢复；要真正退出登录用 ForgetSession。
func (e *Engine) Disconnect() {
	e.mu.Lock()
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	e.gen++
	e.status = Status{State: StateDisconnected, Message: "未连接"}
	st := e.status
	e.mu.Unlock()
	e.emit(Event{Kind: "status", Status: st})
	e.teardown()
}

func (e *Engine) logout() {
	sf, err := e.sess.load()
	if err != nil || sf == nil || sf.sidFromCookies() == "" {
		return
	}
	e.mu.Lock()
	d := e.dialer
	e.mu.Unlock()

	owned := false
	if d == nil {
		// 已断开时没有现成的出口，临时建一个只用于注销请求的连接器。
		nd, derr := underlay.New(underlay.Options{AutoDetect: true})
		if derr != nil {
			return
		}
		d = nd
		owned = true
	}
	if owned {
		defer func() { _ = d.Close() }()
	}

	host := hostPort(e.store.Get())
	s := auth.NewSession(host, nil, d.DialContext)
	s.Restore(sf.DeviceID, sf.sidFromCookies(), sf.Cookies)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Logout(ctx); err != nil {
		e.logf("warn", "注销门户会话失败（可忽略）：%v", err)
	}
}

func (e *Engine) teardown() {
	e.mu.Lock()
	c, d, t := e.client, e.dialer, e.tun
	e.client, e.dialer, e.tun = nil, nil, nil
	e.connected = false
	e.mu.Unlock()
	if t != nil {
		t.Close()
	}
	if c != nil {
		c.Close()
	}
	if d != nil {
		_ = d.Close()
	}
}

// ForgetSession 退出并删除登录票据；下一次连接必须重新走统一身份认证。
func (e *Engine) ForgetSession() {
	e.logout()
	e.sess.clear()
}

// ---------- 对外拨号 ----------

// dialTunnel 只走 aTrust TCP 隧道，不包含“非资源直连”回退。
// 保活/探测必须使用它，否则直连成功会掩盖隧道已经失效的事实。
func (e *Engine) dialTunnel(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}

	ip := net.ParseIP(host)
	if ip == nil {
		ips, lerr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("解析域名 %s 失败", host)
		}
		ip = ips[0].IP
	}

	e.mu.Lock()
	c := e.client
	connected := e.connected
	e.mu.Unlock()

	if !connected || c == nil {
		return nil, ErrNotConnected
	}

	// 让隧道鉴权报告一个合理的本机进程，而不是 zju-connect 默认的 Linux
	// Chrome。SSH 端口上报 ssh.exe，其余上报 OneForLink 自身。
	if isSSHPort(port) {
		ctx = atrust.WithTunnelProcess(ctx, "ssh.exe", sshProcessPath())
	}

	// 我们没有可用的 L3 数据面。enableTcpPrefL3 只表示“优先 L3”，
	// 官方客户端在纯 TCP 场景下仍会建 TCP 隧道；zju-connect 自己的
	// tcptunnel 栈同样会设置这个标记。
	ctx = resolve.WithIgnoreTCPPrefL3(ctx)

	dctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	return c.DialTCP(dctx, &net.TCPAddr{IP: ip, Port: port})
}

func (e *Engine) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	cfgNow := e.store.Get()
	host, portStr, _ := net.SplitHostPort(addr)
	conn, err := e.dialTunnel(ctx, network, addr)
	if err == nil {
		return conn, nil
	}
	if errors.Is(err, zclient.ErrResourceNotFound) {
		if cfgNow.Behavior.DirectForUnmatched {
			direct, derr := (&net.Dialer{}).DialContext(ctx, network, addr)
			if derr == nil {
				return direct, nil
			}
			return nil, fmt.Errorf("%s:%s 不在校内资源列表中，直连也失败：%v", host, portStr, derr)
		}
		return nil, fmt.Errorf("%s:%s 不在校内资源列表中（可在设置中开启直连）", host, portStr)
	}
	return nil, err
}

// probeTunnel 只验证隧道本身：目标端口拒绝/不可达说明请求已经穿过隧道，
// 同样视为隧道可用；只有隧道层面的失败才返回错误。
func (e *Engine) probeTunnel(ctx context.Context, addr string) error {
	conn, err := e.dialTunnel(ctx, "tcp", addr)
	if err == nil {
		_ = conn.Close()
		return nil
	}
	if isTargetSideError(err) {
		return nil
	}
	return err
}

func (e *Engine) IsConnected() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.connected
}

// TestDial 拨号并立刻关闭，用于界面上的“测试”按钮。
func (e *Engine) TestDial(ctx context.Context, addr string) error {
	conn, err := e.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

type IPResource struct {
	IPMin    string `json:"ipMin"`
	IPMax    string `json:"ipMax"`
	PortMin  int    `json:"portMin"`
	PortMax  int    `json:"portMax"`
	Protocol string `json:"protocol"`
	AppID    string `json:"appId"`
}

func (e *Engine) IPResources() ([]IPResource, error) {
	e.mu.Lock()
	c := e.client
	e.mu.Unlock()
	if c == nil {
		return nil, ErrNotConnected
	}
	rs, err := c.IPResources()
	if err != nil {
		return nil, err
	}
	out := make([]IPResource, 0, len(rs))
	for _, r := range rs {
		out = append(out, IPResource{
			IPMin: r.IPMin.String(), IPMax: r.IPMax.String(),
			PortMin: r.PortMin, PortMax: r.PortMax,
			Protocol: r.Protocol, AppID: r.AppID,
		})
	}
	return out, nil
}

// ---------- 工具函数 ----------

func hostPort(c cfg.Config) string {
	if c.Server.Port == 443 || c.Server.Port == 0 {
		return c.Server.Address
	}
	return net.JoinHostPort(c.Server.Address, strconv.Itoa(c.Server.Port))
}

func extractTicket(callback string) string {
	u, err := url.Parse(callback)
	if err != nil {
		return ""
	}
	return u.Query().Get("ticket")
}

func sidFromCookies(cookies []auth.Cookie) string {
	for _, c := range cookies {
		if strings.EqualFold(c.Name, "sid") && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func isSessionInvalid(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, auth.ErrSessionInvalid) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "session is invalid") || strings.Contains(msg, "75500002") ||
		strings.Contains(msg, "75500001") || strings.Contains(msg, "10000004") ||
		strings.Contains(strings.ToLower(msg), "invalid sid")
}

// isRestoreRejected 判断恢复票据时的门户拒绝（票据不可再用于恢复）。
// 这类错误必须清掉票据并转人工登录，不能像网络故障一样无限退避重试。
func isRestoreRejected(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sessionidexchange http 400") ||
		strings.Contains(msg, "sessionidexchange http 401") ||
		strings.Contains(msg, "sessionidexchange http 403") ||
		strings.Contains(msg, "票据已失效")
}

// isTargetSideError 判断错误是否来自目标主机/目标端口，而不是隧道本身。
// 这类错误说明 TCP 隧道鉴权已经通过、请求已经送到目标，保活不应因此重连。
// isAccountOnline 识别门户的“账号仍在线”业务码。官方客户端被强制结束
// 后，服务端可能保留会话约 24 分钟；期间新登录会被拒绝，但这不是凭证错误。
func isAccountOnline(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	return strings.Contains(msg, "75500006") ||
		strings.Contains(msg, "账号已在线") || strings.Contains(msg, "账号仍在线") ||
		(strings.Contains(lower, "still") && strings.Contains(lower, "online"))
}

func isTargetSideError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"connection refused", "connection not allowed", "host is unreachable",
		"network is unreachable", "ttl expired",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// waitForPortal 按设定间隔检查服务器是否可以登录，可以时返回 true。
// 检查只发一个普通请求，不打开登录页；没开自动重试或被取消时返回 false。
func (e *Engine) waitForPortal(ctx context.Context, msg string) bool {
	for {
		b := e.store.Get().Behavior
		if !b.AutoReconnect || b.RetryMinutes <= 0 {
			e.setStatus(StateError, msg+"，请稍后再试")
			return false
		}
		wait := time.Duration(b.RetryMinutes) * time.Minute
		at := time.Now().Add(wait)
		e.mu.Lock()
		if ctx.Err() != nil {
			e.mu.Unlock()
			return false
		}
		e.status.State = StateError
		e.status.Message = msg
		e.status.Warning = ""
		e.status.RetryAt = &at
		st := e.status
		e.mu.Unlock()
		e.emit(Event{Kind: "status", Status: st})
		e.logf("info", "将在 %s 自动重试（每 %d 分钟检查一次）", at.Format("15:04:05"), b.RetryMinutes)

		if ok, _ := netwatch.Wait(ctx.Done(), netwatch.Changed(), wait); !ok {
			return false
		}
		err := e.probePortal()
		if ctx.Err() != nil {
			return false
		}
		if err == nil {
			e.logf("info", "aTrust 服务器已可登录，正在自动连接…")
			return true
		}
		e.logf("info", "aTrust 服务器仍无法登录：%v", err)
	}
}

// probePortal 检查服务器当前是否接受登录，返回 nil 表示可以尝试。
func (e *Engine) probePortal() error {
	cfgNow := e.store.Get()
	d, err := underlay.New(underlay.Options{AutoDetect: true})
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	domain := cfgNow.Auth.CASDomain
	if domain == "" {
		domain = "CAS票据"
	}
	pe, err := auth.NewSession(hostPort(cfgNow), nil, d.DialContext).CASPortalError(domain)
	if err != nil {
		return err
	}
	if isPortalFull(pe) {
		return pe
	}
	// 其它拒绝原因都是针对占位票据的，说明服务器在正常处理登录。
	return nil
}

// isPortalFull 识别门户因在线用户数达到上限而拒绝登录。
func isPortalFull(err error) bool {
	var pe *auth.PortalError
	return errors.As(err, &pe) && strings.Contains(pe.Message, "并发数上限")
}

var http5xxPattern = regexp.MustCompile(`HTTP 5\d\d\b`)

// isPortalUnavailable 识别服务器/网络的临时故障：门户 5xx、超时、连接被断开。
func isPortalUnavailable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	var op *net.OpError
	return errors.As(err, &op) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || http5xxPattern.MatchString(err.Error())
}

// loginAttemptError 标记“登录流程本身失败”（而不是网络暂时不可达）。
// 连续失败两次后不再自动重试，避免反复弹出 SSO 页面。
type loginAttemptError struct{ err error }

func (e loginAttemptError) Error() string { return e.err.Error() }
func (e loginAttemptError) Unwrap() error { return e.err }

func randomHex(n int) string {
	b := make([]byte, (n+1)/2)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)[:n]
}

func macAddresses() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) == 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.Contains(name, "vethernet") || strings.Contains(name, "vmware") ||
			strings.Contains(name, "virtualbox") || strings.Contains(name, "tap") ||
			strings.Contains(name, "wintun") {
			continue
		}
		out = append(out, strings.ToUpper(iface.HardwareAddr.String()))
	}
	if len(out) == 0 {
		out = []string{"02:00:00:00:00:01"}
	}
	return out
}
