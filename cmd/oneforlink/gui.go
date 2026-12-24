package main

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/oneforlink/oneforlink/internal/assets"
	"github.com/oneforlink/oneforlink/internal/cfg"
	"github.com/oneforlink/oneforlink/internal/easyconnect"
	"github.com/oneforlink/oneforlink/internal/netwatch"
	"github.com/oneforlink/oneforlink/internal/proxy"
	"github.com/oneforlink/oneforlink/internal/tunnel"
	"github.com/oneforlink/oneforlink/internal/univpn"
	"github.com/oneforlink/oneforlink/internal/vpn"

	zlog "github.com/mythologyli/zju-connect/log"
	"github.com/oneforlink/oneforlink/internal/webui"
	"github.com/oneforlink/oneforlink/internal/winui"
)

const windowClassBase = "OneForLinkMainWindow"

type logEntry struct {
	TS    int64  `json:"ts"`
	Level string `json:"level"`
	Text  string `json:"text"`
}

type App struct {
	store  *cfg.Store
	engine *vpn.Engine
	uni    *univpn.Manager
	ec     *easyconnect.Manager
	dialer proxy.Dialer
	px     *proxy.Server
	win    *winui.AppWindow
	wv     webui.WebView

	mu        sync.Mutex
	logs      []logEntry
	logFile   *os.File
	loginCh   chan string
	loginStop chan struct{}
	codeCh    chan string
	uniCancel context.CancelFunc
	ready     bool
	quitting  bool

	loginQuiet bool   // 当前登录由后台重试触发，不抢占前台
	hideHinted bool   // 本次运行已提示过“仍在后台运行”
	lastAt     string // 上次通知过的 aTrust 状态，避免重复通知
	lastUni    string // 上次通知过的 UniVPN 状态
	lastEC     string // 上次通知过的 EasyConnect 状态
}

func windowClassFor(store *cfg.Store) string {
	return windowClassBase + "_" + instanceSuffix(store.Path())
}

func runGUI(store *cfg.Store) {
	winui.EnableDPIAwareness()

	// 按配置目录区分实例：不同目录 = 不同账号/环境，可以同时运行。
	suffix := instanceSuffix(store.Path())
	windowClass := windowClassFor(store)
	if _, first := winui.SingleInstance("OneForLink.SingleInstance." + suffix); !first {
		if hwnd := winui.FindByClass(windowClass); hwnd != 0 {
			winui.ForceShow(hwnd)
		}
		return
	}

	app := &App{store: store}
	dataDir := filepath.Join(cfg.ExeDir(), "data")
	_ = os.MkdirAll(dataDir, 0o755)
	logPath := filepath.Join(dataDir, "oneforlink.log")
	if st, statErr := os.Stat(logPath); statErr == nil && st.Size() > 5<<20 {
		_ = os.Rename(logPath, logPath+".old")
	}
	if lf, openErr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); openErr == nil {
		app.logFile = lf
		defer func() { _ = lf.Close() }()
	}
	// WinTun 的签名 DLL 随程序内嵌，首次运行时释放到 exe 同目录：
	// WireGuard 的加载器只搜索应用目录和 System32，不搜索 PATH。
	if store.Get().TUN.Enabled {
		if tunErr := tunnel.EnsureWintun(cfg.ExeDir()); tunErr != nil {
			app.emitLog("warn", fmt.Sprintf("全局 TUN 模式初始化失败：%v", tunErr))
		} else if !tunnel.IsElevated() {
			app.emitLog("warn", "当前不是管理员权限，aTrust / UniVPN 将退回本机代理模式")
		}
	}
	win, err := winui.NewAppWindow(windowClass, "OneForLink", 1280, 840, assets.IconICO)
	if err != nil {
		winui.MessageBox("OneForLink 启动失败", err.Error())
		return
	}
	app.win = win

	// 旧版本叫 SelfVPN，升级后把 HKCU 启动项迁移到新名字/新 exe。
	if store.Get().Behavior.StartWithWindows {
		_ = winui.SetAutoStart("OneForLink", exePath(), true)
		_ = winui.SetAutoStart("SelfVPN", "", false)
	}

	zlog.SetOutput(&engineLogWriter{app: app})
	if err := netwatch.Start(app.emitLog); err != nil {
		app.emitLog("warn", fmt.Sprintf("无法监听网络变化，断线后改为按超时重连：%v", err))
	}
	win.OnResume = netwatch.Poke
	app.engine = vpn.New(store, filepath.Join(cfg.ExeDir(), "data"), app.emit, app)
	app.uni = univpn.New(store, app.emitUniVPN, app.emitLog)
	app.ec = easyconnect.New(store, app.emitEC, app.emitLog, app.AskCode)
	app.dialer = &serviceDialer{atrust: app.engine, uni: app.uni, ec: app.ec}
	app.px = proxy.New(app.dialer, func(f string, a ...any) {
		app.emitLog("info", fmt.Sprintf(f, a...))
	})
	if app.store.Get().UniVPN.Enabled {
		uniCtx, uniCancel := context.WithCancel(context.Background())
		app.uniCancel = uniCancel
		go app.uni.Monitor(uniCtx)
	}
	if officialATrustRunning() {
		app.emitLog("warn", "检测到官方 aTrust 客户端正在运行：同一账号同时在线可能被服务端互相挤下线，建议先退出官方客户端再连接。")
	}

	wv := webui.NewEmbedded(win.Hwnd, webui.WebViewOptions{
		Debug:              false,
		DataPath:           filepath.Join(cfg.ExeDir(), "data", "webview"),
		NavigationStarting: app.onNavigationStarting,
	})
	if wv == nil {
		winui.MessageBox("OneForLink 启动失败", "无法初始化 WebView2 运行时，请确认系统已安装 Microsoft Edge WebView2 Runtime。")
		return
	}
	app.wv = wv

	if err := wv.Bind("bridge", app.bridge); err != nil {
		winui.MessageBox("OneForLink 启动失败", err.Error())
		return
	}
	// 登录页注入“返回 OneForLink / Esc 取消”按钮；应用自身页面也是通过
	// NavigateToString 加载（hostname 为空），所以按钮不会出现在主界面上。
	if err := wv.Bind("oneforlinkCancelLogin", func() string {
		// 登录还处于等待状态时只取消，Login 返回后引擎会统一调用
		// LoginDone；如果页面已经拿到回调但主界面没有恢复（loginActive
		// 已为 false），这里补一次恢复，避免登录页把窗口卡住。
		active := app.loginActive()
		app.AbortLogin()
		if !active {
			app.LoginDone()
		}
		return ""
	}); err != nil {
		winui.MessageBox("OneForLink 启动失败", err.Error())
		return
	}
	wv.Init(loginCancelScript)

	win.OnResize = func(w, h int) {
		_ = w
		_ = h
		wv.Resize()
	}
	win.OnClose = app.onClose
	win.OnEscape = app.onEscape
	win.OnDestroy = func() {
		// 退出前主动关闭两条隧道与监听端口；不注销门户会话，下次可继续用票据恢复。
		if app.uniCancel != nil {
			app.uniCancel()
		}
		_ = app.uni.Disconnect(context.Background())
		_ = app.ec.Disconnect(context.Background())
		app.engine.Disconnect()
		app.px.Close()
		os.Exit(0)
	}
	win.OnTrayIcon = func(kind string) {
		if kind == "left" {
			win.Restore()
		}
	}
	win.OnTrayCmd = app.onTrayCommand
	win.OnWMApp = func() { app.wv.DrainDispatch() }
	win.TrayMenu = app.trayMenu

	win.SetTrayTip("OneForLink · 未连接")
	wv.SetHtml(assets.IndexHTML)
	app.applyTheme(store.Get().UI.Theme)

	go func() {
		if pg := os.Getenv("ONEFORLINK_PAGE"); pg != "" {
			time.Sleep(1500 * time.Millisecond)
			app.win.Post(func() { app.wv.Eval("nav('" + pg + "')") })
		}
		time.Sleep(400 * time.Millisecond)
		app.px.Apply(store.Get())
		c := store.Get()
		if c.Behavior.AutoConnect {
			// 启动时只做静默恢复（票据/SID/本地密码），需要人工网页登录时
			// 停在“需要登录”，等用户点击后再打开内嵌页面。
			app.engine.ConnectAuto()
		}
		if c.UniVPN.Enabled && c.UniVPN.AutoConnect {
			go func() {
				// 失败原因由 univpn.Manager 统一记录，避免重复日志。
				_ = app.uni.Connect(context.Background())
			}()
		}
		if c.EasyConnect.Enabled && c.EasyConnect.AutoConnect {
			go func() { _ = app.ec.Connect(context.Background()) }()
		}
	}()

	win.MessageLoop()
}

// ---------- 事件 ----------

func (a *App) emit(ev vpn.Event) {
	switch ev.Kind {
	case "status":
		a.emitStatus(ev.Status)
	case "log":
		a.emitLog(ev.Level, ev.Text)
	default:
		a.postEvent(ev)
	}
}

func (a *App) emitLog(level, text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	entry := logEntry{TS: time.Now().UnixMilli(), Level: level, Text: text}
	a.mu.Lock()
	a.logs = append(a.logs, entry)
	if len(a.logs) > 4000 {
		a.logs = a.logs[len(a.logs)-4000:]
	}
	if a.logFile != nil {
		_, _ = fmt.Fprintf(a.logFile, "%s\t%s\t%s\n", time.Now().Format("2006-01-02 15:04:05.000"), level, text)
	}
	a.mu.Unlock()
	a.postEvent(vpn.Event{Kind: "log", Level: level, Text: text})
}

func (a *App) emitStatus(st vpn.Status) {
	tip := "OneForLink · "
	switch st.State {
	case vpn.StateConnected:
		tip += "已连接 " + st.IP
	case vpn.StateConnecting, vpn.StateNeedsLogin:
		tip += "连接中…"
	case vpn.StateError:
		tip += "连接失败"
	default:
		tip += "未连接"
	}
	a.win.Post(func() {
		a.win.SetTrayTip(tip)
		if st.State == vpn.StateConnected {
			a.win.SetTitle("OneForLink · 已连接")
		} else {
			a.win.SetTitle("OneForLink")
		}
	})
	a.postEvent(vpn.Event{Kind: "status", Status: st})
	a.notifyATrust(st)
}

// notify 发送 Windows 通知；点击通知会打开主窗口。
func (a *App) notify(title, text string, warning bool) {
	a.win.Post(func() { a.win.Balloon(title, text, warning) })
}

// changed 记录通知状态，只有和上次不同才返回 true。
func (a *App) changed(last *string, key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if *last == key {
		return false
	}
	*last = key
	return true
}

// notifyATrust 在 aTrust 连上、失败或需要登录时通知一次。
func (a *App) notifyATrust(st vpn.Status) {
	switch st.State {
	case vpn.StateConnected:
		if a.changed(&a.lastAt, "connected") {
			text := "校园网已可以访问"
			if st.IP != "" {
				text += "，虚拟 IP " + st.IP
			}
			if st.Warning != "" {
				text = "隧道已建立，但目标探测失败：" + st.Warning
			}
			a.notify("aTrust 已连接", text, st.Warning != "")
		}
	case vpn.StateError:
		if a.changed(&a.lastAt, "error:"+st.Message) {
			text := st.Message
			if st.RetryAt != nil {
				text += fmt.Sprintf("。每 %d 分钟自动重试，连上后会通知你。", a.store.Get().Behavior.RetryMinutes)
			}
			a.notify("aTrust 连接失败", text, true)
		}
	case vpn.StateNeedsLogin:
		if a.changed(&a.lastAt, "needs-login") && !a.win.Visible() {
			a.notify("aTrust 需要登录", "点击这里打开 OneForLink 登录。", true)
		}
	case vpn.StateConnecting:
		// 自动重试期间保留上次的失败记录，避免同一原因反复通知。
		a.mu.Lock()
		if a.lastAt == "connected" {
			a.lastAt = ""
		}
		a.mu.Unlock()
	default:
		a.changed(&a.lastAt, "")
	}
}

func (a *App) notifyUniVPN(st univpn.Status) {
	switch {
	case st.Connected:
		if a.changed(&a.lastUni, "connected") {
			a.notify("UniVPN 已连接", "虚拟 IP "+st.VirtualIP, false)
		}
	case st.State == univpn.StateError && st.Error != "":
		if a.changed(&a.lastUni, "error") {
			a.notify("UniVPN 连接失败", st.Error, true)
		}
	case st.State == univpn.StateConnecting:
		a.mu.Lock()
		if a.lastUni == "connected" {
			a.lastUni = ""
		}
		a.mu.Unlock()
	default:
		a.changed(&a.lastUni, "")
	}
}

func (a *App) postEvent(ev vpn.Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	a.postRawEvent(b)
}

func (a *App) postRawEvent(b []byte) {
	payload := string(b)
	a.win.Post(func() {
		if a.ready {
			a.wv.Eval("window.appEvent(" + payload + ")")
		}
	})
}

// emitUniVPN pushes the parallel UniVPN service state to the page. It is a
// separate event kind so the aTrust status machine stays unchanged.
func (a *App) emitUniVPN(st univpn.Status) {
	b, err := json.Marshal(map[string]any{"kind": "univpn-status", "univpn": st})
	if err != nil {
		return
	}
	a.postRawEvent(b)
	a.notifyUniVPN(st)
}

// emitEC pushes the EasyConnect channel state to the page.
func (a *App) emitEC(st easyconnect.Status) {
	b, err := json.Marshal(map[string]any{"kind": "easyconnect-status", "easyconnect": st})
	if err != nil {
		return
	}
	a.postRawEvent(b)
	switch {
	case st.Connected:
		if a.changed(&a.lastEC, "connected") {
			text := "TCP 隧道已就绪"
			if st.VirtualIP != "" {
				text = "虚拟 IP " + st.VirtualIP
			}
			a.notify("EasyConnect 已连接", text, false)
		}
	case st.State == easyconnect.StateError && st.Error != "":
		if a.changed(&a.lastEC, "error") {
			a.notify("EasyConnect 连接失败", st.Error, true)
		}
	default:
		a.changed(&a.lastEC, "")
	}
}

// ---------- 登录界面（LoginUI） ----------

// loginCancelScript 在真实网页（登录页）右上角注入“返回 OneForLink”按钮，
// 并支持 Esc 取消。主界面通过 NavigateToString 加载，hostname 为空，
// 因此不会显示这个按钮。
const loginCancelScript = `(function () {
  function cancel() {
    try { if (window.oneforlinkCancelLogin) window.oneforlinkCancelLogin(); } catch (e) {}
  }
  function install() {
    if (!/^https?:$/.test(location.protocol) || !location.hostname) return;
    if (document.getElementById('oneforlink-login-exit')) return;
    var b = document.createElement('button');
    b.id = 'oneforlink-login-exit';
    b.type = 'button';
    b.textContent = '← 返回 OneForLink';
    b.title = '取消登录并返回 OneForLink（Esc）';
    b.style.cssText = 'position:fixed;top:14px;right:14px;z-index:2147483647;padding:8px 14px;border-radius:8px;border:1px solid rgba(255,255,255,.3);background:#005fb8;color:#fff;font:13px/1.2 "Microsoft YaHei UI",sans-serif;cursor:pointer;box-shadow:0 6px 18px rgba(0,0,0,.28);';
    b.addEventListener('click', function (e) { e.preventDefault(); e.stopPropagation(); cancel(); });
    document.documentElement.appendChild(b);
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') { e.preventDefault(); cancel(); }
    }, true);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', install);
  } else {
    install();
  }
})();`

func (a *App) Login(loginURL string, quiet bool) (string, error) {
	ch := make(chan string, 1)
	stop := make(chan struct{})
	a.mu.Lock()
	if a.loginStop != nil {
		close(a.loginStop)
	}
	a.loginStop = stop
	a.loginCh = ch
	a.loginQuiet = quiet
	a.mu.Unlock()

	a.win.Post(func() {
		if !quiet {
			a.win.Restore()
		}
		a.win.SetTitle("登录 · OneForLink")
		a.wv.Navigate(loginURL)
	})

	// 已保存账号密码时，在 SSO 页面加载过程中持续尝试自动填写；
	// 登录流程返回（成功/取消/超时）后协程自动退出。
	done := make(chan struct{})
	defer close(done)
	if c := a.store.Get(); c.Auth.Remember {
		go a.runSSOAutofill(done)
	}
	if quiet {
		// 后台登录没能自动完成（验证码、密码变更等）时提醒用户来处理。
		go func() {
			select {
			case <-done:
			case <-time.After(25 * time.Second):
				if !a.win.Visible() {
					a.notify("aTrust 需要手动登录", "自动登录没有完成，点击这里打开登录页。", true)
				}
			}
		}()
	}

	select {
	case cb := <-ch:
		return cb, nil
	case <-stop:
		return "", vpn.ErrLoginCanceled
	case <-time.After(8 * time.Minute):
		return "", fmt.Errorf("登录超时")
	}
}

// runSSOAutofill 在登录页上定时注入填写脚本。脚本自身校验域名白名单，
// 只在统一身份认证页面操作；遇到验证码/滑块时只填不提交。
func (a *App) runSSOAutofill(done <-chan struct{}) {
	c := a.store.Get()
	user := strings.TrimSpace(c.Auth.Username)
	pwd := cfg.UnprotectSecret(c.Auth.Password)
	if !c.Auth.Remember || (user == "" && pwd == "") {
		return
	}
	hosts := ssoAutofillHosts(c)
	if len(hosts) == 0 {
		return
	}
	autoSubmit := c.Auth.AutoLogin && pwd != ""
	script := buildSSOAutofillJS(hosts, user, pwd, autoSubmit)
	if autoSubmit {
		a.emitLog("info", "已启用保存的登录信息：自动填写并提交统一身份认证表单")
	} else {
		a.emitLog("info", "已启用保存的登录信息：自动填写统一身份认证表单")
	}
	t := time.NewTicker(700 * time.Millisecond)
	defer t.Stop()
	for i := 0; i < 130; i++ {
		select {
		case <-done:
			return
		case <-t.C:
			a.win.Post(func() { a.wv.Eval(script) })
		}
	}
}

// AbortLogin 取消正在等待的网页登录。
func (a *App) AbortLogin() {
	a.mu.Lock()
	if a.loginStop != nil {
		close(a.loginStop)
		a.loginStop = nil
	}
	a.loginCh = nil
	a.mu.Unlock()
}

// loginActive 表示当前确实有一个内嵌登录页在等待结果。
func (a *App) loginActive() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.loginCh != nil
}

func (a *App) LoginDone() {
	a.mu.Lock()
	quiet := a.loginQuiet
	a.mu.Unlock()
	a.win.Post(func() {
		if !quiet {
			a.win.Restore()
		}
		a.win.SetTitle("OneForLink")
		a.showAppUI()
	})
}

func (a *App) showAppUI() {
	a.wv.SetHtml(assets.IndexHTML)
	a.ready = true
}

func (a *App) onNavigationStarting(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	if u.Path == "/passport/v1/auth/cas" && u.Query().Get("ticket") != "" {
		a.emitLog("info", "已捕获统一身份认证回调票据")
		a.mu.Lock()
		ch := a.loginCh
		a.loginCh = nil
		a.mu.Unlock()
		if ch != nil {
			select {
			case ch <- uri:
			default:
			}
		}
		return true
	}
	return false
}

func (a *App) AskCode(message string, canSkip bool) (string, bool, error) {
	ch := make(chan string, 1)
	a.mu.Lock()
	a.codeCh = ch
	a.mu.Unlock()

	text := message
	if text == "" {
		text = "请输入验证码"
	}
	if canSkip {
		text += "（发送空值可跳过二次认证）"
	}
	a.emitLog("info", text)
	a.postEvent(vpn.Event{Kind: "ask-code", Text: text})

	select {
	case code := <-ch:
		return code, false, nil
	case <-time.After(5 * time.Minute):
		return "", false, fmt.Errorf("等待验证码超时")
	}
}

// ---------- JS 桥 ----------

type bridgeResult map[string]any

func (a *App) bridge(cmd, payload string) (any, error) {
	var req map[string]any
	if strings.TrimSpace(payload) != "" {
		_ = json.Unmarshal([]byte(payload), &req)
	}
	res, err := a.dispatch(cmd, req)
	if err != nil {
		return bridgeResult{"error": err.Error()}, nil
	}
	return res, nil
}

func (a *App) dispatch(cmd string, req map[string]any) (any, error) {
	switch cmd {
	case "init":
		a.mu.Lock()
		a.ready = true
		logs := append([]logEntry{}, a.logs...)
		a.mu.Unlock()
		c := a.store.Get()
		hasPassword := strings.TrimSpace(c.Auth.Password) != ""
		hasUniPassword := strings.TrimSpace(c.UniVPN.Password) != ""
		hasECPassword := strings.TrimSpace(c.EasyConnect.Password) != ""
		c.Auth.Password = "" // 不把密文/明文暴露给页面
		c.UniVPN.Password = ""
		c.EasyConnect.Password = ""
		c.EasyConnect.TOTPSecret = ""
		sessionUser, hasTicket := a.engine.SessionInfo()
		return bridgeResult{
			"config":         c,
			"status":         a.engine.Status(),
			"univpn":         a.uni.Status(),
			"easyconnect":    a.ec.Status(),
			"logs":           logs,
			"paths":          bridgeResult{"config": a.store.Path(), "data": filepath.Join(cfg.ExeDir(), "data")},
			"version":        version(),
			"systemDark":     winui.SystemPrefersDark(),
			"hasPassword":    hasPassword,
			"hasUniPassword": hasUniPassword,
			"hasECPassword":  hasECPassword,
			"hasTicket":      hasTicket,
			"sessionUser":    sessionUser,
			"officialATrust": officialATrustRunning(),
		}, nil

	case "saveConfig":
		raw, _ := json.Marshal(req["config"])
		var c cfg.Config
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("配置格式错误：%v", err)
		}
		old := a.store.Get()
		// 页面不会拿到已保存的密码，因此空值表示“保持原密码不变”。
		// 密码只在网页登录自动填写和本地密码方式下才有意义。
		if c.Auth.Password == "" {
			if c.Auth.Remember || c.Auth.Mode == "psw" {
				c.Auth.Password = old.Auth.Password
			}
		}
		if c.Auth.Mode == "psw" && c.Auth.Password == "" {
			return nil, fmt.Errorf("本地密码方式需要填写密码")
		}
		if c.Auth.Mode == "cas" && !c.Auth.Remember {
			c.Auth.Password = ""
			c.Auth.AutoLogin = false
		}
		if c.UniVPN.Password == "" {
			// 页面不会拿到已保存的 UniVPN 密码，空值表示保持不变。
			c.UniVPN.Password = old.UniVPN.Password
		}
		if c.EasyConnect.Password == "" {
			c.EasyConnect.Password = old.EasyConnect.Password
		}
		if c.EasyConnect.TOTPSecret == "" {
			c.EasyConnect.TOTPSecret = old.EasyConnect.TOTPSecret
		}
		if err := a.store.Set(c); err != nil {
			return nil, err
		}
		saved := a.store.Get()
		hasPassword := strings.TrimSpace(saved.Auth.Password) != ""
		hasUniPassword := strings.TrimSpace(saved.UniVPN.Password) != ""
		hasECPassword := strings.TrimSpace(saved.EasyConnect.Password) != ""
		saved.Auth.Password = ""
		saved.UniVPN.Password = ""
		saved.EasyConnect.Password = ""
		saved.EasyConnect.TOTPSecret = ""

		_ = winui.SetAutoStart("OneForLink", exePath(), saved.Behavior.StartWithWindows)
		// 清掉旧版本写入的启动项，避免 exe 改名后开机启动指向不存在的文件。
		_ = winui.SetAutoStart("SelfVPN", "", false)
		a.applyTheme(saved.UI.Theme)
		if err := a.px.Apply(saved); err != nil {
			a.emitLog("warn", err.Error())
		}
		if old.Server.Address != saved.Server.Address || old.Server.Port != saved.Server.Port ||
			old.Auth.Mode != saved.Auth.Mode || old.Auth.Username != saved.Auth.Username {
			if a.engine.IsConnected() {
				go a.engine.Reconnect("配置已更改")
			}
		}
		return bridgeResult{"config": saved, "hasPassword": hasPassword, "hasUniPassword": hasUniPassword, "hasECPassword": hasECPassword}, nil

	case "clearPassword":
		if _, err := a.store.Update(func(c *cfg.Config) { c.Auth.Password = "" }); err != nil {
			return nil, err
		}
		return bridgeResult{"hasPassword": false}, nil

	case "clearUniPassword":
		if _, err := a.store.Update(func(c *cfg.Config) { c.UniVPN.Password = "" }); err != nil {
			return nil, err
		}
		return bridgeResult{"hasUniPassword": false}, nil

	case "sessionInfo":
		user, ticket := a.engine.SessionInfo()
		return bridgeResult{
			"username":    user,
			"hasTicket":   ticket,
			"hasPassword": strings.TrimSpace(a.store.Get().Auth.Password) != "",
		}, nil

	case "connect":
		warning := ""
		if officialATrustRunning() {
			warning = "检测到官方 aTrust 客户端正在运行：同一账号可能被互相挤下线，建议先退出官方客户端"
			a.emitLog("warn", warning)
		}
		a.changed(&a.lastAt, "") // 用户主动连接：结果总要通知
		a.engine.Connect()
		return bridgeResult{"warning": warning}, nil

	case "disconnect":
		a.engine.Disconnect()
		return bridgeResult{}, nil

	case "univpnConnect":
		if !a.store.Get().UniVPN.Enabled {
			return nil, fmt.Errorf("UniVPN 服务未启用")
		}
		go func() {
			// 失败原因由 univpn.Manager 统一记录，避免重复日志。
			_ = a.uni.Connect(context.Background())
		}()
		return bridgeResult{}, nil

	case "univpnDisconnect":
		go func() {
			if err := a.uni.Disconnect(context.Background()); err != nil {
				a.emitLog("warn", fmt.Sprintf("UniVPN 断开失败：%v", err))
			}
		}()
		return bridgeResult{}, nil

	case "univpnStatus":
		return bridgeResult{"univpn": a.uni.Status()}, nil

	case "clearECPassword":
		if _, err := a.store.Update(func(c *cfg.Config) {
			c.EasyConnect.Password = ""
			c.EasyConnect.TOTPSecret = ""
		}); err != nil {
			return nil, err
		}
		return bridgeResult{"hasECPassword": false}, nil

	case "easyConnectConnect":
		if !a.store.Get().EasyConnect.Enabled {
			return nil, fmt.Errorf("EasyConnect 服务未启用")
		}
		go func() { _ = a.ec.Connect(context.Background()) }()
		return bridgeResult{}, nil

	case "easyConnectDisconnect":
		go func() { _ = a.ec.Disconnect(context.Background()) }()
		return bridgeResult{}, nil

	case "easyConnectStatus":
		return bridgeResult{"easyconnect": a.ec.Status()}, nil

	case "reconnect":
		a.emitLog("info", "手动重连")
		a.engine.Connect()
		return bridgeResult{}, nil

	case "testDial":
		target, _ := req["target"].(string)
		target = strings.TrimSpace(target)
		if target == "" {
			return nil, fmt.Errorf("目标地址为空")
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		conn, err := a.dialer.DialContext(ctx, "tcp", target)
		if err == nil {
			_ = conn.Close()
		}
		ms := time.Since(start).Milliseconds()
		if err != nil {
			return bridgeResult{"ok": false, "error": err.Error(), "ms": ms}, nil
		}
		return bridgeResult{"ok": true, "ms": ms}, nil

	case "copy":
		text, _ := req["text"].(string)
		return bridgeResult{"ok": winui.CopyText(text)}, nil

	case "openConfig":
		return bridgeResult{}, winui.ShellOpen(a.store.Path())

	case "openDataDir":
		return bridgeResult{}, winui.ShellOpen(filepath.Join(cfg.ExeDir(), "data"))

	case "forgetSession":
		a.engine.Disconnect()
		a.engine.ForgetSession()
		return bridgeResult{}, nil

	case "fixSSH":
		msg, err := installSSHConfig()
		if err != nil {
			return bridgeResult{"ok": false, "error": err.Error()}, nil
		}
		return bridgeResult{"ok": true, "message": msg}, nil

	case "removeSSH":
		msg, err := removeSSHConfig()
		if err != nil {
			return bridgeResult{"ok": false, "error": err.Error()}, nil
		}
		return bridgeResult{"ok": true, "message": msg}, nil

	case "submitCode":
		code, _ := req["code"].(string)
		a.mu.Lock()
		ch := a.codeCh
		a.codeCh = nil
		a.mu.Unlock()
		if ch != nil {
			select {
			case ch <- code:
			default:
			}
		}
		return bridgeResult{}, nil

	case "theme":
		theme, _ := req["theme"].(string)
		a.applyTheme(theme)
		return bridgeResult{}, nil

	case "minimize":
		a.win.Post(a.hideToBackground)
		return bridgeResult{}, nil

	case "quit":
		a.quitting = true
		a.win.Post(func() { a.win.Destroy() })
		return bridgeResult{}, nil

	case "resources":
		rs, err := a.engine.IPResources()
		if err != nil {
			return bridgeResult{"resources": []vpn.IPResource{}, "error": err.Error()}, nil
		}
		return bridgeResult{"resources": rs}, nil
	}
	return nil, fmt.Errorf("未知命令：%s", cmd)
}

func (a *App) applyTheme(theme string) {
	dark := false
	switch theme {
	case "dark":
		dark = true
	case "light":
		dark = false
	default:
		dark = winui.SystemPrefersDark()
	}
	a.win.Post(func() { a.win.SetDarkMode(dark) })
}

// ---------- 托盘 / 关闭 ----------

func (a *App) trayMenu() []winui.MenuItem {
	connected := a.engine.IsConnected()
	st := a.engine.Status()
	items := []winui.MenuItem{
		{ID: 100, Label: "显示 OneForLink", Enabled: true},
		{ID: 0, Sep: true},
	}
	if connected {
		items = append(items, winui.MenuItem{ID: 101, Label: "断开连接", Enabled: true})
	} else if st.RetryAt != nil {
		items = append(items,
			winui.MenuItem{ID: 102, Label: "立即重试", Enabled: true},
			winui.MenuItem{ID: 101, Label: "停止自动重试", Enabled: true})
	} else {
		items = append(items, winui.MenuItem{ID: 102, Label: "连接", Enabled: st.State != vpn.StateConnecting})
	}
	if a.loginActive() {
		items = append(items, winui.MenuItem{ID: 105, Label: "取消登录", Enabled: true})
	}
	if ucfg := a.store.Get().UniVPN; ucfg.Enabled {
		ust := a.uni.Status()
		if ust.Connected {
			items = append(items, winui.MenuItem{ID: 111, Label: "断开 UniVPN", Enabled: true})
		} else if ust.State != univpn.StateConnecting && ust.State != univpn.StateDisconnecting {
			items = append(items, winui.MenuItem{ID: 110, Label: "连接 UniVPN", Enabled: ust.Installed})
		}
	}
	if ecfg := a.store.Get().EasyConnect; ecfg.Enabled {
		est := a.ec.Status()
		if est.Connected {
			items = append(items, winui.MenuItem{ID: 121, Label: "断开 EasyConnect", Enabled: true})
		} else if est.State != easyconnect.StateConnecting {
			items = append(items, winui.MenuItem{ID: 120, Label: "连接 EasyConnect", Enabled: est.Installed})
		}
	}
	items = append(items,
		winui.MenuItem{ID: 103, Label: "重连", Enabled: true},
		winui.MenuItem{ID: 0, Sep: true},
		winui.MenuItem{ID: 104, Label: "退出", Enabled: true},
	)
	return items
}

func (a *App) onTrayCommand(id int) {
	switch id {
	case 100:
		a.win.Restore()
	case 101:
		a.engine.Disconnect()
	case 102:
		a.changed(&a.lastAt, "")
		a.engine.Connect()
	case 103:
		a.emitLog("info", "从托盘重连")
		a.changed(&a.lastAt, "")
		a.engine.Connect()
	case 105:
		a.AbortLogin()
		a.engine.Disconnect()
	case 110:
		go func() {
			// 失败原因由 univpn.Manager 统一记录，避免重复日志。
			_ = a.uni.Connect(context.Background())
		}()
	case 111:
		go func() {
			if err := a.uni.Disconnect(context.Background()); err != nil {
				a.emitLog("warn", fmt.Sprintf("UniVPN 断开失败：%v", err))
			}
		}()
	case 120:
		go func() { _ = a.ec.Connect(context.Background()) }()
	case 121:
		go func() { _ = a.ec.Disconnect(context.Background()) }()
	case 104:
		a.quitting = true
		a.win.Post(func() { a.win.Destroy() })
	}
}

func (a *App) onClose() bool {
	if a.quitting || !a.store.Get().Behavior.CloseToTray || !a.win.TrayAvailable() {
		a.engine.Disconnect()
		a.px.Close()
		return true
	}
	a.hideToBackground()
	return false
}

// hideToBackground 收起到托盘；没有托盘图标时退回普通最小化，避免窗口找不回来。
func (a *App) hideToBackground() {
	if !a.win.TrayAvailable() {
		a.win.Minimize()
		return
	}
	a.win.Hide()
	if !a.hideHinted {
		a.hideHinted = true
		a.win.Balloon("OneForLink 仍在后台运行", "隧道与端口转发会继续工作，点击托盘图标可以重新打开。", false)
	}
}

// onEscape：登录页上是取消登录，其它时候收起到后台。
func (a *App) onEscape() {
	if a.loginActive() {
		a.AbortLogin()
		return
	}
	a.hideToBackground()
}

// ---------- 工具 ----------

// engineLogWriter 把 zju-connect 引擎的日志转发到界面日志面板。
type engineLogWriter struct{ app *App }

func (w *engineLogWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(string(p), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// 去掉 Go 标准库日志的时间戳前缀
		if len(line) > 20 && line[4] == '/' && line[7] == '/' && line[10] == ' ' {
			if idx := strings.Index(line[11:], " "); idx > 0 {
				line = line[11+idx+1:]
			}
		}
		level := "info"
		if strings.HasPrefix(line, "fatal:") || strings.Contains(line, "error") || strings.Contains(line, "失败") {
			level = "warn"
		}
		w.app.emitLog(level, line)
	}
	return len(p), nil
}

func instanceSuffix(p string) string {
	sum := sha1.Sum([]byte(strings.ToLower(filepath.Clean(p))))
	return hex.EncodeToString(sum[:4])
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"error":"编码失败"}`
	}
	return string(b)
}

func exePath() string {
	p, err := os.Executable()
	if err != nil {
		return "OneForLink.exe"
	}
	return p
}

func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" && len(s.Value) > 7 {
			return s.Value[:7]
		}
	}
	return "dev"
}
