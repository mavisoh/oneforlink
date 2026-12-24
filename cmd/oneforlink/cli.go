package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/oneforlink/oneforlink/internal/cfg"
	"github.com/oneforlink/oneforlink/internal/easyconnect"
	"github.com/oneforlink/oneforlink/internal/netwatch"
	"github.com/oneforlink/oneforlink/internal/proxy"
	"github.com/oneforlink/oneforlink/internal/tunnel"
	"github.com/oneforlink/oneforlink/internal/univpn"
	"github.com/oneforlink/oneforlink/internal/vpn"
	"github.com/oneforlink/oneforlink/internal/winui"
)

func main() {
	// 发布版是 Windows GUI 子系统（不弹黑色 cmd 窗口）。命令行用法在这里
	// 附加/创建控制台；--proxy-command 必须保留 ssh 的管道，不能附加。
	if wantsCLIConsole() {
		ensureConsole()
	}
	var (
		headless  = flag.Bool("cli", false, "无界面模式（调试用）")
		authInfo  = flag.Bool("auth-info", false, "只查询服务器的认证方式并退出")
		loginMode = flag.String("login", "callback", "无界面登录方式：callback（系统浏览器 + 本地回调）| paste（粘贴回调地址）")
		configDir = flag.String("config-dir", "", "配置目录，默认 exe 所在目录")
		port      = flag.Int("callback-port", 8923, "本地回调端口")
		proxyCmd  = flag.Bool("proxy-command", false, "SSH ProxyCommand 模式（内部使用）")
		sshFix    = flag.Bool("ssh-fix", false, "把内网 SSH 主机接到 OneForLink 本地代理（写入 ~/.ssh/config）")
		sshRemove = flag.Bool("ssh-remove", false, "移除 OneForLink 写入的 SSH 配置块")
	)
	flag.Parse()

	store, err := cfg.NewStore(*configDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "读取配置失败：", err)
		os.Exit(1)
	}

	if *sshFix {
		msg, err := installSSHConfig()
		if err != nil {
			fmt.Fprintln(os.Stderr, "修复 SSH 配置失败：", err)
			os.Exit(1)
		}
		fmt.Println(msg)
		return
	}
	if *sshRemove {
		msg, err := removeSSHConfig()
		if err != nil {
			fmt.Fprintln(os.Stderr, "移除 SSH 配置失败：", err)
			os.Exit(1)
		}
		fmt.Println(msg)
		return
	}
	if *proxyCmd {
		runProxyCommand(store)
		return
	}

	conf := store.Get()

	if *authInfo {
		runAuthInfo(conf)
		return
	}
	if *headless {
		runHeadless(store, *loginMode, *port)
		return
	}
	// 全局 TUN 模式需要管理员权限。已有实例时先聚焦它，避免重复 UAC；
	// 用户取消 UAC 时继续以普通权限启动，两个服务会自动退回代理模式。
	if conf := store.Get(); conf.TUN.Enabled && !tunnel.IsElevated() {
		if hwnd := winui.FindByClass(windowClassFor(store)); hwnd != 0 {
			winui.ForceShow(hwnd)
			return
		}
		if exe, exeErr := os.Executable(); exeErr == nil {
			if err := tunnel.RelaunchElevated(exe, os.Args[1:]); err == nil {
				return
			}
		}
	}
	runGUI(store)
}

// runProxyCommand 是供 OpenSSH ProxyCommand 调用的最小 SOCKS5 客户端：
// 把 stdin/stdout 原样接到本机 SOCKS5 代理的 CONNECT 流上。
func runProxyCommand(store *cfg.Store) {
	args := flag.Args()
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "用法：OneForLink.exe --proxy-command <host> <port>")
		os.Exit(2)
	}
	host := args[0]
	port, err := strconv.Atoi(args[1])
	if err != nil || port <= 0 || port > 65535 {
		fmt.Fprintf(os.Stderr, "无效端口：%s\n", args[1])
		os.Exit(2)
	}
	socksAddr := strings.TrimSpace(store.Get().Proxy.Socks)
	if socksAddr == "" {
		fmt.Fprintln(os.Stderr, "OneForLink 的 SOCKS5 代理未启用")
		os.Exit(1)
	}
	// 本地 SOCKS5 端口，正常应在毫秒级建立；超时太长只会拖慢 SSH 报错。
	conn, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		// OneForLink 没在运行时，允许 SSH 直接连接：这样在校内网/其它 VPN 下
		// 原来的 ssh 配置仍然可用，不会被 ProxyCommand 无谓地卡住。
		if fallbackDirect(host, port) {
			return
		}
		fmt.Fprintf(os.Stderr, "连接 OneForLink SOCKS5 代理失败：%v\n", err)
		os.Exit(1)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		if fallbackDirect(host, port) {
			return
		}
		os.Exit(1)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(br, method); err != nil || method[0] != 0x05 || method[1] != 0x00 {
		_ = conn.Close()
		if fallbackDirect(host, port) {
			return
		}
		fmt.Fprintln(os.Stderr, "SOCKS5 代理握手失败")
		os.Exit(1)
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			fmt.Fprintln(os.Stderr, "主机名过长")
			os.Exit(2)
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		if fallbackDirect(host, port) {
			return
		}
		os.Exit(1)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(br, reply); err != nil || reply[0] != 0x05 {
		_ = conn.Close()
		if fallbackDirect(host, port) {
			return
		}
		fmt.Fprintln(os.Stderr, "SOCKS5 CONNECT 响应无效")
		os.Exit(1)
	}
	if reply[1] != 0x00 {
		_ = conn.Close()
		if fallbackDirect(host, port) {
			return
		}
		fmt.Fprintf(os.Stderr, "SOCKS5 CONNECT 被拒绝（状态 0x%02X）\n", reply[1])
		os.Exit(1)
	}
	var addrLen int
	switch reply[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			os.Exit(1)
		}
		addrLen = int(l[0])
	default:
		os.Exit(1)
	}
	if _, err := io.CopyN(io.Discard, br, int64(addrLen+2)); err != nil {
		os.Exit(1)
	}
	relayStdio(conn, br)
}

func fallbackDirect(host string, port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 8*time.Second)
	if err != nil {
		return false
	}
	relayStdio(conn, nil)
	return true
}

func relayStdio(conn net.Conn, buffered *bufio.Reader) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(conn, os.Stdin)
		if cw, ok := conn.(*net.TCPConn); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		if buffered != nil {
			_, _ = io.Copy(os.Stdout, buffered)
		} else {
			_, _ = io.Copy(os.Stdout, conn)
		}
		done <- struct{}{}
	}()
	<-done
	_ = conn.Close()
	<-done
}

func runAuthInfo(conf cfg.Config) {
	if strings.TrimSpace(conf.Server.Address) == "" {
		fmt.Fprintln(os.Stderr, "尚未配置 aTrust 服务器：请先在 config.json 填写 server.address（例如 vpn.example.edu.cn），或打开图形界面在 aTrust 页填写。")
		os.Exit(1)
	}
	list, err := vpn.AuthInfo(conf)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, a := range list {
		fmt.Printf("%-12s %-16s %s\n", a.AuthType, a.LoginDomain, a.AuthName)
	}
}

type cliUI struct {
	reader *bufio.Reader
	mode   string
	port   int
	conf   cfg.Config
}

func (u *cliUI) Login(loginURL string, _ bool) (string, error) {
	if u.mode == "paste" {
		fmt.Println("请在浏览器中打开下列地址并完成登录：")
		fmt.Println(loginURL)
		openBrowser(loginURL)
		fmt.Print("把地址栏里的 https://.../passport/v1/auth/cas?ticket=... 粘贴回车：")
		line, err := u.reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(line), nil
	}

	// callback 模式：把 CAS 的 service 指向本地端口，拿到未被消耗的 ticket。
	// CAS 地址来自配置（auth.casLoginUrl），留空时由服务器地址推导。
	base := u.conf.EffectiveCASLoginURL()
	if base == "" {
		return "", fmt.Errorf("无法确定统一身份认证地址：请在 config.json 填写 server.address，或显式填写 auth.casLoginUrl（例如 https://sso.example.edu.cn/login）")
	}
	cbURL := fmt.Sprintf("http://127.0.0.1:%d/cb", u.port)
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	sso := base + sep + "service=" + urlEncode(cbURL)

	fmt.Println("正在打开浏览器进行统一身份认证…")
	fmt.Println("如果浏览器没有弹出，请手动打开：")
	fmt.Println(sso)

	ch := make(chan string, 1)
	srv := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", u.port)}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ticket := r.URL.Query().Get("ticket")
		if ticket != "" {
			select {
			case ch <- cbURL + "?ticket=" + ticket:
			default:
			}
			_, _ = w.Write([]byte("<h3>登录成功，可以关闭此页面</h3>"))
			return
		}
		_, _ = w.Write([]byte("waiting"))
	})
	go func() { _ = srv.ListenAndServe() }()
	defer srv.Shutdown(context.Background())
	openBrowser(sso)

	select {
	case cb := <-ch:
		return cb, nil
	case <-time.After(5 * time.Minute):
		return "", fmt.Errorf("等待登录超时")
	}
}

func (u *cliUI) LoginDone() {}

func (u *cliUI) AskCode(message string, canSkip bool) (string, bool, error) {
	fmt.Println(message)
	fmt.Print("请输入验证码：")
	line, err := u.reader.ReadString('\n')
	if err != nil {
		return "", false, err
	}
	code := strings.TrimSpace(line)
	skip := false
	if canSkip && strings.HasPrefix(code, "$") {
		code = strings.TrimPrefix(code, "$")
		skip = true
	}
	return code, skip, nil
}

func runHeadless(store *cfg.Store, loginMode string, port int) {
	conf := store.Get()
	if strings.TrimSpace(conf.Server.Address) == "" && !conf.UniVPN.Enabled && !conf.EasyConnect.Enabled {
		fmt.Println("首次运行：尚未配置任何 VPN 服务器。")
		fmt.Println("请编辑 config.json（与 exe 同目录）填写 server.address / univpn / easyconnect，或直接运行图形界面按提示填写。")
		fmt.Println("示例见仓库里的 config.example.json。")
		return
	}
	ui := &cliUI{reader: bufio.NewReader(os.Stdin), mode: loginMode, port: port, conf: conf}

	emit := func(ev vpn.Event) {
		switch ev.Kind {
		case "status":
			fmt.Printf("[状态] %s %s\n", ev.Status.State, ev.Status.Message)
		case "log":
			fmt.Printf("[%s] %s\n", ev.Level, ev.Text)
		}
	}

	if err := netwatch.Start(func(level, text string) { fmt.Printf("[%s] %s\n", level, text) }); err != nil {
		fmt.Println("无法监听网络变化：", err)
	}
	engine := vpn.New(store, filepath.Join(cfg.ExeDir(), "data"), emit, ui)
	logf := func(level, text string) { fmt.Printf("[%s] %s\n", level, text) }
	uni := univpn.New(store, func(st univpn.Status) {
		fmt.Printf("[UniVPN] %s %s\n", st.State, st.Message)
	}, logf)
	ec := easyconnect.New(store, func(st easyconnect.Status) {
		fmt.Printf("[EasyConnect] %s %s\n", st.State, st.Message)
	}, logf, ui.AskCode)
	dialer := &serviceDialer{atrust: engine, uni: uni, ec: ec}
	px := proxy.New(dialer, func(f string, a ...any) { fmt.Printf("[代理] "+f+"\n", a...) })

	if err := px.Apply(store.Get()); err != nil {
		fmt.Println("代理启动警告：", err)
	}

	if strings.TrimSpace(conf.Server.Address) != "" {
		engine.Connect()
	}
	if conf.UniVPN.Enabled {
		go func() { _ = uni.Connect(context.Background()) }()
	}
	if conf.EasyConnect.Enabled {
		go func() { _ = ec.Connect(context.Background()) }()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	last := vpn.State("")
	for {
		select {
		case <-sig:
			engine.Disconnect()
			_ = uni.Disconnect(context.Background())
			_ = ec.Disconnect(context.Background())
			px.Close()
			return
		case <-ticker.C:
			st := engine.Status()
			if st.State != last {
				last = st.State
				if st.State == vpn.StateConnected {
					fmt.Println("== 已连接 ==")
					for _, f := range store.Get().Forwards {
						if !f.Enabled || f.Target == "" {
							continue
						}
						ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
						start := time.Now()
						terr := engine.TestDial(ctx, f.Target)
						cancel()
						if terr != nil {
							fmt.Printf("[测试] %s (%s) 失败：%v\n", f.Name, f.Target, terr)
						} else {
							fmt.Printf("[测试] %s (%s) 成功，%d ms\n", f.Name, f.Target, time.Since(start).Milliseconds())
						}
					}
				}
			}
		}
	}
}

func openBrowser(url string) {
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func urlEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' || c == ':' || c == '/' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

var _ = net.JoinHostPort
