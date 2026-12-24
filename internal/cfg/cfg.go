package cfg

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Forward 是一条本地端口转发规则：listen 在 127.0.0.1 上监听，流量经 VPN 隧道送到 target。
// Mode 为空时是普通 TCP 转发；Mode=="ssh" 时先建立 SSH 连接（SSHAddr），
// 再由 SSH 服务器转发到它侧的 target（通常是 localhost:端口），
// 与 `ssh -L 本地:localhost:远端` 等价，可访问只监听环回地址的服务。
type Forward struct {
	Name    string `json:"name"`
	Listen  string `json:"listen"` // 例如 127.0.0.1:19013
	Target  string `json:"target"` // 例如 192.0.2.10:9013；SSH 模式下例如 localhost:8080
	Enabled bool   `json:"enabled"`

	Mode    string `json:"mode,omitempty"`    // "" | "ssh"
	SSHAddr string `json:"sshAddr,omitempty"` // 例如 192.0.2.20:22
	SSHUser string `json:"sshUser,omitempty"` // 例如 alice
	SSHKey  string `json:"sshKey,omitempty"`  // 私钥路径，留空自动尝试 ~/.ssh 下的常见密钥
}

type Config struct {
	Server struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
	} `json:"server"`

	Auth struct {
		Mode      string `json:"mode"`      // cas | psw
		CASDomain string `json:"casDomain"` // 例如 "CAS票据"
		// CASLoginURL 是统一身份认证（CAS/SSO）登录页地址，例如
		// https://sso.example.edu.cn/login。留空时按服务器地址推导：
		// 把门户域名的第一段换成 sso（如 vpn.example.edu.cn ->
		// https://sso.example.edu.cn/login）；推导不适用时请显式填写。
		CASLoginURL string `json:"casLoginUrl,omitempty"`
		Username  string `json:"username"`
		Password  string `json:"password"` // 保存时自动 DPAPI 加密
		// Remember 允许保存登录信息（密码、SSO 表单自动填写）。
		// 注意：保存的是 Windows 当前用户可解密的 DPAPI 密文。
		Remember bool `json:"remember"`
		// AutoLogin 在会话过期时自动用保存的信息重新登录，尽量不弹 SSO 页面。
		AutoLogin bool `json:"autoLogin"`
		// SSOHosts 允许自动填写登录表单的域名后缀。留空时只信任
		// CASLoginURL（或由服务器地址推导出的 SSO 域名）；不要在这里
		// 放不信任的域名。
		SSOHosts []string `json:"ssoHosts,omitempty"`
	} `json:"auth"`

	Tunnel struct {
		SessionRefreshSec int `json:"sessionRefreshSec"` // SID 保活间隔
		NodeRefreshSec    int `json:"nodeRefreshSec"`    // 节点测速间隔
	} `json:"tunnel"`

	Proxy struct {
		Socks string `json:"socks"` // 127.0.0.1:1080，留空表示关闭
		HTTP  string `json:"http"`  // 127.0.0.1:1081，留空表示关闭
	} `json:"proxy"`

	// TUN 开启后，aTrust / UniVPN 连接时都会创建 WinTun 虚拟网卡并安装
	// 系统路由，浏览器和任意程序可以直接访问内网，与官方客户端一致。
	// 需要管理员权限；关闭后只保留本机代理与端口转发。
	TUN struct {
		Enabled bool `json:"enabled"`
	} `json:"tun"`

	Forwards []Forward `json:"forwards"`

	// UniVPN 是第二个、与 aTrust 并列的 VPN 服务。它使用联软的
	// L2TPv2 + PPP 协议直连网关（CHAP-MD5 认证），由 OneForLink 自己
	// 完成控制通道、PPP 协商和 TCP/IP 数据面，不再启动官方客户端。
	UniVPN struct {
		Enabled     bool     `json:"enabled"`
		Server      string   `json:"server"`   // 网关域名，例如 gateway.example.edu.cn
		Port        int      `json:"port"`     // L2TP 端口，默认 1701
		Username    string   `json:"username"` // PPP/CHAP 用户名
		Password    string   `json:"password"` // 保存时自动 DPAPI 加密
		Subnets     []string `json:"subnets"`  // 这些网段走 UniVPN
		AutoConnect bool     `json:"autoConnect"`
	} `json:"univpn"`

	// EasyConnect 是第三条协议通道：深信服 EasyConnect（SSL VPN）。
	// 协议实现复用 third_party/zju-connect 的 easyconnect 客户端
	// （登录、资源列表、TCP 隧道与 L3 隧道），服务器/账号全部由用户
	// 填写，不预置任何学校。Subnets 用于把目标分流到本通道；留空时
	// 按服务端下发的 IP 资源范围匹配（连接后生效）。
	EasyConnect struct {
		Enabled     bool     `json:"enabled"`
		Server      string   `json:"server"`   // 网关域名，例如 vpn.example.edu.cn
		Port        int      `json:"port"`     // HTTPS 端口，默认 443
		Username    string   `json:"username"` // 登录账号
		Password    string   `json:"password"` // 保存时自动 DPAPI 加密
		TOTPSecret  string   `json:"totpSecret,omitempty"` // 可选，DPAPI 加密
		Subnets     []string `json:"subnets"`  // 这些网段走 EasyConnect
		AutoConnect bool     `json:"autoConnect"`
	} `json:"easyconnect"`

	Keepalive struct {
		Enabled       bool     `json:"enabled"`
		IntervalSec   int      `json:"intervalSec"`
		Targets       []string `json:"targets"`
		DialTimeoutMS int      `json:"dialTimeoutMs"`
	} `json:"keepalive"`

	Behavior struct {
		AutoConnect   bool `json:"autoConnect"`
		AutoReconnect bool `json:"autoReconnect"`
		// RetryMinutes 是服务器满员/故障时后台重试的间隔（分钟），0 表示不重试。
		RetryMinutes       int  `json:"retryMinutes"`
		DirectForUnmatched bool `json:"directForUnmatched"` // 非校内资源直连（配合代理分流）
		CloseToTray        bool `json:"closeToTray"`
		StartWithWindows   bool `json:"startWithWindows"`
		StartMinimized     bool `json:"startMinimized"`
	} `json:"behavior"`

	UI struct {
		Theme string `json:"theme"` // system | light | dark
	} `json:"ui"`
}

// Default 返回空配置：不预置任何学校、网关、账号或转发规则。
// 首次运行时由界面/命令行提示用户填写自己的服务器与账号。
func Default() *Config {
	c := &Config{}
	c.Server.Port = 443
	c.Auth.Mode = "cas"
	c.Auth.CASDomain = "CAS票据"
	c.Tunnel.SessionRefreshSec = 240
	c.Tunnel.NodeRefreshSec = 300
	c.Proxy.Socks = "127.0.0.1:1080"
	c.Forwards = []Forward{}
	c.Keepalive.IntervalSec = 90
	c.Keepalive.Targets = []string{}
	c.Keepalive.DialTimeoutMS = 12000
	c.Behavior.AutoReconnect = true
	c.Behavior.RetryMinutes = 5
	c.Behavior.DirectForUnmatched = true
	c.Behavior.CloseToTray = true
	c.UI.Theme = "system"
	c.UniVPN.Port = 1701
	c.UniVPN.Subnets = []string{}
	c.EasyConnect.Port = 443
	c.EasyConnect.Subnets = []string{}
	return c
}

// Store 负责配置文件的读写，路径固定为 exe 同目录（便携模式）或指定目录。
type Store struct {
	mu   sync.RWMutex
	path string
	c    *Config
}

func NewStore(dir string) (*Store, error) {
	if dir == "" {
		dir = ExeDir()
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "config.json")}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Path() string { return s.path }

func (s *Store) load() error {
	b, err := os.ReadFile(s.path)
	if err != nil {
		s.c = Default()
		if os.IsNotExist(err) {
			return s.saveLocked()
		}
		return err
	}
	c := Default()
	if err := json.Unmarshal(b, c); err != nil {
		return err
	}
	normalize(c)
	s.mu.Lock()
	s.c = c
	s.mu.Unlock()
	return nil
}

func normalize(c *Config) {
	if c.Server.Port == 0 {
		c.Server.Port = 443
	}
	if c.Behavior.RetryMinutes < 0 {
		c.Behavior.RetryMinutes = 0
	}
	if c.Tunnel.SessionRefreshSec <= 0 {
		c.Tunnel.SessionRefreshSec = 240
	}
	if c.Tunnel.NodeRefreshSec < 0 {
		c.Tunnel.NodeRefreshSec = 0
	}
	if c.Keepalive.IntervalSec <= 0 {
		c.Keepalive.IntervalSec = 120
	}
	if c.Keepalive.DialTimeoutMS <= 0 {
		c.Keepalive.DialTimeoutMS = 12000
	}
	for i := range c.Forwards {
		if c.Forwards[i].Listen == "" || c.Forwards[i].Target == "" {
			c.Forwards[i].Enabled = false
		}
	}
	if c.UniVPN.Port == 0 {
		c.UniVPN.Port = 1701
	}
	if c.EasyConnect.Port == 0 {
		c.EasyConnect.Port = 443
	}
	if c.Forwards == nil {
		c.Forwards = []Forward{}
	}
	if c.Keepalive.Targets == nil {
		c.Keepalive.Targets = []string{}
	}
	if c.UniVPN.Subnets == nil {
		c.UniVPN.Subnets = []string{}
	}
	if c.EasyConnect.Subnets == nil {
		c.EasyConnect.Subnets = []string{}
	}
	c.UniVPN.Subnets = cleanList(c.UniVPN.Subnets)
	c.EasyConnect.Subnets = cleanList(c.EasyConnect.Subnets)
	c.Keepalive.Targets = cleanList(c.Keepalive.Targets)
}

func cleanList(in []string) []string {
	out := in[:0]
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

// EffectiveCASLoginURL 返回统一身份认证登录页地址：优先用显式配置的
// Auth.CASLoginURL；留空时由服务器地址推导（门户域名第一段换成 sso）。
// 无法推导（服务器为空、是 IP 或域名段数不足）时返回空字符串，
// 调用方应提示用户填写 auth.casLoginUrl。
func (c Config) EffectiveCASLoginURL() string {
	if u := strings.TrimSpace(c.Auth.CASLoginURL); u != "" {
		if !strings.Contains(u, "://") {
			u = "https://" + u
		}
		return u
	}
	host := hostOnly(c.Server.Address)
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) < 3 {
		return ""
	}
	return "https://sso." + strings.Join(parts[1:], ".") + "/login"
}

// hostOnly 从可能带协议/端口/路径的地址里取出主机名（小写）。
func hostOnly(addr string) string {
	h := strings.ToLower(strings.TrimSpace(addr))
	h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.Trim(h, "[]")
}

func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return *s.c
}

func (s *Store) Set(c Config) error {
	normalize(&c)
	// 先落盘成功再更新内存，避免加密失败时内存与文件不一致，
	// 更不能在 DPAPI 失败时把明文密码写进配置文件。
	if err := s.save(c); err != nil {
		return err
	}
	s.mu.Lock()
	s.c = &c
	s.mu.Unlock()
	return nil
}

func (s *Store) saveLocked() error {
	s.mu.RLock()
	c := *s.c
	s.mu.RUnlock()
	return s.save(c)
}

func (s *Store) save(c Config) error {
	var err error
	if c.Auth.Password, err = ProtectSecret(c.Auth.Password); err != nil {
		return fmt.Errorf("保存 aTrust 密码失败：%w", err)
	}
	if c.UniVPN.Password, err = ProtectSecret(c.UniVPN.Password); err != nil {
		return fmt.Errorf("保存 UniVPN 密码失败：%w", err)
	}
	if c.EasyConnect.Password, err = ProtectSecret(c.EasyConnect.Password); err != nil {
		return fmt.Errorf("保存 EasyConnect 密码失败：%w", err)
	}
	if c.EasyConnect.TOTPSecret, err = ProtectSecret(c.EasyConnect.TOTPSecret); err != nil {
		return fmt.Errorf("保存 EasyConnect TOTP 密钥失败：%w", err)
	}
	b, err := json.MarshalIndent(&c, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Update 修改配置并落盘。
func (s *Store) Update(fn func(*Config)) (Config, error) {
	c := s.Get()
	fn(&c)
	err := s.Set(c)
	return c, err
}

func ExeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(p)
}
