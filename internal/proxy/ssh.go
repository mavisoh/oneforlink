package proxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/oneforlink/oneforlink/internal/cfg"
)

// sshForwarder 实现 `ssh -L 本地端口:target` 语义：TCP 连接先通过 VPN
// 拨号到 SSH 服务器，再由服务器访问它侧的 target（通常是 localhost）。
// 这样即使目标服务只监听 127.0.0.1，也能被转发出来，而且只需要
// 网关放行 SSH 端口本身。
type sshForwarder struct {
	ln   net.Listener
	f    cfg.Forward
	dial Dialer
	logf func(format string, args ...any)

	mu sync.Mutex
	cl *ssh.Client
}

func newSSHForwarder(ln net.Listener, f cfg.Forward, d Dialer, logf func(string, ...any)) *sshForwarder {
	return &sshForwarder{ln: ln, f: f, dial: d, logf: logf}
}

func (f *sshForwarder) run() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *sshForwarder) handle(c net.Conn) {
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		cl, err := f.client(ctx)
		if err != nil {
			lastErr = err
			break
		}
		remote, err := cl.Dial("tcp", f.f.Target)
		if err == nil {
			relay(c, remote)
			return
		}
		lastErr = err
		f.drop(cl)
	}
	f.logf("SSH 转发 %s → %s@%s:%s 失败：%v", f.f.Listen, f.f.SSHUser, f.f.SSHAddr, f.f.Target, lastErr)
}

func (f *sshForwarder) client(ctx context.Context) (*ssh.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cl != nil {
		return f.cl, nil
	}
	cl, err := f.connect(ctx)
	if err != nil {
		return nil, err
	}
	f.cl = cl
	return cl, nil
}

func (f *sshForwarder) drop(cl *ssh.Client) {
	f.mu.Lock()
	if f.cl == cl {
		f.cl = nil
	}
	f.mu.Unlock()
	_ = cl.Close()
}

func (f *sshForwarder) connect(ctx context.Context) (*ssh.Client, error) {
	addr := strings.TrimSpace(f.f.SSHAddr)
	if addr == "" {
		addr = f.f.Target
	}
	user := strings.TrimSpace(f.f.SSHUser)
	if user == "" {
		user = "root"
	}
	raw, err := f.dial.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("连接 SSH 服务器失败：%w", err)
	}
	auths, keyNote := sshAuthMethods(f.f.SSHKey)
	if len(auths) == 0 {
		_ = raw.Close()
		return nil, fmt.Errorf("没有可用的 SSH 私钥（%s）", keyNote)
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: sshHostKeyCallback(f.logf),
		Timeout:         20 * time.Second,
	}
	_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
	cc, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("SSH 握手失败：%w", err)
	}
	_ = raw.SetDeadline(time.Time{})
	return ssh.NewClient(cc, chans, reqs), nil
}

func (f *sshForwarder) Close() {
	_ = f.ln.Close()
	f.mu.Lock()
	cl := f.cl
	f.cl = nil
	f.mu.Unlock()
	if cl != nil {
		_ = cl.Close()
	}
}

// sshAuthMethods 依次尝试显式私钥、常见默认私钥。keyNote 用于错误信息。
func sshAuthMethods(keyPath string) ([]ssh.AuthMethod, string) {
	home, _ := os.UserHomeDir()
	var candidates []string
	note := ""
	if keyPath != "" {
		p := strings.TrimSpace(keyPath)
		if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
			p = filepath.Join(home, p[2:])
		}
		candidates = append(candidates, p)
		note = p
	}
	for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa", "id_ed25519_sk", "id_ecdsa_sk"} {
		candidates = append(candidates, filepath.Join(home, ".ssh", name))
	}
	if note == "" {
		note = filepath.Join(home, ".ssh")
	}
	seen := map[string]bool{}
	var auths []ssh.AuthMethod
	for _, p := range candidates {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			continue
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	return auths, note
}

// sshHostKeyCallback 校验 known_hosts；首次遇到未知主机时接受并记录指纹
// （类似 StrictHostKeyChecking=accept-new），避免因为用户没连过而卡死。
func sshHostKeyCallback(logf func(string, ...any)) ssh.HostKeyCallback {
	home, _ := os.UserHomeDir()
	base, err := knownhosts.New(filepath.Join(home, ".ssh", "known_hosts"))
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if err != nil {
			logf("SSH 主机密钥：无法读取 known_hosts（%v），接受 %s", err, ssh.FingerprintSHA256(key))
			return nil
		}
		if herr := base(hostname, remote, key); herr != nil {
			if strings.Contains(herr.Error(), "unknown") {
				logf("SSH 首次连接 %s，接受主机密钥 %s", hostname, ssh.FingerprintSHA256(key))
				return nil
			}
			return herr
		}
		return nil
	}
}
