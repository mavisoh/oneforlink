//go:build windows

// Package tunnel creates a WinTun virtual adapter and installs split routes so
// the operating system sends only the selected prefixes into OneForLink.
package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/oneforlink/oneforlink/internal/assets"
)

const MTU = 1400

// UniVPN 虚拟网卡的固定身份；固定 GUID 让重连复用同一块网卡。
const (
	UniVPNName = "OneForLink UniVPN"
	UniVPNGUID = "{C6F1A0D7-8E52-4B3A-9F6C-1D7B2E45A903}"
	EasyConnectName = "OneForLink EasyConnect"
	EasyConnectGUID = "{7B3E9A14-5C2D-4F81-9A6B-2D8E0C4F51A7}"
)

// Device is a WinTun adapter plus the routes/DNS entries installed with it.
type Device struct {
	dev    tun.Device
	name   string
	ip     net.IP
	luid   winipcfg.LUID
	routes []string
	once   sync.Once
}

// EnsureWintun extracts the embedded signed wintun.dll next to the executable.
// WireGuard's loader uses LOAD_LIBRARY_SEARCH_APPLICATION_DIR, so the DLL must
// sit beside OneForLink.exe (PATH is not searched). Admin rights are required on
// first run because creating the adapter installs the WinTun driver.
func EnsureWintun(dir string) error {
	path := filepath.Join(dir, "wintun.dll")
	want := len(assets.WintunAMD64)
	if st, err := os.Stat(path); err == nil && st.Size() == int64(want) {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("创建目录失败：%w", err)
	}
	if err := os.WriteFile(path, assets.WintunAMD64, 0o644); err != nil {
		return fmt.Errorf("写入 wintun.dll 失败：%w", err)
	}
	return nil
}

// IsElevated reports whether the process has administrator privileges.
func IsElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

// RelaunchElevated starts the same executable through the UAC "runas" verb.
// The caller should exit immediately after a nil return.
func RelaunchElevated(exe string, args []string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = quoteWindowsArg(a)
	}
	params, _ := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	cwd, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return windows.ShellExecute(0, verb, file, params, cwd, windows.SW_SHOWNORMAL)
}

func quoteWindowsArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// Create opens (or reuses) a WinTun adapter, assigns the tunnel IP, and adds
// split routes for cidrs. The default route is added with a very high metric
// so unrelated traffic keeps using the normal network.
func Create(name, guidStr string, ip net.IP, cidrs []string, dns []string) (*Device, error) {
	if !IsElevated() {
		return nil, fmt.Errorf("全局 TUN 模式需要管理员权限")
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("TUN 地址不是 IPv4：%v", ip)
	}
	guid, err := windows.GUIDFromString(guidStr)
	if err != nil {
		return nil, fmt.Errorf("解析 TUN GUID 失败：%w", err)
	}
	dev, err := tun.CreateTUNWithRequestedGUID(name, &guid, MTU)
	if err != nil {
		return nil, fmt.Errorf("创建虚拟网卡 %q 失败：%w", name, err)
	}
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		_ = dev.Close()
		return nil, fmt.Errorf("WinTun 返回了意外设备类型")
	}
	link := winipcfg.LUID(native.LUID())
	prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte(ip4)), 32)
	if err := link.SetIPAddresses([]netip.Prefix{prefix}); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("设置虚拟网卡地址失败：%w", err)
	}

	d := &Device{dev: dev, name: name, ip: append(net.IP(nil), ip4...), luid: link}
	// Windows 需要一个覆盖全网的接口路由才会把指定前缀交给该接口；
	// metric 9999 保证默认流量仍走物理网卡。
	_ = run("route", "add", "0.0.0.0", "mask", "0.0.0.0", ip4.String(), "metric", "9999")

	seen := map[string]bool{}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" || seen[c] {
			continue
		}
		if err := AddRoute(ip4, c); err != nil {
			d.Close()
			return nil, err
		}
		seen[c] = true
		d.routes = append(d.routes, c)
	}
	applyDNS(link, name, dns)
	return d, nil
}

// AddRoute installs a split route through the TUN interface address.
func AddRoute(ifIP net.IP, cidr string) error {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("无效路由 %q：%w", cidr, err)
	}
	ip4 := n.IP.To4()
	if ip4 == nil {
		return fmt.Errorf("只支持 IPv4 路由：%s", cidr)
	}
	mask := net.IP(n.Mask).String()
	if err := run("route", "add", ip4.String(), "mask", mask, ifIP.String(), "metric", "1"); err != nil {
		return fmt.Errorf("添加路由 %s 失败：%w", cidr, err)
	}
	return nil
}

// applyDNS 走 IP Helper 的 SetDNS，避免在刚创建的虚拟网卡上调用 netsh
// 时出现十余秒的等待；IP Helper 失败时再退回 netsh。
func applyDNS(link winipcfg.LUID, name string, servers []string) {
	var addrs []netip.Addr
	for _, s := range servers {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && a.Is4() {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		_ = link.FlushDNS(windows.AF_INET)
		return
	}
	if err := link.SetDNS(windows.AF_INET, addrs, nil); err != nil {
		setDNS(name, servers)
	}
}

func setDNS(name string, servers []string) {
	_ = run("netsh", "interface", "ipv4", "delete", "dnsservers", "name="+name, "all")
	clean := make([]string, 0, len(servers))
	for _, s := range servers {
		if s = strings.TrimSpace(s); s != "" && net.ParseIP(s) != nil {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return
	}
	_ = run("netsh", "interface", "ipv4", "set", "dnsservers", "name="+name, "source=static", "address="+clean[0], "register=primary")
	for _, s := range clean[1:] {
		_ = run("netsh", "interface", "ipv4", "add", "dnsservers", "name="+name, "address="+s, "index=2")
	}
}

// Read reads one IP packet from the adapter.
func (d *Device) Read(p []byte) (int, error) {
	bufs := [][]byte{p}
	sizes := []int{0}
	if _, err := d.dev.Read(bufs, sizes, 0); err != nil {
		return 0, err
	}
	return sizes[0], nil
}

// Write writes one IP packet to the adapter.
func (d *Device) Write(p []byte) (int, error) {
	bufs := [][]byte{p}
	if _, err := d.dev.Write(bufs, 0); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (d *Device) Close() error {
	var err error
	d.once.Do(func() {
		if d.luid != 0 {
			_ = d.luid.FlushDNS(windows.AF_INET)
		}
		for _, c := range d.routes {
			_, n, perr := net.ParseCIDR(c)
			if perr == nil {
				_ = run("route", "delete", n.IP.String(), "mask", net.IP(n.Mask).String(), d.ip.String())
			}
		}
		_ = run("route", "delete", "0.0.0.0", "mask", "0.0.0.0", d.ip.String())
		err = d.dev.Close()
	})
	return err
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}
