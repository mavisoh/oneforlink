package tun

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"sync"
	"syscall"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/log"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// runHidden 运行控制台工具但不弹出窗口。OneForLink 是 GUI 进程，若直接
// exec 会让 netsh 闪现 cmd 窗口。
func runHidden(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

const guid = "{4F5CDE94-D2A3-4AA5-A4A3-0FE6CB909E83}"
const interfaceName = "ZJU Connect"

// OneForLinkATrustName/GUID 是 OneForLink 使用的固定适配器身份；固定 GUID 让
// 重连时复用同一块虚拟网卡，避免在系统里堆出一排适配器。
const OneForLinkATrustGUID = "{A7E3B1D2-6B44-4C41-9D1E-2A65F0E94C11}"
const OneForLinkATrustName = "OneForLink aTrust"

type Endpoint struct {
	client client.Client

	dev       tun.Device
	readLock  sync.Mutex
	writeLock sync.Mutex
	ip        net.IP
	luid      winipcfg.LUID
	gateway   netip.Addr
}

func (ep *Endpoint) Write(buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	ep.writeLock.Lock()
	defer ep.writeLock.Unlock()
	bufs := [][]byte{buf}

	_, err := ep.dev.Write(bufs, 0)
	if err != nil {
		return err
	}

	return nil
}

func (ep *Endpoint) Read(buf []byte) (int, error) {
	ep.readLock.Lock()
	defer ep.readLock.Unlock()
	bufs := [][]byte{buf}
	sizes := []int{1}

	_, err := ep.dev.Read(bufs, sizes, 0)
	if err != nil {
		return 0, err
	}

	return sizes[0], nil
}

func (s *Stack) AddRoute(target string) error {
	prefix, err := netip.ParsePrefix(target)
	if err != nil {
		return err
	}
	prefix = prefix.Masked()
	if !prefix.Addr().Is4() {
		return fmt.Errorf("not a valid IPv4 address")
	}
	// 直接调用 IP Helper API，避免每条路由启动一个 route.exe 子进程。
	// 资源列表可能有几百条前缀，逐条 exec 会让连接耗时以分钟计。
	if err := s.endpoint.luid.AddRoute(prefix, s.endpoint.gateway, 1); err != nil {
		return err
	}
	return nil
}

// Close tears down the adapter and every network setting installed with it.
// It is safe to call multiple times and from a different goroutine than Run.
func (s *Stack) Close() {
	s.closeDevice()
}

func (s *Stack) cleanupNetwork() {
	name := s.ifName
	if name == "" {
		name = interfaceName
	}
	if s.endpoint != nil {
		_ = s.endpoint.luid.FlushDNS(windows.AF_INET)
		_ = s.endpoint.luid.FlushRoutes(windows.AF_INET)
	}
}

func NewStack(client client.Client, dnsHijack, fakeIP bool, ipResources []client.IPResource) (*Stack, error) {
	return NewStackNamed(client, dnsHijack, fakeIP, ipResources, interfaceName, guid)
}

// NewStackNamed is NewStack with a caller-chosen adapter name and GUID.
func NewStackNamed(client client.Client, dnsHijack, fakeIP bool, ipResources []client.IPResource, ifName, guidStr string) (*Stack, error) {
	s := &Stack{}
	s.ipResources = ipResources
	s.fakeIP = fakeIP
	s.ifName = ifName

	adapterGUID, err := windows.GUIDFromString(guidStr)
	if err != nil {
		return nil, err
	}

	dev, err := tun.CreateTUNWithRequestedGUID(ifName, &adapterGUID, int(MTU))
	if err != nil {
		return nil, err
	}

	s.endpoint = &Endpoint{
		client: client,
	}

	s.endpoint.dev = dev

	nativeTunDevice := dev.(*tun.NativeTun)

	link := winipcfg.LUID(nativeTunDevice.LUID())
	s.endpoint.luid = link

	// 清理上次异常退出留下的旧路由（固定 GUID 复用同一块网卡）。
	_ = link.FlushRoutes(windows.AF_INET)

	s.endpoint.ip, err = client.IP()
	if err != nil {
		return nil, err
	}
	ip4 := s.endpoint.ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("TUN address is not IPv4: %v", s.endpoint.ip)
	}

	// 使用 /24 而不是 /32：Windows 只有在下一跳属于网卡直连网段时才会
	// 接受拆分路由。所有资源路由都指向同一网段里的虚拟网关（TUN 本身
	// 不处理 ARP，网关地址只用于通过 Windows 的路由校验）。
	prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte(ip4)), 24)
	gw := netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], 1})
	if gw == netip.AddrFrom4([4]byte(ip4)) {
		gw = netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], 2})
	}
	s.endpoint.gateway = gw

	err = link.SetIPAddresses([]netip.Prefix{prefix})
	if err != nil {
		log.Printf("Set IP address failed: %v", err)
	}

	// Set MTU to 1400 otherwise error may occur when packets are large
	err = runHidden("netsh", "interface", "ipv4", "set", "subinterface", ifName, fmt.Sprintf("mtu=%d", MTU), "store=persistent")
	if err != nil {
		log.Printf("Set TUN MTU failed: %v", err)
	}

	// We must add a route to 0.0.0.0/0, otherwise Windows will refuse to send packets to public network via TUN interface
	// Set metric to 9999 to make sure normal traffic not go through TUN interface
	if err := link.AddRoute(netip.PrefixFrom(netip.IPv4Unspecified(), 0), s.endpoint.gateway, 9999); err != nil {
		log.Printf("Add default route failed: %v", err)
	}

	// 直接用 IP Helper API 设置 DNS。此前用 netsh：删除很快，但在刚创建的
	// 虚拟网卡上 “add dnsservers” 会让 netsh 卡十几秒，把连接时间拖长。
	if dnsHijack {
		dnsServerIP := s.endpoint.ip.String()
		if fakeIP {
			dnsServerIP = "198.18.0.1"
		}
		if addr, aerr := netip.ParseAddr(dnsServerIP); aerr == nil {
			if derr := link.SetDNS(windows.AF_INET, []netip.Addr{addr}, nil); derr != nil {
				log.Printf("Set TUN DNS server failed: %v", derr)
			}
		}
	} else {
		_ = link.FlushDNS(windows.AF_INET)
	}

	return s, nil
}
