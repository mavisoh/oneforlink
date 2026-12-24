package univpn

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/underlay"
)

// L2TPv2 control message types (RFC 2661).
const (
	l2tpMsgSCCRQ    = 1
	l2tpMsgSCCRP    = 2
	l2tpMsgSCCCN    = 3
	l2tpMsgStopCCN  = 4
	l2tpMsgHELLO    = 6
	l2tpMsgICRQ     = 10
	l2tpMsgICRP     = 11
	l2tpMsgICCN     = 12
	l2tpMsgCDN      = 14
	l2tpDefaultPort = 1701
)

// PPP protocol numbers.
const (
	pppProtoIPv4 = 0x0021
	pppProtoLCP  = 0xc021
	pppProtoPAP  = 0xc023
	pppProtoCHAP = 0xc223
	pppProtoIPCP = 0x8021
)

var errClientClosed = errors.New("UniVPN 连接已关闭")

// errControlTimeout 表示等待 L2TP 对端控制消息超时，可以原样重传。
var errControlTimeout = errors.New("等待 L2TP 消息超时")

// isFakeIP 判断地址是否落在 Clash/mihomo 常用的 fake-IP 段
// (198.18.0.0/15)。这种地址只在本机 TUN 内有效，用它连接公网网关会
// 随代理规则切换而失效。
func isFakeIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

// resolveGateway 优先解析出网关的真实公网地址。系统开启 Clash 类 TUN
// 时，DNS 会把域名解析成 198.18/15 的 fake-IP；若直接拿它建 L2TP，
// 会话会绑定在 198.19.0.1 上，代理重载后 UDP 写入会失败。这里检测到
// fake-IP 后改用 HTTPS DNS 取得真实地址，让 L2TP 走物理网卡直连。
func resolveGateway(ctx context.Context, host string, logf func(string, string, ...any)) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}
	var firstV4 net.IP
	var lookupErr error
	if ips, err := net.DefaultResolver.LookupIPAddr(ctx, host); err != nil {
		lookupErr = err
	} else {
		for _, ip := range ips {
			if v4 := ip.IP.To4(); v4 != nil {
				firstV4 = v4
				break
			}
		}
	}
	if firstV4 != nil && !isFakeIP(firstV4) {
		return firstV4.String(), nil
	}

	real, dohErr := lookupDoH(ctx, host)
	if real != nil {
		if firstV4 != nil {
			logf("warn", "UniVPN 网关 %s 被系统 DNS 解析为 fake-IP %s，改用直连地址 %s", host, firstV4, real)
		} else {
			logf("info", "UniVPN 网关 %s 通过 HTTPS DNS 解析为 %s", host, real)
		}
		return real.String(), nil
	}
	if firstV4 != nil {
		logf("warn", "UniVPN 网关 %s 只能解析到 fake-IP %s，连接可能不稳定：%v", host, firstV4, dohErr)
		return firstV4.String(), nil
	}
	if lookupErr != nil {
		return "", fmt.Errorf("解析 UniVPN 网关 %s 失败：%w", host, lookupErr)
	}
	return "", fmt.Errorf("解析 UniVPN 网关 %s 失败：没有 IPv4 地址", host)
}

// lookupDoH 用公共 HTTPS DNS 取得真实 A 记录。请求走 443，不会被
// Clash 的 53 端口 DNS 劫持。
func lookupDoH(ctx context.Context, host string) (net.IP, error) {
	dohCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	client := &http.Client{}
	endpoints := []string{"https://223.5.5.5/resolve", "https://dns.google/resolve"}
	var lastErr error
	for _, endpoint := range endpoints {
		req, err := http.NewRequestWithContext(dohCtx, http.MethodGet, endpoint+"?name="+url.QueryEscape(host)+"&type=A", nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTPS DNS 返回 HTTP %d", resp.StatusCode)
			continue
		}
		var out struct {
			Status int `json:"Status"`
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			lastErr = err
			continue
		}
		if out.Status != 0 {
			lastErr = fmt.Errorf("HTTPS DNS 状态码 %d", out.Status)
			continue
		}
		for _, answer := range out.Answer {
			if answer.Type != 1 {
				continue
			}
			if ip := net.ParseIP(answer.Data); ip != nil && ip.To4() != nil {
				return ip.To4(), nil
			}
		}
		lastErr = errors.New("HTTPS DNS 没有返回 A 记录")
	}
	if lastErr == nil {
		lastErr = errors.New("没有可用的 HTTPS DNS")
	}
	return nil, lastErr
}

// avp is one L2TP Attribute Value Pair. vendor is 0 for IETF attributes.
type avp struct {
	vendor uint16
	typ    uint16
	value  []byte
}

func (a avp) encode() []byte {
	length := 6 + len(a.value)
	b := make([]byte, length)
	binary.BigEndian.PutUint16(b[0:2], 0x8000|uint16(length))
	binary.BigEndian.PutUint16(b[2:4], a.vendor)
	binary.BigEndian.PutUint16(b[4:6], a.typ)
	copy(b[6:], a.value)
	return b
}

func u16(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }
func u32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }

func randU16() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func randU32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

type l2tpHeader struct {
	control   bool
	length    int
	tunnelID  uint16
	sessionID uint16
	ns        uint16
	nr        uint16
	hasSeq    bool
}

func parseL2TP(b []byte) (l2tpHeader, []byte, bool) {
	var h l2tpHeader
	if len(b) < 6 {
		return h, nil, false
	}
	flags := binary.BigEndian.Uint16(b[0:2])
	if flags&0x000f != 2 {
		return h, nil, false
	}
	h.control = flags&0x8000 != 0
	hasLen := flags&0x4000 != 0
	h.hasSeq = flags&0x0800 != 0
	hasOff := flags&0x0200 != 0

	off := 2
	if hasLen {
		if off+2 > len(b) {
			return h, nil, false
		}
		h.length = int(binary.BigEndian.Uint16(b[off : off+2]))
		off += 2
	}
	if off+4 > len(b) {
		return h, nil, false
	}
	h.tunnelID = binary.BigEndian.Uint16(b[off : off+2])
	h.sessionID = binary.BigEndian.Uint16(b[off+2 : off+4])
	off += 4
	if h.hasSeq {
		if off+4 > len(b) {
			return h, nil, false
		}
		h.ns = binary.BigEndian.Uint16(b[off : off+2])
		h.nr = binary.BigEndian.Uint16(b[off+2 : off+4])
		off += 4
	}
	if hasOff {
		if off+2 > len(b) {
			return h, nil, false
		}
		ol := int(binary.BigEndian.Uint16(b[off : off+2]))
		if ol < 2 || off+ol > len(b) {
			return h, nil, false
		}
		off += ol
	}
	end := len(b)
	if h.length > 0 && h.length <= len(b) {
		end = h.length
	}
	if off > end {
		return h, nil, false
	}
	return h, b[off:end], true
}

// parseAVPs is deliberately liberal: the vendor client and MikroTik both emit
// some attributes with the mandatory bit clear while still writing a length.
func parseAVPs(b []byte) []avp {
	var out []avp
	for len(b) >= 6 {
		flags := binary.BigEndian.Uint16(b[0:2])
		l := int(flags & 0x03ff)
		if l < 6 || l > len(b) {
			// The M bit is clear and the length is not trustworthy. The only
			// safe thing left is to stop; this matches the vendor client's
			// behaviour for its non-standard FirmwareRevision/VendorName AVPs.
			break
		}
		out = append(out, avp{
			vendor: binary.BigEndian.Uint16(b[2:4]),
			typ:    binary.BigEndian.Uint16(b[4:6]),
			value:  append([]byte(nil), b[6:l]...),
		})
		b = b[l:]
	}
	return out
}

func avpValue(atts []avp, typ uint16) []byte {
	for _, a := range atts {
		if a.vendor == 0 && a.typ == typ {
			return a.value
		}
	}
	return nil
}

func avpU16(atts []avp, typ uint16) uint16 {
	v := avpValue(atts, typ)
	if len(v) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(v)
}

type l2tpControlMsg struct {
	typ  uint16
	atts []avp
}

// l2tpClient implements the LAC side of a single L2TPv2 tunnel carrying PPP.
// It owns the UDP socket, control sequence numbers and the PPP state.
type l2tpClient struct {
	server   string
	port     int
	username string
	password string
	logf     func(level, format string, args ...any)

	conn *net.UDPConn

	mu      sync.Mutex
	lastErr error

	ctrlMu       sync.Mutex
	ctrlNS       uint16
	ctrlNR       uint16
	peerTunnelID uint16
	localTunnel  uint16
	peerSession  uint16
	localSession uint16

	ctrlCh chan l2tpControlMsg
	pppCh  chan pppEvent
	ipCh   chan []byte

	done      chan struct{}
	closeOnce sync.Once

	// underlay 让 L2TP 的 UDP 套接字固定从物理网卡发出，避免被 FlClash
	// 等 TUN 代理接管；TUN 重载时不会出现套接字源地址失效。
	underlay *underlay.Dialer

	ppp *pppSession
}

func newL2TPClient(server string, port int, username, password string, logf func(level, format string, args ...any)) *l2tpClient {
	if port == 0 {
		port = l2tpDefaultPort
	}
	return &l2tpClient{
		server:   server,
		port:     port,
		username: username,
		password: password,
		logf:     logf,
		ctrlCh:   make(chan l2tpControlMsg, 8),
		pppCh:    make(chan pppEvent, 64),
		ipCh:     make(chan []byte, 64),
		done:     make(chan struct{}),
	}
}

func (c *l2tpClient) Alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

func (c *l2tpClient) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastErr == nil {
		return errClientClosed
	}
	return c.lastErr
}

func (c *l2tpClient) LocalIP() net.IP {
	if c.ppp == nil {
		return nil
	}
	return c.ppp.localIP
}

func (c *l2tpClient) DNS() net.IP {
	if c.ppp == nil {
		return nil
	}
	return c.ppp.dns
}

func (c *l2tpClient) fail(err error) {
	c.closeOnce.Do(func() {
		if err == nil {
			err = errClientClosed
		}
		c.mu.Lock()
		c.lastErr = err
		c.mu.Unlock()
		close(c.done)
		if c.conn != nil {
			_ = c.conn.Close()
		}
		if c.underlay != nil {
			_ = c.underlay.Close()
		}
	})
}

// gatewayCache 记住上次连接成功的网关地址。换网重连时 DNS 往往最慢
// （fake-IP 环境下要十几秒），先用已知地址，连不上再重新解析。
var gatewayCache sync.Map

func cachedGateway(host string) string {
	ip, _ := gatewayCache.Load(host)
	s, _ := ip.(string)
	return s
}

func rememberGateway(host, ip string) {
	if ip == "" || isFakeIP(net.ParseIP(ip)) {
		gatewayCache.Delete(host)
		return
	}
	gatewayCache.Store(host, ip)
}

// connect resolves the gateway, establishes L2TP, performs PPP authentication
// and address negotiation, then starts the keepalive loop. It returns once the
// link can carry IP packets.
func (c *l2tpClient) connect(ctx context.Context) error {
	gateway := cachedGateway(c.server)
	if gateway == "" {
		var err error
		if gateway, err = resolveGateway(ctx, c.server, c.logf); err != nil {
			return err
		}
	}
	raddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(gateway, strconv.Itoa(c.port)))
	if err != nil {
		return fmt.Errorf("解析 UniVPN 网关 %s 失败：%w", c.server, err)
	}
	// L2TP 必须绕过本机 TUN 代理。Clash 的 auto-route 会用大量策略路由
	// 覆盖公网地址，即使连的是真实 IP，套接字仍会被绑到 198.19.0.1，
	// 代理重载后写入就会失败。这里把 UDP 套接字固定到物理网卡。
	var raw net.Conn
	if underlayDialer, uerr := underlay.New(underlay.Options{AutoDetect: true}); uerr == nil {
		raw, err = underlayDialer.DialContext(ctx, "udp4", raddr.String())
		if err == nil {
			c.underlay = underlayDialer
		} else {
			_ = underlayDialer.Close()
		}
	}
	if raw == nil {
		d := net.Dialer{}
		raw, err = d.DialContext(ctx, "udp4", raddr.String())
		if err != nil {
			return fmt.Errorf("连接 UniVPN 网关 %s 失败：%w", raddr, err)
		}
	}
	udp, ok := raw.(*net.UDPConn)
	if !ok {
		_ = raw.Close()
		return errors.New("UDP 连接类型异常")
	}
	c.conn = udp
	_ = udp.SetReadBuffer(1 << 20)
	_ = udp.SetWriteBuffer(1 << 20)

	go c.readLoop()

	if err := c.initTunnel(ctx); err != nil {
		rememberGateway(c.server, "") // 地址可能变了，下次重新解析
		c.fail(err)
		return err
	}
	go c.drainControl()

	c.ppp = newPPPSession(c)
	if err := c.ppp.negotiate(ctx); err != nil {
		c.fail(err)
		return err
	}
	rememberGateway(c.server, gateway)
	c.logf("info", "PPP 协商完成，虚拟 IP %s，网关 DNS %s", c.ppp.localIP, c.ppp.dns)
	// The caller's context only bounds connection establishment. Once the link
	// is up, keepalive lives until Disconnect or a tunnel error closes done.
	go c.ppp.serve(context.Background())
	return nil
}

func (c *l2tpClient) readLoop() {
	buf := make([]byte, 4096)
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			select {
			case <-c.done:
				return
			default:
			}
			c.fail(fmt.Errorf("L2TP 读取出错：%w", err))
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		c.handlePacket(pkt)
	}
}

func (c *l2tpClient) handlePacket(b []byte) {
	h, payload, ok := parseL2TP(b)
	if !ok {
		return
	}
	if h.control {
		c.handleControl(h, payload)
		return
	}
	c.handleData(payload)
}

func (c *l2tpClient) handleControl(h l2tpHeader, payload []byte) {
	if h.hasSeq {
		c.ctrlMu.Lock()
		next := h.ns + 1
		// Only advance. A retransmitted control message may carry an older Ns;
		// moving Nr backwards would make the peer think we lost messages.
		if int16(next-c.ctrlNR) > 0 {
			c.ctrlNR = next
		}
		c.ctrlMu.Unlock()
	}
	if len(payload) == 0 {
		return // ZLB acknowledgement
	}
	atts := parseAVPs(payload)
	typ := avpU16(atts, 0)
	switch typ {
	case l2tpMsgSCCRP, l2tpMsgICRP:
		select {
		case c.ctrlCh <- l2tpControlMsg{typ: typ, atts: atts}:
		case <-c.done:
		}
	case l2tpMsgStopCCN:
		code := avpU16(atts, 1)
		c.fail(fmt.Errorf("L2TP 网关断开隧道（结果码 %d）", code))
	case l2tpMsgCDN:
		c.fail(errors.New("L2TP 网关断开了会话"))
	default:
		// HELLO and unknown control messages need an acknowledgement.
		_ = c.sendZLB()
	}
}

func (c *l2tpClient) handleData(payload []byte) {
	c.handlePPP(payload)
}

func (c *l2tpClient) sendControl(msgType uint16, extra []avp, tunnelID, sessionID uint16) error {
	atts := make([]avp, 0, 1+len(extra))
	atts = append(atts, avp{typ: 0, value: u16(msgType)})
	atts = append(atts, extra...)
	var body []byte
	for _, a := range atts {
		body = append(body, a.encode()...)
	}
	return c.writeControl(body, tunnelID, sessionID)
}

func (c *l2tpClient) sendZLB() error {
	return c.writeControl(nil, c.getPeerTunnel(), c.getPeerSession())
}

func (c *l2tpClient) writeControl(body []byte, tunnelID, sessionID uint16) error {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	if !c.Alive() {
		return errClientClosed
	}
	buf := encodeControlPacket(body, tunnelID, sessionID, c.ctrlNS, c.ctrlNR)
	if _, err := c.conn.Write(buf); err != nil {
		return fmt.Errorf("发送 L2TP 控制消息失败：%w", err)
	}
	c.ctrlNS++
	return nil
}

func encodeControlPacket(body []byte, tunnelID, sessionID, ns, nr uint16) []byte {
	length := 12 + len(body)
	buf := make([]byte, length)
	binary.BigEndian.PutUint16(buf[0:2], 0xc802) // T=1, L=1, S=1, version 2
	binary.BigEndian.PutUint16(buf[2:4], uint16(length))
	binary.BigEndian.PutUint16(buf[4:6], tunnelID)
	binary.BigEndian.PutUint16(buf[6:8], sessionID)
	binary.BigEndian.PutUint16(buf[8:10], ns)
	binary.BigEndian.PutUint16(buf[10:12], nr)
	copy(buf[12:], body)
	return buf
}

// sendControlAndWait 发送一条控制消息并等待指定响应。UDP 上控制报文
// 可能丢失，因此超时后用同一个 Ns 原样重传；对端会把它当作重复报文，
// 并重发自己的响应。
func (c *l2tpClient) sendControlAndWait(ctx context.Context, msgType uint16, extra []avp, tunnelID, sessionID uint16, want uint16, timeout time.Duration, attempts int) (l2tpControlMsg, error) {
	atts := make([]avp, 0, 1+len(extra))
	atts = append(atts, avp{typ: 0, value: u16(msgType)})
	atts = append(atts, extra...)
	var body []byte
	for _, a := range atts {
		body = append(body, a.encode()...)
	}

	c.ctrlMu.Lock()
	if !c.Alive() {
		c.ctrlMu.Unlock()
		return l2tpControlMsg{}, errClientClosed
	}
	ns := c.ctrlNS
	c.ctrlNS++
	c.ctrlMu.Unlock()

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		c.ctrlMu.Lock()
		nr := c.ctrlNR
		c.ctrlMu.Unlock()
		pkt := encodeControlPacket(body, tunnelID, sessionID, ns, nr)
		if _, err := c.conn.Write(pkt); err != nil {
			return l2tpControlMsg{}, fmt.Errorf("发送 L2TP 控制消息失败：%w", err)
		}
		msg, err := c.waitControl(ctx, want, timeout)
		if err == nil {
			return msg, nil
		}
		if !errors.Is(err, errControlTimeout) {
			return l2tpControlMsg{}, err
		}
		lastErr = err
		if attempt < attempts {
			c.logf("warn", "L2TP 消息 %d 未确认，重传（%d/%d）", msgType, attempt, attempts-1)
		}
	}
	return l2tpControlMsg{}, lastErr
}

func (c *l2tpClient) getPeerTunnel() uint16 {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	return c.peerTunnelID
}

func (c *l2tpClient) getPeerSession() uint16 {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	return c.peerSession
}

func (c *l2tpClient) waitControl(ctx context.Context, want uint16, timeout time.Duration) (l2tpControlMsg, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case m := <-c.ctrlCh:
			if m.typ == want {
				return m, nil
			}
		case <-c.done:
			return l2tpControlMsg{}, c.Err()
		case <-ctx.Done():
			return l2tpControlMsg{}, ctx.Err()
		case <-timer.C:
			return l2tpControlMsg{}, fmt.Errorf("%w：消息 %d", errControlTimeout, want)
		}
	}
}

func (c *l2tpClient) initTunnel(ctx context.Context) error {
	localTunnel := randU16()
	if localTunnel == 0 {
		localTunnel = 1
	}
	c.ctrlMu.Lock()
	c.localTunnel = localTunnel
	c.ctrlMu.Unlock()

	sccrq := []avp{
		{typ: 2, value: u16(0x0100)}, // protocol version 1.0
		{typ: 7, value: []byte("no")},
		{typ: 3, value: u32(3)}, // framing capability: async + sync
		{typ: 9, value: u16(localTunnel)},
		{typ: 10, value: u16(128)},
	}
	reply, err := c.sendControlAndWait(ctx, l2tpMsgSCCRQ, sccrq, 0, 0, l2tpMsgSCCRP, 2*time.Second, 3)
	if err != nil {
		return fmt.Errorf("L2TP 隧道建立失败：%w", err)
	}
	peerTunnel := avpU16(reply.atts, 9)
	if peerTunnel == 0 {
		return errors.New("L2TP SCCRP 没有分配隧道 ID")
	}
	c.ctrlMu.Lock()
	c.peerTunnelID = peerTunnel
	c.ctrlMu.Unlock()

	if err := c.sendControl(l2tpMsgSCCCN, nil, peerTunnel, 0); err != nil {
		return err
	}

	localSession := randU16()
	if localSession == 0 {
		localSession = 1
	}
	c.ctrlMu.Lock()
	c.localSession = localSession
	c.ctrlMu.Unlock()

	icrq := []avp{
		{typ: 14, value: u16(localSession)},
		{typ: 15, value: u32(randU32())},
		{typ: 18, value: u32(3)}, // bearer type: async/sync
		{typ: 25, value: nil},    // initial received LCP ConfReq
	}
	callReply, err := c.sendControlAndWait(ctx, l2tpMsgICRQ, icrq, peerTunnel, 0, l2tpMsgICRP, 2*time.Second, 3)
	if err != nil {
		return fmt.Errorf("L2TP 会话建立失败：%w", err)
	}
	peerSession := avpU16(callReply.atts, 14)
	if peerSession == 0 {
		return errors.New("L2TP ICRP 没有分配会话 ID")
	}
	c.ctrlMu.Lock()
	c.peerSession = peerSession
	c.ctrlMu.Unlock()

	iccn := []avp{
		{typ: 24, value: u32(0)}, // physical channel id
		{typ: 19, value: u32(3)}, // framing type
		{typ: 37, value: u32(0)}, // rx connect speed
		{typ: 38, value: u32(0)}, // sequencing required
	}
	if err := c.sendControl(l2tpMsgICCN, iccn, peerTunnel, peerSession); err != nil {
		return err
	}
	c.logf("info", "L2TP 隧道已建立（本地 %d/%d，对端 %d/%d）", localTunnel, localSession, peerTunnel, peerSession)
	return nil
}

func (c *l2tpClient) drainControl() {
	for {
		select {
		case <-c.done:
			return
		case <-c.ctrlCh:
			// StopCCN/CDN are handled by the read loop; nothing else remains
			// interesting once the tunnel is up.
		}
	}
}

func (c *l2tpClient) handlePPP(frame []byte) {
	proto, body, ok := parsePPPFrame(frame)
	if !ok {
		return
	}
	if proto == pppProtoIPv4 {
		pkt := append([]byte(nil), body...)
		select {
		case c.ipCh <- pkt:
		case <-c.done:
		default:
			// The stack is momentarily busy; dropping one packet is preferable
			// to blocking the L2TP reader.
		}
		return
	}
	select {
	case c.pppCh <- pppEvent{proto: proto, body: append([]byte(nil), body...)}:
	case <-c.done:
	default:
		c.logf("warn", "PPP 事件队列已满，丢弃协议 0x%04x", proto)
	}
}

func parsePPPFrame(frame []byte) (uint16, []byte, bool) {
	// The peer negotiates neither ACFC nor PFC, so every frame starts with the
	// HDLC address/control bytes 0xff03 and a two-byte protocol field.
	if len(frame) >= 2 && frame[0] == 0xff && frame[1] == 0x03 {
		frame = frame[2:]
	}
	if len(frame) < 2 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint16(frame[0:2]), frame[2:], true
}

func (c *l2tpClient) sendPPP(proto uint16, body []byte) error {
	frame := make([]byte, 4+len(body))
	frame[0] = 0xff
	frame[1] = 0x03
	binary.BigEndian.PutUint16(frame[2:4], proto)
	copy(frame[4:], body)
	return c.sendData(frame)
}

func (c *l2tpClient) sendData(payload []byte) error {
	c.ctrlMu.Lock()
	peerTunnel := c.peerTunnelID
	peerSession := c.peerSession
	c.ctrlMu.Unlock()
	if peerTunnel == 0 || peerSession == 0 {
		return errors.New("L2TP 会话尚未建立")
	}
	if !c.Alive() {
		return errClientClosed
	}
	buf := make([]byte, 6+len(payload))
	binary.BigEndian.PutUint16(buf[0:2], 0x0002) // data, version 2, no L/S/O
	binary.BigEndian.PutUint16(buf[2:4], peerTunnel)
	binary.BigEndian.PutUint16(buf[4:6], peerSession)
	copy(buf[6:], payload)
	if _, err := c.conn.Write(buf); err != nil {
		return fmt.Errorf("发送 L2TP 数据失败：%w", err)
	}
	return nil
}

func (c *l2tpClient) sendIP(pkt []byte) error {
	return c.sendPPP(pppProtoIPv4, pkt)
}

func (c *l2tpClient) readIP(ctx context.Context) ([]byte, error) {
	select {
	case pkt := <-c.ipCh:
		return pkt, nil
	case <-c.done:
		return nil, c.Err()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// disconnect sends the standard CDN/StopCCN notifications and closes the
// socket. The gateway normally releases the session immediately.
func (c *l2tpClient) disconnect() {
	if !c.Alive() {
		return
	}
	c.ctrlMu.Lock()
	localSession := c.localSession
	localTunnel := c.localTunnel
	peerTunnel := c.peerTunnelID
	peerSession := c.peerSession
	c.ctrlMu.Unlock()

	if localSession != 0 {
		cdn := []avp{
			{typ: 1, value: u16(3)}, // result code: call disconnected
			{typ: 14, value: u16(localSession)},
		}
		_ = c.sendControl(l2tpMsgCDN, cdn, peerTunnel, peerSession)
	}
	if localTunnel != 0 {
		stop := []avp{
			{typ: 1, value: u16(1)},
			{typ: 9, value: u16(localTunnel)},
		}
		_ = c.sendControl(l2tpMsgStopCCN, stop, peerTunnel, 0)
	}
	c.fail(errClientClosed)
}

// keep for tests/diagnostics; not used on the hot path.
func (c *l2tpClient) localTunnelID() uint16 {
	c.ctrlMu.Lock()
	defer c.ctrlMu.Unlock()
	return c.localTunnel
}
