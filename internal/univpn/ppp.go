package univpn

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/oneforlink/oneforlink/internal/netwatch"
)

type pppEvent struct {
	proto uint16
	body  []byte
}

// errPPPNegotiationTimeout 表示重试窗口内没有收到 PPP 报文。它和链路关闭、
// 上下文取消区分开，让协商阶段可以重传同一个 Configure-Request。
var errPPPNegotiationTimeout = errors.New("等待 PPP 协商超时")

// errAuthentication 表示账号或密码被网关拒绝；这类错误不应自动重试，
// 否则会在密码错误时反复触发认证失败。
var errAuthentication = errors.New("UniVPN CHAP 认证失败")

// pppSession performs the LCP / CHAP-MD5 / IPCP negotiation used by the
// Leagsoft gateway. The gateway proposes MS-CHAPv2 and MS-CHAPv1 first; we
// reject both and ask for CHAP-MD5 (algorithm 5), which the gateway supports.
type pppSession struct {
	c       *l2tpClient
	pending []pppEvent

	mru   uint16
	magic uint32

	chapRequested bool
	localIP       net.IP
	peerIP        net.IP
	dns           net.IP
}

func newPPPSession(c *l2tpClient) *pppSession {
	return &pppSession{c: c, mru: 1500, magic: randU32(), localIP: net.IPv4zero, dns: net.IPv4zero}
}

func (p *pppSession) negotiate(ctx context.Context) error {
	if err := p.negotiateLCP(ctx); err != nil {
		return err
	}
	if err := p.authenticate(ctx); err != nil {
		return err
	}
	if err := p.negotiateIPCP(ctx); err != nil {
		return err
	}
	if p.localIP == nil || p.localIP.To4() == nil || p.localIP.IsUnspecified() {
		return errors.New("IPCP 没有分配 IPv4 地址")
	}
	return nil
}

func (p *pppSession) nextEvent(ctx context.Context, timeout time.Duration) (pppEvent, error) {
	if len(p.pending) > 0 {
		ev := p.pending[0]
		p.pending = p.pending[1:]
		return ev, nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case ev := <-p.c.pppCh:
			if ev.proto == pppProtoLCP && len(ev.body) >= 4 {
				code := ev.body[0]
				id := ev.body[1]
				switch code {
				case 9: // Echo-Request
					_ = p.sendLCP(10, id, u32(p.magic))
					continue
				case 10: // Echo-Reply
					continue
				case 5: // Terminate-Request
					_ = p.sendLCP(6, id, nil)
					return ev, errors.New("服务器终止了 PPP 链路")
				}
			}
			return ev, nil
		case <-timer.C:
			return pppEvent{}, errPPPNegotiationTimeout
		case <-p.c.done:
			return pppEvent{}, p.c.Err()
		case <-ctx.Done():
			return pppEvent{}, ctx.Err()
		}
	}
}

func parseControlBody(body []byte) (code, id byte, data []byte, ok bool) {
	if len(body) < 4 {
		return 0, 0, nil, false
	}
	code = body[0]
	id = body[1]
	l := int(binary.BigEndian.Uint16(body[2:4]))
	if l < 4 || l > len(body) {
		l = len(body)
	}
	return code, id, body[4:l], true
}

func (p *pppSession) sendLCP(code, id byte, data []byte) error {
	body := make([]byte, 4+len(data))
	body[0] = code
	body[1] = id
	binary.BigEndian.PutUint16(body[2:4], uint16(4+len(data)))
	copy(body[4:], data)
	return p.c.sendPPP(pppProtoLCP, body)
}

func (p *pppSession) sendCHAP(code, id byte, data []byte) error {
	body := make([]byte, 4+len(data))
	body[0] = code
	body[1] = id
	binary.BigEndian.PutUint16(body[2:4], uint16(4+len(data)))
	copy(body[4:], data)
	return p.c.sendPPP(pppProtoCHAP, body)
}

func (p *pppSession) sendIPCP(code, id byte, data []byte) error {
	body := make([]byte, 4+len(data))
	body[0] = code
	body[1] = id
	binary.BigEndian.PutUint16(body[2:4], uint16(4+len(data)))
	copy(body[4:], data)
	return p.c.sendPPP(pppProtoIPCP, body)
}

// opt appends one PPP option: type, length, value.
func opt(dst []byte, typ byte, val []byte) []byte {
	dst = append(dst, typ, byte(2+len(val)))
	return append(dst, val...)
}

type pppOpt struct {
	typ byte
	val []byte
}

func parseOpts(data []byte) []pppOpt {
	var out []pppOpt
	for len(data) >= 2 {
		typ := data[0]
		l := int(data[1])
		if l < 2 || l > len(data) {
			break
		}
		out = append(out, pppOpt{typ: typ, val: append([]byte(nil), data[2:l]...)})
		data = data[l:]
	}
	return out
}

func (p *pppSession) lcpConfReq() []byte {
	var opts []byte
	if p.mru > 0 {
		opts = opt(opts, 1, u16(p.mru))
	}
	if p.magic != 0 {
		opts = opt(opts, 5, u32(p.magic))
	}
	return opts
}

func (p *pppSession) sendLCPConfReq(id byte) {
	_ = p.sendLCP(1, id, p.lcpConfReq())
}

// checkLCPConfReq decides how to answer the peer's Configure-Request.
// A non-nil nak asks the peer to change an option; a non-nil reject removes
// options we cannot support. Otherwise the request is acceptable and should
// be echoed in a Configure-Ack.
func (p *pppSession) checkLCPConfReq(data []byte) (nak, reject []byte) {
	for _, o := range parseOpts(data) {
		switch o.typ {
		case 1, 2, 5: // MRU, ACCM, Magic-Number
			// Accept.
		case 3: // Authentication-Protocol
			if len(o.val) < 3 {
				reject = opt(reject, o.typ, o.val)
				continue
			}
			proto := binary.BigEndian.Uint16(o.val[0:2])
			algo := o.val[2]
			if proto == pppProtoCHAP && algo == 5 {
				p.chapRequested = true
				continue
			}
			if proto == pppProtoCHAP {
				// Ask for CHAP-MD5 instead of MS-CHAPv1/v2.
				nak = opt(nak, 3, []byte{0xc2, 0x23, 5})
				continue
			}
			// We deliberately do not implement PAP. Rejecting it lets the
			// gateway fall back to CHAP when available.
			reject = opt(reject, o.typ, o.val)
		default:
			// Keep framing uncompressed and reject unknown extensions.
			reject = opt(reject, o.typ, o.val)
		}
	}
	return nak, reject
}

func (p *pppSession) applyLCPNak(data []byte) {
	for _, o := range parseOpts(data) {
		switch o.typ {
		case 1:
			if len(o.val) >= 2 {
				p.mru = binary.BigEndian.Uint16(o.val)
			}
		case 5:
			if len(o.val) >= 4 {
				p.magic = binary.BigEndian.Uint32(o.val)
			}
		}
	}
}

func (p *pppSession) applyLCPRej(data []byte) {
	for _, o := range parseOpts(data) {
		switch o.typ {
		case 1:
			p.mru = 0
		case 5:
			p.magic = 0
		}
	}
}

func (p *pppSession) negotiateLCP(ctx context.Context) error {
	id := byte(0)
	resends := 0
	timeouts := 0
	ourAck, peerAck := false, false
	p.sendLCPConfReq(id)
	for {
		// 2 秒收不到任何 LCP 响应就重传同一个 Configure-Request。PPP 允许
		// 重传相同 ID 的请求，丢包时不必重新协商，也不会让服务器误以为
		// 我们放弃了这条链路。
		ev, err := p.nextEvent(ctx, 2*time.Second)
		if err != nil {
			if errors.Is(err, errPPPNegotiationTimeout) && timeouts < 3 {
				timeouts++
				p.sendLCPConfReq(id)
				continue
			}
			return err
		}
		timeouts = 0
		if ev.proto != pppProtoLCP {
			p.pending = append(p.pending, ev)
			continue
		}
		code, rid, data, ok := parseControlBody(ev.body)
		if !ok {
			continue
		}
		switch code {
		case 1: // Configure-Request
			nak, reject := p.checkLCPConfReq(data)
			switch {
			case nak != nil:
				_ = p.sendLCP(3, rid, nak)
			case reject != nil:
				_ = p.sendLCP(4, rid, reject)
			default:
				_ = p.sendLCP(2, rid, data)
				peerAck = true
			}
		case 2: // Configure-Ack
			if rid == id {
				ourAck = true
			}
		case 3: // Configure-Nak
			p.applyLCPNak(data)
			resends++
			if resends > 10 {
				return errors.New("LCP 协商被反复拒绝")
			}
			id++
			p.sendLCPConfReq(id)
		case 4: // Configure-Reject
			p.applyLCPRej(data)
			resends++
			if resends > 10 {
				return errors.New("LCP 协商被反复拒绝")
			}
			id++
			p.sendLCPConfReq(id)
		case 5: // Terminate-Request
			_ = p.sendLCP(6, rid, nil)
			return errors.New("服务器终止了 LCP 协商")
		}
		if ourAck && peerAck {
			return nil
		}
	}
}

func chapResponse(id byte, password string, challenge []byte) []byte {
	h := md5.New()
	_, _ = h.Write([]byte{id})
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(challenge)
	return h.Sum(nil)
}

func (p *pppSession) authenticate(ctx context.Context) error {
	if !p.chapRequested {
		return nil
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errors.New("等待 CHAP 挑战超时")
		}
		ev, err := p.nextEvent(ctx, remaining)
		if err != nil {
			return err
		}
		if ev.proto == pppProtoLCP {
			code, rid, data, ok := parseControlBody(ev.body)
			if ok && code == 1 {
				_ = p.sendLCP(2, rid, data)
			}
			continue
		}
		if ev.proto != pppProtoCHAP {
			p.pending = append(p.pending, ev)
			continue
		}
		code, id, data, ok := parseControlBody(ev.body)
		if !ok {
			continue
		}
		switch code {
		case 1: // Challenge
			if len(data) < 1 {
				return errors.New("CHAP 挑战数据不完整")
			}
			size := int(data[0])
			if 1+size > len(data) {
				return errors.New("CHAP 挑战长度无效")
			}
			challenge := data[1 : 1+size]
			name := string(data[1+size:])
			value := chapResponse(id, p.c.password, challenge)
			body := make([]byte, 1+len(value)+len(p.c.username))
			body[0] = byte(len(value))
			copy(body[1:], value)
			copy(body[1+len(value):], p.c.username)
			if err := p.sendCHAP(2, id, body); err != nil {
				return err
			}
			p.c.logf("info", "已响应 UniVPN 的 CHAP-MD5 挑战（服务器 %s）", name)
		case 3: // Success
			msg := ""
			if len(data) > 0 {
				msg = string(data)
			}
			p.c.logf("info", "UniVPN CHAP 认证成功 %s", msg)
			return nil
		case 4: // Failure
			msg := string(data)
			if msg == "" {
				msg = "凭证被拒绝"
			}
			return fmt.Errorf("%w：%s", errAuthentication, msg)
		}
	}
}

func (p *pppSession) ipcpConfReq() []byte {
	var opts []byte
	ip := p.localIP
	if ip == nil {
		ip = net.IPv4zero
	}
	opts = opt(opts, 3, ip.To4())
	if p.dns != nil {
		opts = opt(opts, 129, p.dns.To4())
	}
	return opts
}

func (p *pppSession) sendIPCPConfReq(id byte) {
	_ = p.sendIPCP(1, id, p.ipcpConfReq())
}

func (p *pppSession) negotiateIPCP(ctx context.Context) error {
	id := byte(0)
	resends := 0
	timeouts := 0
	ourAck, peerAck := false, false
	p.sendIPCPConfReq(id)
	for {
		// 与 LCP 相同：IPCP Configure-Request 超时后按原 ID 重传。
		ev, err := p.nextEvent(ctx, 2*time.Second)
		if err != nil {
			if errors.Is(err, errPPPNegotiationTimeout) && timeouts < 3 {
				timeouts++
				p.sendIPCPConfReq(id)
				continue
			}
			return err
		}
		timeouts = 0
		switch ev.proto {
		case pppProtoLCP:
			code, rid, data, ok := parseControlBody(ev.body)
			if ok && code == 1 {
				_ = p.sendLCP(2, rid, data)
			}
			continue
		case pppProtoCHAP:
			code, cid, data, ok := parseControlBody(ev.body)
			if ok && code == 1 && len(data) > 0 {
				size := int(data[0])
				if 1+size <= len(data) {
					value := chapResponse(cid, p.c.password, data[1:1+size])
					body := make([]byte, 1+len(value)+len(p.c.username))
					body[0] = byte(len(value))
					copy(body[1:], value)
					copy(body[1+len(value):], p.c.username)
					_ = p.sendCHAP(2, cid, body)
				}
			}
			continue
		case pppProtoIPCP:
			// Handled below.
		default:
			// IPv6CP (0x8057) and the vendor's 0x8281 are not used; reject
			// them so the peer stops retrying.
			if len(ev.body) >= 2 {
				_ = p.sendLCP(8, 0, ev.body[:2])
			}
			continue
		}

		code, rid, data, ok := parseControlBody(ev.body)
		if !ok {
			continue
		}
		switch code {
		case 1: // Configure-Request from the gateway (its tunnel address)
			_ = p.sendIPCP(2, rid, data)
			for _, o := range parseOpts(data) {
				if o.typ == 3 && len(o.val) >= 4 {
					p.peerIP = append(net.IP(nil), o.val[:4]...)
				}
			}
			peerAck = true
		case 2: // Configure-Ack for our address
			if rid == id {
				ourAck = true
			}
		case 3: // Configure-Nak: the gateway tells us our address and DNS
			for _, o := range parseOpts(data) {
				if len(o.val) < 4 {
					continue
				}
				switch o.typ {
				case 3:
					p.localIP = append(net.IP(nil), o.val[:4]...)
				case 129, 131:
					p.dns = append(net.IP(nil), o.val[:4]...)
				}
			}
			resends++
			if resends > 10 {
				return errors.New("IPCP 协商被反复拒绝")
			}
			id++
			p.sendIPCPConfReq(id)
		case 4: // Configure-Reject: drop unsupported options
			for _, o := range parseOpts(data) {
				if (o.typ == 129 || o.typ == 131) && p.dns != nil {
					p.dns = nil
				}
			}
			resends++
			if resends > 10 {
				return errors.New("IPCP 协商被反复拒绝")
			}
			id++
			p.sendIPCPConfReq(id)
		case 5: // Terminate-Request
			_ = p.sendIPCP(6, rid, nil)
			return errors.New("服务器终止了 IPCP 协商")
		}
		if ourAck && peerAck {
			return nil
		}
	}
}

// serve keeps the link alive after negotiation: answers Echo-Requests,
// handles re-authentication and notices a dead peer.
func (p *pppSession) serve(ctx context.Context) {
	id := byte(0)
	pendingEcho := 0
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	echo := func() bool {
		id++
		if err := p.sendLCP(9, id, u32(p.magic)); err != nil {
			// 发送报错说明本机地址或网卡已经变了，不必再等回显超时。
			p.c.fail(fmt.Errorf("网络已变化，UniVPN 链路失效：%w", err))
			return false
		}
		return true
	}

	// 网络切换后快速确认：每秒一次回显，3 秒内没有任何报文就判定失效。
	netChanged := netwatch.Changed()
	var fast <-chan time.Time
	fastLeft := 0

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.c.done:
			return
		case ev := <-p.c.pppCh:
			// 任何 PPP 报文都说明对端还活着。只认 Echo-Reply 会把“回显
			// 丢失但数据仍通”的链路误判为断开。
			pendingEcho = 0
			fast = nil
			if ev.proto == pppProtoLCP {
				code, rid, data, ok := parseControlBody(ev.body)
				if !ok {
					continue
				}
				switch code {
				case 1: // renegotiation
					_ = p.sendLCP(2, rid, data)
				case 9: // Echo-Request
					_ = p.sendLCP(10, rid, u32(p.magic))
				case 10: // Echo-Reply
					pendingEcho = 0
				case 5: // Terminate-Request
					_ = p.sendLCP(6, rid, nil)
					p.c.fail(errors.New("服务器终止了 PPP 链路"))
					return
				}
				continue
			}
			if ev.proto == pppProtoCHAP {
				code, cid, data, ok := parseControlBody(ev.body)
				if ok && code == 1 && len(data) > 0 {
					size := int(data[0])
					if 1+size <= len(data) {
						value := chapResponse(cid, p.c.password, data[1:1+size])
						body := make([]byte, 1+len(value)+len(p.c.username))
						body[0] = byte(len(value))
						copy(body[1:], value)
						copy(body[1+len(value):], p.c.username)
						_ = p.sendCHAP(2, cid, body)
					}
				}
				continue
			}
			if ev.proto == pppProtoIPCP {
				code, rid, data, ok := parseControlBody(ev.body)
				if !ok {
					continue
				}
				switch code {
				case 1: // 对端重新协商地址
					_ = p.sendIPCP(2, rid, data)
				case 5: // Terminate-Request
					_ = p.sendIPCP(6, rid, nil)
				}
			}
		case <-netChanged:
			netChanged = netwatch.Changed()
			if !echo() {
				return
			}
			fastLeft = 2
			fast = time.After(time.Second)
		case <-fast:
			if fastLeft == 0 {
				p.c.fail(errors.New("网络切换后 UniVPN 链路没有响应"))
				return
			}
			fastLeft--
			if !echo() {
				return
			}
			fast = time.After(time.Second)
		case <-ticker.C:
			// 连续 6 次（约 60 秒）完全没有收到任何 PPP 报文才认为链路
			// 失效。真实断线由下面的自动重连接管，短暂丢包不再踢掉会话。
			if pendingEcho >= 6 {
				p.c.fail(errors.New("PPP Echo 超时，UniVPN 链路已失效"))
				return
			}
			if !echo() {
				return
			}
			pendingEcho++
		}
	}
}
