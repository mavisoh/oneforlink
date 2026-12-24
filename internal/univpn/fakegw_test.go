package univpn

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// TestFakeGateway exercises the native L2TP/PPP state machine and the gVisor
// data path against a scripted local gateway. It does not contact the real
// campus server and does not need a password.
func TestFakeGateway(t *testing.T) {
	gw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	port := gw.LocalAddr().(*net.UDPAddr).Port

	srv := &fakeGateway{
		conn:      gw,
		password:  "secret",
		gotIP:     make(chan []byte, 4),
		challenge: []byte("0123456789abcdef"),
	}
	go srv.run()

	lc := newL2TPClient("127.0.0.1", port, "user", "secret", func(level, format string, args ...any) {
		t.Logf("%s: %s", level, format)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := lc.connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer lc.disconnect()

	if got := lc.LocalIP().String(); got != "10.99.0.2" {
		t.Fatalf("local IP = %s, want 10.99.0.2", got)
	}
	ns, err := newNetStack(lc, lc.LocalIP())
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()

	dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dcancel()
	conn, err := ns.dialTCP(dctx, net.ParseIP("10.99.0.3"), 80)
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial unexpectedly succeeded; expected the fake gateway's RST")
	}
	t.Logf("dial returned the expected error: %v", err)

	select {
	case pkt := <-srv.gotIP:
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			t.Fatalf("fake gateway got a non-IPv4 packet: %x", pkt)
		}
		t.Logf("fake gateway received an IPv4 packet: %d bytes, proto=%d", len(pkt), pkt[9])
	case <-time.After(2 * time.Second):
		t.Fatal("fake gateway did not receive the TCP SYN")
	}
}

type fakeGateway struct {
	conn      *net.UDPConn
	client    *net.UDPAddr
	password  string
	challenge []byte

	ns       uint16
	nr       uint16
	tunLocal uint16 // gateway's tunnel ID (assigned to the client)
	sessLoc  uint16 // gateway's session ID
	cliTun   uint16 // client's tunnel ID (used in packets to the client)
	cliSess  uint16 // client's session ID

	lcpOurID byte
	lcpSent  bool
	chapID   byte
	ipcpID   byte
	gotIP    chan []byte
	ipcpSent bool
}

func (g *fakeGateway) run() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := g.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		g.client = addr
		h, payload, ok := parseL2TP(buf[:n])
		if !ok {
			continue
		}
		if h.hasSeq {
			g.nr = h.ns + 1
		}
		if h.control {
			g.handleControl(payload)
		} else {
			g.handlePPP(payload)
		}
	}
}

func (g *fakeGateway) sendCtrl(msgType uint16, extra []avp, tunnelID, sessionID uint16) {
	atts := []avp{{typ: 0, value: u16(msgType)}}
	atts = append(atts, extra...)
	var body []byte
	for _, a := range atts {
		body = append(body, a.encode()...)
	}
	length := 12 + len(body)
	b := make([]byte, length)
	binary.BigEndian.PutUint16(b[0:2], 0xc802)
	binary.BigEndian.PutUint16(b[2:4], uint16(length))
	binary.BigEndian.PutUint16(b[4:6], tunnelID)
	binary.BigEndian.PutUint16(b[6:8], sessionID)
	binary.BigEndian.PutUint16(b[8:10], g.ns)
	binary.BigEndian.PutUint16(b[10:12], g.nr)
	copy(b[12:], body)
	g.ns++
	_, _ = g.conn.WriteToUDP(b, g.client)
}

func (g *fakeGateway) handleControl(payload []byte) {
	atts := parseAVPs(payload)
	switch avpU16(atts, 0) {
	case l2tpMsgSCCRQ:
		g.cliTun = avpU16(atts, 9)
		g.tunLocal = 222
		g.sendCtrl(l2tpMsgSCCRP, []avp{
			{typ: 2, value: u16(0x0100)},
			{typ: 3, value: u32(3)},
			{typ: 4, value: u32(0)},
			{typ: 7, value: []byte("fake")},
			{typ: 8, value: []byte("fake")},
			{typ: 9, value: u16(g.tunLocal)},
			{typ: 10, value: u16(4)},
		}, g.cliTun, 0)
	case l2tpMsgICRQ:
		g.cliSess = avpU16(atts, 14)
		g.sessLoc = 333
		g.sendCtrl(l2tpMsgICRP, []avp{
			{typ: 14, value: u16(g.sessLoc)},
		}, g.cliTun, g.cliSess)
	}
}

func (g *fakeGateway) sendPPP(proto uint16, body []byte) {
	frame := make([]byte, 4+len(body))
	frame[0] = 0xff
	frame[1] = 0x03
	binary.BigEndian.PutUint16(frame[2:4], proto)
	copy(frame[4:], body)
	b := make([]byte, 6+len(frame))
	binary.BigEndian.PutUint16(b[0:2], 0x0002)
	binary.BigEndian.PutUint16(b[2:4], g.cliTun)
	binary.BigEndian.PutUint16(b[4:6], g.cliSess)
	copy(b[6:], frame)
	_, _ = g.conn.WriteToUDP(b, g.client)
}

func (g *fakeGateway) sendLCP(code, id byte, data []byte) {
	body := make([]byte, 4+len(data))
	body[0] = code
	body[1] = id
	binary.BigEndian.PutUint16(body[2:4], uint16(4+len(data)))
	copy(body[4:], data)
	g.sendPPP(pppProtoLCP, body)
}

func (g *fakeGateway) sendIPCP(code, id byte, data []byte) {
	body := make([]byte, 4+len(data))
	body[0] = code
	body[1] = id
	binary.BigEndian.PutUint16(body[2:4], uint16(4+len(data)))
	copy(body[4:], data)
	g.sendPPP(pppProtoIPCP, body)
}

func (g *fakeGateway) sendCHAP(code, id byte, data []byte) {
	body := make([]byte, 4+len(data))
	body[0] = code
	body[1] = id
	binary.BigEndian.PutUint16(body[2:4], uint16(4+len(data)))
	copy(body[4:], data)
	g.sendPPP(pppProtoCHAP, body)
}

func (g *fakeGateway) lcpReq(algo byte) []byte {
	var opts []byte
	opts = opt(opts, 3, []byte{0xc2, 0x23, algo})
	opts = opt(opts, 1, u16(1450))
	opts = opt(opts, 5, u32(0x12345678))
	return opts
}

func (g *fakeGateway) handlePPP(payload []byte) {
	proto, body, ok := parsePPPFrame(payload)
	if !ok {
		return
	}
	switch proto {
	case pppProtoLCP:
		code, id, data, ok := parseControlBody(body)
		if !ok {
			return
		}
		switch code {
		case 1: // client's ConfReq
			g.sendLCP(2, id, data)
			if !g.lcpSent {
				g.lcpSent = true
				g.lcpOurID = 1
				g.sendLCP(1, g.lcpOurID, g.lcpReq(129))
			}
		case 2: // client ACKs our ConfReq
			if id == g.lcpOurID {
				g.chapID = 7
				challenge := append([]byte{byte(len(g.challenge))}, g.challenge...)
				challenge = append(challenge, []byte("fakegw")...)
				g.sendCHAP(1, g.chapID, challenge)
			}
		case 3: // client NAKs our auth algorithm
			g.lcpOurID++
			g.sendLCP(1, g.lcpOurID, g.lcpReq(5))
		}
	case pppProtoCHAP:
		code, id, data, ok := parseControlBody(body)
		if !ok || code != 2 || len(data) < 1 {
			return
		}
		size := int(data[0])
		if 1+size > len(data) {
			return
		}
		value := data[1 : 1+size]
		want := chapResponse(id, g.password, g.challenge)
		if string(value) != string(want) {
			g.sendCHAP(4, id, nil)
			return
		}
		g.sendCHAP(3, id, []byte("ok"))
		g.ipcpID = 1
		g.ipcpSent = true
		g.sendIPCP(1, g.ipcpID, opt(nil, 3, net.IPv4(10, 99, 0, 1).To4()))
	case pppProtoIPCP:
		code, id, data, ok := parseControlBody(body)
		if !ok {
			return
		}
		switch code {
		case 1: // client ConfReq
			ip := byte(0)
			for _, o := range parseOpts(data) {
				if o.typ == 3 && len(o.val) >= 4 {
					ip = o.val[3]
				}
			}
			if ip == 0 {
				var nak []byte
				nak = opt(nak, 3, net.IPv4(10, 99, 0, 2).To4())
				nak = opt(nak, 129, net.IPv4(223, 5, 5, 5).To4())
				g.sendIPCP(3, id, nak)
			} else {
				g.sendIPCP(2, id, data)
			}
		case 2: // client ACKs our ConfReq
			// Link is fully up.
		}
	case pppProtoIPv4:
		select {
		case g.gotIP <- append([]byte(nil), body...):
		default:
		}
		if rst := buildTCPReset(body); rst != nil {
			g.sendPPP(pppProtoIPv4, rst)
		}
	}
}

// buildTCPReset answers a TCP SYN with RST/ACK so gonet.DialTCP fails fast.
func buildTCPReset(pkt []byte) []byte {
	if len(pkt) < 40 || pkt[0]>>4 != 4 {
		return nil
	}
	ihl := int(pkt[0]&0x0f) * 4
	if len(pkt) < ihl+20 || pkt[9] != 6 {
		return nil
	}
	tcp := pkt[ihl:]
	flags := tcp[13]
	if flags&0x02 == 0 { // not SYN
		return nil
	}
	srcIP := net.IP(pkt[12:16])
	dstIP := net.IP(pkt[16:20])
	srcPort := binary.BigEndian.Uint16(tcp[0:2])
	dstPort := binary.BigEndian.Uint16(tcp[2:4])
	seq := binary.BigEndian.Uint32(tcp[4:8])

	out := make([]byte, 40)
	// IPv4 header
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], 40)
	out[8] = 64
	out[9] = 6
	copy(out[12:16], dstIP.To4())
	copy(out[16:20], srcIP.To4())
	binary.BigEndian.PutUint16(out[10:12], checksum(out[:20]))
	// TCP header: swap ports, RST|ACK, ack = seq+1
	binary.BigEndian.PutUint16(out[20:22], dstPort)
	binary.BigEndian.PutUint16(out[22:24], srcPort)
	binary.BigEndian.PutUint32(out[24:28], 0)
	binary.BigEndian.PutUint32(out[28:32], seq+1)
	out[32] = 0x50
	out[33] = 0x14
	binary.BigEndian.PutUint16(out[34:36], 0xffff)

	pseudo := make([]byte, 12+20)
	copy(pseudo[0:4], out[12:16])
	copy(pseudo[4:8], out[16:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], 20)
	copy(pseudo[12:], out[20:40])
	binary.BigEndian.PutUint16(out[36:38], checksum(pseudo))
	return out
}

func checksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
