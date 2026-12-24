package univpn

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oneforlink/oneforlink/internal/netwatch"
)

// lossyRelay 夹在客户端和模拟网关之间：替网关应答回显，mute 后丢弃一切，
// 模拟换网后旧链路没有响应。
type lossyRelay struct {
	front, back *net.UDPConn
	client      atomic.Pointer[net.UDPAddr]
	mute        atomic.Bool
	echoes      atomic.Int32
}

func newLossyRelay(t *testing.T, gw *net.UDPAddr) *lossyRelay {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp4", nil, gw)
	if err != nil {
		t.Fatal(err)
	}
	r := &lossyRelay{front: front, back: back}
	t.Cleanup(func() { _ = front.Close(); _ = back.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			if c := r.client.Load(); c != nil && !r.mute.Load() {
				_, _ = front.WriteToUDP(buf[:n], c)
			}
		}
	}()
	return r
}

func (r *lossyRelay) run(srv *fakeGateway) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := r.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.client.Store(addr)
		if h, payload, ok := parseL2TP(buf[:n]); ok && !h.control {
			if proto, body, ok := parsePPPFrame(payload); ok && proto == pppProtoLCP {
				if code, id, _, ok := parseControlBody(body); ok && code == 9 {
					r.echoes.Add(1)
					if !r.mute.Load() {
						_, _ = r.front.WriteToUDP(echoReply(srv, id), addr)
					}
					continue
				}
			}
		}
		if !r.mute.Load() {
			_, _ = r.back.Write(buf[:n])
		}
	}
}

func echoReply(g *fakeGateway, id byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, 0x0002)
	b = binary.BigEndian.AppendUint16(b, g.cliTun)
	b = binary.BigEndian.AppendUint16(b, g.cliSess)
	b = append(b, 0xff, 0x03)
	b = binary.BigEndian.AppendUint16(b, pppProtoLCP)
	return append(b, 10, id, 0, 8, 0, 0, 0, 0)
}

func TestNetworkChangeChecksLink(t *testing.T) {
	if err := netwatch.Start(nil); err != nil {
		t.Fatal(err)
	}
	if !netwatch.Online() {
		t.Skip("no physical network")
	}
	gw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := &fakeGateway{conn: gw, password: "secret", gotIP: make(chan []byte, 4), challenge: []byte("0123456789abcdef")}
	go srv.run()
	relay := newLossyRelay(t, gw.LocalAddr().(*net.UDPAddr))
	go relay.run(srv)

	lc := newL2TPClient("127.0.0.1", relay.front.LocalAddr().(*net.UDPAddr).Port, "user", "secret", func(_, f string, a ...any) { t.Logf(f, a...) })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := lc.connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer lc.fail(nil)
	time.Sleep(100 * time.Millisecond) // 让 serve 开始监听

	// 链路仍有响应：立即检查，但不断开。
	netwatch.Poke()
	time.Sleep(3500 * time.Millisecond)
	if relay.echoes.Load() == 0 {
		t.Fatal("network change did not trigger a check")
	}
	if !lc.Alive() {
		t.Fatalf("healthy link was dropped: %v", lc.Err())
	}

	// 链路没有响应：几秒内判定失效，而不是等一分钟。
	relay.mute.Store(true)
	start := time.Now()
	netwatch.Poke()
	select {
	case <-lc.done:
		t.Logf("dead link detected in %v: %v", time.Since(start).Round(100*time.Millisecond), lc.Err())
	case <-time.After(8 * time.Second):
		t.Fatal("dead link was not detected")
	}
}
