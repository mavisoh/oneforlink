package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oneforlink/oneforlink/internal/cfg"
)

type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

type forwardEntry struct {
	ln    net.Listener
	sig   string
	close func()
}

func forwardSignature(f cfg.Forward) string {
	if f.Mode == "ssh" {
		return "ssh|" + f.SSHUser + "@" + f.SSHAddr + "|" + f.Target + "|" + f.SSHKey
	}
	return "tcp|" + f.Target
}

type Server struct {
	dial Dialer
	logf func(format string, args ...any)

	mu       sync.Mutex
	socksLn  net.Listener
	httpLn   net.Listener
	forwards map[string]forwardEntry
	closed   bool
}

func New(d Dialer, logf func(format string, args ...any)) *Server {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Server{dial: d, logf: logf, forwards: map[string]forwardEntry{}}
}

// Apply 按配置重建监听端口与转发规则。
func (s *Server) Apply(c cfg.Config) error {
	var errs []string
	if err := s.setListener(&s.socksLn, c.Proxy.Socks, "SOCKS5", s.handleSocks); err != nil {
		errs = append(errs, err.Error())
	}
	if err := s.setListener(&s.httpLn, c.Proxy.HTTP, "HTTP", s.handleHTTP); err != nil {
		errs = append(errs, err.Error())
	}
	if err := s.applyForwards(c.Forwards); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "；"))
	}
	return nil
}

func (s *Server) setListener(slot *net.Listener, addr, kind string, handler func(net.Conn)) error {
	addr = strings.TrimSpace(addr)
	s.mu.Lock()
	cur := *slot
	s.mu.Unlock()

	if cur != nil && cur.Addr().String() == addr {
		return nil
	}
	if cur != nil {
		_ = cur.Close()
		s.mu.Lock()
		*slot = nil
		s.mu.Unlock()
	}
	if addr == "" {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("%s 监听 %s 失败：%v", kind, addr, err)
	}
	s.mu.Lock()
	*slot = ln
	s.mu.Unlock()
	s.logf("%s 代理已启动：%s", kind, ln.Addr().String())
	go s.acceptLoop(ln, handler)
	return nil
}

func (s *Server) applyForwards(forwards []cfg.Forward) error {
	desired := map[string]cfg.Forward{}
	for _, f := range forwards {
		if f.Enabled && f.Listen != "" && f.Target != "" {
			desired[f.Listen] = f
		}
	}

	s.mu.Lock()
	for addr, entry := range s.forwards {
		next, ok := desired[addr]
		if !ok || forwardSignature(next) != entry.sig {
			_ = entry.ln.Close()
			if entry.close != nil {
				entry.close()
			}
			delete(s.forwards, addr)
			s.logf("已停止端口转发：%s", addr)
		}
	}
	s.mu.Unlock()

	var errs []string
	for addr, f := range desired {
		s.mu.Lock()
		_, exists := s.forwards[addr]
		s.mu.Unlock()
		if exists {
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			errs = append(errs, fmt.Sprintf("转发 %s → %s 监听失败：%v", addr, f.Target, err))
			continue
		}
		sig := forwardSignature(f)
		if f.Mode == "ssh" {
			fw := newSSHForwarder(ln, f, s.dial, s.logf)
			s.mu.Lock()
			s.forwards[addr] = forwardEntry{ln: ln, sig: sig, close: fw.Close}
			s.mu.Unlock()
			user := f.SSHUser
			if user == "" {
				user = "root"
			}
			s.logf("SSH 端口转发已启动：%s → %s@%s:%s", addr, user, f.SSHAddr, f.Target)
			go fw.run()
			continue
		}
		s.mu.Lock()
		s.forwards[addr] = forwardEntry{ln: ln, sig: sig}
		s.mu.Unlock()
		target := f.Target
		s.logf("端口转发已启动：%s → %s", addr, target)
		go s.acceptLoop(ln, func(c net.Conn) { s.forward(c, target) })
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "；"))
	}
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, handler func(net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			handler(conn)
		}()
	}
}

func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	for _, ln := range []*net.Listener{&s.socksLn, &s.httpLn} {
		if *ln != nil {
			_ = (*ln).Close()
			*ln = nil
		}
	}
	for addr, entry := range s.forwards {
		_ = entry.ln.Close()
		if entry.close != nil {
			entry.close()
		}
		delete(s.forwards, addr)
	}
	s.mu.Unlock()
}

func (s *Server) forward(c net.Conn, target string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	upstream, err := s.dial.DialContext(ctx, "tcp", target)
	if err != nil {
		s.logf("转发 %s 失败：%v", target, err)
		return
	}
	relay(c, upstream)
}

// ---------- SOCKS5 ----------

func (s *Server) handleSocks(c net.Conn) {
	br := bufio.NewReader(c)
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 0x05 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// 只支持无认证
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // 仅 CONNECT
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	host, err := readSocksAddr(br, req[3])
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	upstream, err := s.dial.DialContext(ctx, "tcp", target)
	if err != nil {
		s.logf("SOCKS5 连接 %s 失败：%v", target, err)
		_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = upstream.Close()
		return
	}
	relay(c, upstream)
}

func readSocksAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	default:
		return "", errors.New("unsupported address type")
	}
}

// ---------- HTTP CONNECT ----------

func (s *Server) handleHTTP(c net.Conn) {
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return
	}
	// 吃掉请求头
	for {
		l, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(l) == "" {
			break
		}
	}
	if !strings.EqualFold(fields[0], "CONNECT") {
		_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
		return
	}
	target := fields[1]
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	upstream, err := s.dial.DialContext(ctx, "tcp", target)
	if err != nil {
		s.logf("HTTP CONNECT %s 失败：%v", target, err)
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = upstream.Close()
		return
	}
	relay(c, upstream)
}

// ---------- relay ----------

func relay(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = b.SetReadDeadline(time.Now())
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = a.SetReadDeadline(time.Now())
		}
	}()
	wg.Wait()
}
