package univpn

import (
	"context"
	"errors"
	"net"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	univpnNICID tcpip.NICID = 1
	univpnMTU   uint32      = 1400
)

// pppEndpoint is a gVisor link endpoint backed by the PPP data channel. It
// carries raw IPv4 packets; PPP has no link-layer addressing, so no ARP or
// header rewriting is needed.
type pppEndpoint struct {
	lc         *l2tpClient
	dispatcher stack.NetworkDispatcher
}

func (e *pppEndpoint) ParseHeader(*stack.PacketBuffer) bool { return true }
func (e *pppEndpoint) MTU() uint32                          { return univpnMTU }
func (e *pppEndpoint) SetMTU(uint32)                        {}
func (e *pppEndpoint) MaxHeaderLength() uint16              { return 0 }
func (e *pppEndpoint) LinkAddress() tcpip.LinkAddress       { return "" }
func (e *pppEndpoint) SetLinkAddress(tcpip.LinkAddress)     {}
func (e *pppEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityNone
}
func (e *pppEndpoint) Attach(d stack.NetworkDispatcher) { e.dispatcher = d }
func (e *pppEndpoint) IsAttached() bool                 { return e.dispatcher != nil }
func (e *pppEndpoint) Wait()                            {}
func (e *pppEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}
func (e *pppEndpoint) AddHeader(*stack.PacketBuffer) {}
func (e *pppEndpoint) Close()                        {}
func (e *pppEndpoint) SetOnCloseAction(func())       {}

func (e *pppEndpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for _, pb := range list.AsSlice() {
		pkt := joinPacketSlices(pb.AsSlices())
		if err := e.lc.sendIP(pkt); err != nil {
			e.lc.logf("warn", "发送 PPP 数据包失败：%v", err)
			continue
		}
	}
	return list.Len(), nil
}

func joinPacketSlices(slices [][]byte) []byte {
	total := 0
	for _, s := range slices {
		total += len(s)
	}
	out := make([]byte, total)
	off := 0
	for _, s := range slices {
		off += copy(out[off:], s)
	}
	return out
}

// netStack is the userspace TCP/IP stack on top of the PPP link. It lets the
// existing SOCKS/HTTP proxy and port forwards dial through UniVPN without
// installing a TAP driver or changing system routes.
type netStack struct {
	s         *stack.Stack
	ep        *pppEndpoint
	lc        *l2tpClient
	closeOnce sync.Once
}

func newNetStack(lc *l2tpClient, ip net.IP) (*netStack, error) {
	v4 := ip.To4()
	if v4 == nil {
		return nil, errors.New("UniVPN 分配的地址不是 IPv4")
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        true,
	})
	ep := &pppEndpoint{lc: lc}
	if err := s.CreateNIC(univpnNICID, ep); err != nil {
		return nil, errors.New(err.String())
	}
	protoAddr := tcpip.ProtocolAddress{
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(v4),
			PrefixLen: 32,
		},
		Protocol: ipv4.ProtocolNumber,
	}
	if err := s.AddProtocolAddress(univpnNICID, protoAddr, stack.AddressProperties{}); err != nil {
		return nil, errors.New(err.String())
	}
	sOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sOpt)
	cOpt := tcpip.CongestionControlOption("cubic")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &cOpt)
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: univpnNICID})

	n := &netStack{s: s, ep: ep, lc: lc}
	go n.run()
	return n, nil
}

func (n *netStack) run() {
	for {
		pkt, err := n.lc.readIP(context.Background())
		if err != nil {
			return
		}
		if n.ep.dispatcher == nil {
			continue
		}
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(pkt),
		})
		n.ep.dispatcher.DeliverNetworkPacket(header.IPv4ProtocolNumber, pb)
		pb.DecRef()
	}
}

func (n *netStack) dialTCP(ctx context.Context, ip net.IP, port int) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	cancel := make(chan struct{})
	go func() {
		conn, err := gonet.DialTCP(n.s, tcpip.FullAddress{
			NIC:  univpnNICID,
			Port: uint16(port),
			Addr: tcpip.AddrFromSlice(ip.To4()),
		}, header.IPv4ProtocolNumber)
		select {
		case ch <- result{conn: conn, err: err}:
		case <-cancel:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		close(cancel)
		return nil, ctx.Err()
	}
}

func (n *netStack) dialUDP(ctx context.Context, ip net.IP, port int) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	cancel := make(chan struct{})
	go func() {
		conn, err := gonet.DialUDP(n.s, nil, &tcpip.FullAddress{
			NIC:  univpnNICID,
			Port: uint16(port),
			Addr: tcpip.AddrFromSlice(ip.To4()),
		}, header.IPv4ProtocolNumber)
		select {
		case ch <- result{conn: conn, err: err}:
		case <-cancel:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		close(cancel)
		return nil, ctx.Err()
	}
}

func (n *netStack) Close() {
	n.closeOnce.Do(func() {
		if n.s != nil {
			n.s.Close()
		}
	})
}
