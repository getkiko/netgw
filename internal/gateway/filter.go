package gateway

// The way of each packet the guest sends to the gateway (filter, between
// the switch and the gateway's own network stack), and of each packet the
// exit sends back (toGuest).
//
// From the guest, by its IP header alone:
//
//	ARP                                        the gateway's stack
//	another protocol than IPv4 or ARP          dropped
//	an IPv4 header that is not whole           dropped
//	to a broadcast address (DHCP)              the gateway's stack
//	from an address the guest was not leased   dropped (a spoofed source)
//	to the gateway: TCP or UDP port 53         the exit (the guest's DNS)
//	to the gateway: anything else              the gateway's stack (DHCP,
//	                                           ping; TCP is reset)
//	to the host address                        the gateway's stack (the
//	                                           host ports, else reset)
//	what the floor lets through                the exit
//	TCP or UDP the floor refuses               the gateway's stack (TCP is
//	                                           reset, UDP dropped; both
//	                                           logged)
//	anything else the floor refuses            dropped
//
// A fragment after the first, which has no ports, goes by its address
// alone (to the gateway: to the exit). The exit gets the packets as they
// came; nothing of the gateway's stack sees them.
//
// From the exit: an IPv4 packet to an address the gateway leased, no
// longer than the link's MTU, goes to that guest (an Ethernet frame from
// the gateway's MAC address to the lease's); anything else is dropped.

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/trycua/cua/libs/cua/netgw/internal/policy"
)

// way is where a packet from the guest goes.
type way uint8

const (
	toStack way = iota
	toExit
	dropped
)

// lease is an address the gateway leased (statically) and its MAC address.
type lease struct {
	ip  [4]byte
	mac tcpip.LinkAddress
}

// device is what the switch delivers the frames to the gateway to: the
// filter in front of the gateway's stack (the link endpoint).
type device interface {
	DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer)
	LinkAddress() tcpip.LinkAddress
	IP() string
}

type filter struct {
	g    *Gateway
	link device
	// Counted for the tests and the log (each on its own cache line: the
	// guest's side and the exit's count at once).
	toExit, dropped, fromExit, refusedFromExit counter
}

// counter is a count alone on its cache line (128 bytes on Apple
// silicon).
type counter struct {
	atomic.Uint64
	_ [120]byte
}

func (f *filter) LinkAddress() tcpip.LinkAddress { return f.link.LinkAddress() }
func (f *filter) IP() string                     { return f.link.IP() }

// DeliverNetworkPacket takes a frame of the guest to the gateway (its
// Ethernet header gone).
func (f *filter) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	switch protocol {
	case header.ARPProtocolNumber:
		f.link.DeliverNetworkPacket(protocol, pkt)
		return
	case header.IPv4ProtocolNumber:
	default:
		f.dropped.Add(1)
		return
	}
	ip, ok := pkt.Data().PullUp(pkt.Data().Size())
	if !ok {
		f.dropped.Add(1)
		return
	}
	w, n := f.g.way(ip)
	switch w {
	case toStack:
		f.link.DeliverNetworkPacket(protocol, pkt)
	case toExit:
		// (without the link's padding)
		if f.g.kiko.send(ip[:n]) {
			f.toExit.Add(1)
		} else {
			f.dropped.Add(1)
		}
	default:
		f.dropped.Add(1)
	}
}

// way says where the IPv4 packet ip from the guest goes (the table
// above), and its length (its header's total length: a frame of the link
// may have padding after it). It does not allocate.
func (g *Gateway) way(ip []byte) (way, int) {
	if len(ip) < header.IPv4MinimumSize || ip[0]>>4 != 4 {
		return dropped, 0
	}
	ihl := int(ip[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if ihl < header.IPv4MinimumSize || total < ihl || len(ip) < total {
		return dropped, 0
	}
	ip = ip[:total]
	w := g.wayOf(ip, ihl)
	return w, total
}

func (g *Gateway) wayOf(ip []byte, ihl int) way {
	src := [4]byte(ip[12:16])
	dst := [4]byte(ip[16:20])
	if dst == [4]byte{255, 255, 255, 255} || dst == g.broadcast {
		return toStack
	}
	if !g.leased(src) {
		return dropped
	}
	proto := policy.Other
	switch ip[9] {
	case uint8(header.TCPProtocolNumber):
		proto = policy.TCP
	case uint8(header.UDPProtocolNumber):
		proto = policy.UDP
	}
	// the destination port, in the first fragment only
	var port uint16
	first := binary.BigEndian.Uint16(ip[6:8])&0x1fff == 0
	if proto != policy.Other && first && len(ip) >= ihl+4 {
		port = binary.BigEndian.Uint16(ip[ihl+2 : ihl+4])
	}
	switch dst {
	case g.gatewayIP:
		if !first || proto != policy.Other && port == policy.DNSPort {
			return toExit
		}
		return toStack
	case g.hostIP:
		return toStack
	}
	v := g.floor.Load().Decide(&g.network, proto, netip.AddrFrom4(dst), port)
	switch {
	case v.Accept && !v.ToHostLoopback:
		return toExit
	case proto != policy.Other:
		// the stack resets it (TCP) or drops it (UDP), and logs it
		return toStack
	}
	return dropped
}

// leased reports whether the gateway leased ip.
func (g *Gateway) leased(ip [4]byte) bool {
	for i := range g.leases {
		if g.leases[i].ip == ip {
			return true
		}
	}
	return false
}

// toGuest sends the IP packet from the exit in frame, after room for an
// Ethernet header (frame[header.EthernetMinimumSize:]), to the guest it is
// for, when it is one the gateway takes (above); it reports whether it
// did. The header is written in frame's room.
func (g *Gateway) toGuest(frame []byte) bool {
	ip := frame[header.EthernetMinimumSize:]
	if len(ip) < header.IPv4MinimumSize || ip[0]>>4 != 4 || len(ip) > g.cfg.MTU {
		g.filter.refusedFromExit.Add(1)
		return false
	}
	ihl := int(ip[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if ihl < header.IPv4MinimumSize || total < ihl || total > len(ip) {
		g.filter.refusedFromExit.Add(1)
		return false
	}
	ip = ip[:total]
	frame = frame[:header.EthernetMinimumSize+total]
	dst := [4]byte(ip[16:20])
	var mac tcpip.LinkAddress
	for i := range g.leases {
		if g.leases[i].ip == dst {
			mac = g.leases[i].mac
		}
	}
	if mac == "" {
		g.filter.refusedFromExit.Add(1)
		return false
	}
	header.Ethernet(frame).Encode(&header.EthernetFields{
		Type:    header.IPv4ProtocolNumber,
		SrcAddr: g.filter.LinkAddress(),
		DstAddr: mac,
	})
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	g.sw.DeliverNetworkPacket(header.IPv4ProtocolNumber, pkt)
	pkt.DecRef()
	g.filter.fromExit.Add(1)
	return true
}

// leasesOf are the static leases of a checked configuration.
func leasesOf(static map[string]string) []lease {
	var out []lease
	for ip, m := range static {
		a, err := netip.ParseAddr(ip)
		hw, err2 := net.ParseMAC(m)
		if err != nil || err2 != nil || !a.Is4() {
			continue
		}
		out = append(out, lease{ip: a.As4(), mac: tcpip.LinkAddress(hw)})
	}
	return out
}
