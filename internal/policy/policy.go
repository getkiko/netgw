// Package policy is the gateway's safety floor: what it refuses for every
// packet a guest sends, whatever the rest of the way decides.
//
// Everything the floor lets through is handed to the exit (in Kiko Space
// the VM's packet inbound of Kiko's core, which takes the guest's IP
// packets), which applies the VM's rules, answers its DNS and picks the way
// out. The floor is what must hold even when that exit is misconfigured,
// so it is kept outside of it. Decide is asked for every packet: it does
// not allocate.
//
//  1. Locked denies: the host's loopback (127.0.0.0/8, ::1), 0.0.0.0/8, the
//     cloud metadata endpoints, multicast, broadcast.
//  2. The host address of the virtual network (HostIP), which the gateway
//     maps to the host's loopback: open only on Floor.HostPorts, and then
//     carried to the loopback directly, never to the exit.
//  3. The virtual network's own subnet, but the gateway's address on port
//     53 (TCP and UDP): the guest's DNS, handed to the exit as any other
//     connection, which answers it (Kiko's core: sniffed as DNS and
//     hijacked to its DNS). The gateway has no resolver of its own.
//  4. The host's own interface addresses, unless Floor.BlockHostAddrs is
//     off (then they go to the exit like any other address).
package policy

import (
	"net/netip"
	"slices"
	"sync/atomic"
)

// Proto is a transport protocol.
type Proto string

const (
	TCP Proto = "tcp"
	UDP Proto = "udp"
	// Other: any other IP protocol (ICMP): judged by its address alone.
	Other Proto = "ip"
)

// DNSPort is the port of the guest's DNS at the gateway's address.
const DNSPort = 53

// Reasons the floor refuses with.
const (
	ReasonLoopback     = "platform:loopback"
	ReasonMetadata     = "platform:metadata"
	ReasonGateway      = "platform:gateway"
	ReasonMulticast    = "platform:multicast"
	ReasonHostLoopback = "default:host-loopback"
	ReasonHostAddress  = "default:host-address"
)

// Floor is what the configuration says of the floor; it may change while
// the gateway runs.
type Floor struct {
	// HostPorts are the ports of the host's loopback the guest reaches at
	// the host address (TCP and UDP).
	HostPorts []uint16
	// BlockHostAddrs refuses the host's own interface addresses.
	BlockHostAddrs bool
}

// Normalize judges IPv4-mapped (::ffff:0:0/96) and NAT64 (64:ff9b::/96)
// addresses as the IPv4 address they carry.
func Normalize(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		b := a.As16()
		if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
			b[4]|b[5]|b[6]|b[7]|b[8]|b[9]|b[10]|b[11] == 0 {
			return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		}
	}
	return a
}

var (
	loopbackNets = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::/128"),
	}
	metadataNets = []netip.Prefix{
		netip.MustParsePrefix("169.254.169.254/32"),
		netip.MustParsePrefix("169.254.170.2/32"),
		netip.MustParsePrefix("fd00:ec2::254/128"),
		netip.MustParsePrefix("168.63.129.16/32"),
		netip.MustParsePrefix("100.100.100.200/32"),
	}
	multicastNets = []netip.Prefix{
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

func inAny(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// Network is what the gateway knows about its own network.
type Network struct {
	// Subnet is the virtual network the guest is on.
	Subnet netip.Prefix
	// HostIP is the address in Subnet the gateway maps to the host's
	// loopback (invalid: none).
	HostIP netip.Addr
	// GatewayIP is the gateway's own address in Subnet: the guest's DNS
	// server, whose port 53 goes to the exit (invalid: none).
	GatewayIP netip.Addr
	// HostAddrs are the host's own interface addresses as last seen
	// (nil, or nothing stored: none).
	HostAddrs *atomic.Pointer[[]netip.Addr]
}

// Verdict is the floor's answer for one connection.
type Verdict struct {
	Accept bool
	// Reason is set when Accept is false.
	Reason string
	// ToHostLoopback: dial the host's loopback, not the exit (the
	// destination was HostIP on one of the host ports).
	ToHostLoopback bool
}

// Decide answers whether the guest may send proto to dst:port (port 0:
// no port, as for Other), and where it goes when it may.
func (f *Floor) Decide(n *Network, proto Proto, dst netip.Addr, port uint16) Verdict {
	_ = proto // the floor is the same for TCP and UDP
	dst = Normalize(dst)
	switch {
	case inAny(loopbackNets, dst):
		return Verdict{Reason: ReasonLoopback}
	case inAny(metadataNets, dst):
		return Verdict{Reason: ReasonMetadata}
	case inAny(multicastNets, dst) || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return Verdict{Reason: ReasonMulticast}
	}
	if n.HostIP.IsValid() && dst == n.HostIP {
		if slices.Contains(f.HostPorts, port) {
			return Verdict{Accept: true, ToHostLoopback: true}
		}
		return Verdict{Reason: ReasonHostLoopback}
	}
	if n.GatewayIP.IsValid() && dst == n.GatewayIP && port == DNSPort {
		// the guest's DNS: to the exit, which answers it
		return Verdict{Accept: true}
	}
	if n.Subnet.IsValid() && n.Subnet.Contains(dst) {
		return Verdict{Reason: ReasonGateway}
	}
	if f.BlockHostAddrs && n.HostAddrs != nil {
		if addrs := n.HostAddrs.Load(); addrs != nil && slices.Contains(*addrs, dst) {
			return Verdict{Reason: ReasonHostAddress}
		}
	}
	return Verdict{Accept: true}
}
