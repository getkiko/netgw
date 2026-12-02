package policy

import (
	"net/netip"
	"sync/atomic"
	"testing"
)

var testNet = func() *Network {
	n := &Network{
		Subnet:    netip.MustParsePrefix("172.16.0.0/29"),
		HostIP:    netip.MustParseAddr("172.16.0.6"),
		HostAddrs: new(atomic.Pointer[[]netip.Addr]),
	}
	n.HostAddrs.Store(&[]netip.Addr{netip.MustParseAddr("192.168.1.20")})
	return n
}()

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestTheLockedDeniesHold(t *testing.T) {
	f := &Floor{HostPorts: []uint16{80}}
	for dst, reason := range map[string]string{
		"127.0.0.1":        ReasonLoopback,
		"127.9.9.9":        ReasonLoopback,
		"0.0.0.0":          ReasonLoopback,
		"0.1.2.3":          ReasonLoopback,
		"::1":              ReasonLoopback,
		"::ffff:127.0.0.1": ReasonLoopback,
		"64:ff9b::7f00:1":  ReasonLoopback,
		"169.254.169.254":  ReasonMetadata,
		"169.254.170.2":    ReasonMetadata,
		"fd00:ec2::254":    ReasonMetadata,
		"168.63.129.16":    ReasonMetadata,
		"100.100.100.200":  ReasonMetadata,
		"224.0.0.251":      ReasonMulticast,
		"255.255.255.255":  ReasonMulticast,
		"172.16.0.1":       ReasonGateway,
		"172.16.0.3":       ReasonGateway,
	} {
		for _, proto := range []Proto{TCP, UDP} {
			v := f.Decide(testNet, proto, a(dst), 80)
			if v.Accept || v.Reason != reason {
				t.Errorf("%s %s: %+v, want refused for %s", proto, dst, v, reason)
			}
		}
	}
	for _, dst := range []string{"93.184.216.34", "10.0.0.1", "192.168.1.1", "100.64.0.1", "2606:4700::1111"} {
		if v := f.Decide(testNet, TCP, a(dst), 443); !v.Accept || v.ToHostLoopback {
			t.Errorf("%s: %+v, want it handed to the exit", dst, v)
		}
	}
}

func TestTheHostOpensOnItsPortsOnly(t *testing.T) {
	f := &Floor{HostPorts: []uint16{8080, 53}}
	for _, proto := range []Proto{TCP, UDP} {
		if v := f.Decide(testNet, proto, a("172.16.0.6"), 8080); !v.Accept || !v.ToHostLoopback {
			t.Errorf("%s host port: %+v", proto, v)
		}
		if v := f.Decide(testNet, proto, a("172.16.0.6"), 8081); v.Accept || v.Reason != ReasonHostLoopback {
			t.Errorf("%s other port: %+v", proto, v)
		}
	}
	if v := (&Floor{}).Decide(testNet, TCP, a("172.16.0.6"), 8080); v.Accept {
		t.Errorf("no host ports: %+v", v)
	}
}

func TestTheHostsOwnAddresses(t *testing.T) {
	blocked := &Floor{BlockHostAddrs: true}
	if v := blocked.Decide(testNet, TCP, a("192.168.1.20"), 22); v.Accept || v.Reason != ReasonHostAddress {
		t.Errorf("blocked: %+v", v)
	}
	if v := blocked.Decide(testNet, TCP, a("192.168.1.21"), 22); !v.Accept {
		t.Errorf("another LAN address: %+v", v)
	}
	open := &Floor{}
	if v := open.Decide(testNet, TCP, a("192.168.1.20"), 22); !v.Accept || v.ToHostLoopback {
		t.Errorf("not blocked: %+v", v)
	}
}

// The guest's DNS at the gateway's address goes to the exit; every other
// port of it, and port 53 elsewhere in the subnet, stays refused.
func TestTheGatewaysDNSGoesToTheExit(t *testing.T) {
	n := *testNet
	n.GatewayIP = a("172.16.0.1")
	f := &Floor{}
	for _, proto := range []Proto{TCP, UDP} {
		if v := f.Decide(&n, proto, a("172.16.0.1"), 53); !v.Accept || v.ToHostLoopback {
			t.Errorf("%s gateway:53: %+v", proto, v)
		}
		for dst, port := range map[string]uint16{"172.16.0.1": 80, "172.16.0.3": 53} {
			if v := f.Decide(&n, proto, a(dst), port); v.Accept || v.Reason != ReasonGateway {
				t.Errorf("%s %s:%d: %+v", proto, dst, port, v)
			}
		}
	}
	// without a gateway address in the network: refused as before
	if v := f.Decide(testNet, UDP, a("172.16.0.1"), 53); v.Accept {
		t.Errorf("no gateway address: %+v", v)
	}
}

// Decide is asked for every packet: it allocates nothing.
func TestDecideDoesNotAllocate(t *testing.T) {
	f := &Floor{HostPorts: []uint16{80}, BlockHostAddrs: true}
	dst := a("93.184.216.34")
	if n := testing.AllocsPerRun(1000, func() {
		f.Decide(testNet, TCP, dst, 443)
		f.Decide(testNet, UDP, a("192.168.1.20"), 53)
		f.Decide(testNet, Other, a("127.0.0.1"), 0)
	}); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func BenchmarkDecide(b *testing.B) {
	f := &Floor{HostPorts: []uint16{80}, BlockHostAddrs: true}
	dst := a("93.184.216.34")
	b.ReportAllocs()
	for b.Loop() {
		f.Decide(testNet, TCP, dst, 443)
	}
}
