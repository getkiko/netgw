package policy

import (
	"net/netip"
	"testing"
)

var testNet = &Network{
	Subnet:    netip.MustParsePrefix("172.16.0.0/29"),
	HostIP:    netip.MustParseAddr("172.16.0.6"),
	HostAddrs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.1.20")} },
}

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

func TestStripAnswer(t *testing.T) {
	f := &Floor{HostPorts: []uint16{80}, BlockHostAddrs: true}
	for dst, reason := range map[string]string{
		"127.0.0.1":       ReasonLoopback,
		"169.254.169.254": ReasonMetadata,
		"224.0.0.1":       ReasonMulticast,
		"172.16.0.6":      ReasonHostLoopback,
		"172.16.0.2":      ReasonGateway,
		"192.168.1.20":    ReasonHostAddress,
	} {
		if strip, why := f.StripAnswer(testNet, a(dst)); !strip || why != reason {
			t.Errorf("%s: %v %s, want stripped for %s", dst, strip, why, reason)
		}
	}
	for _, dst := range []string{"93.184.216.34", "10.0.0.7", "::ffff:93.184.216.34"} {
		if strip, why := f.StripAnswer(testNet, a(dst)); strip {
			t.Errorf("%s stripped: %s", dst, why)
		}
	}
	if strip, _ := (&Floor{}).StripAnswer(testNet, a("192.168.1.20")); strip {
		t.Error("the host's address stripped with block_host_addrs off")
	}
}
