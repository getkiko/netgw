package policy

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func mustParse(t *testing.T, s string) *File {
	t.Helper()
	f, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

var testNet = &Network{
	Subnet:    netip.MustParsePrefix("172.16.0.0/29"),
	HostIP:    netip.MustParseAddr("172.16.0.6"),
	HostAddrs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.1.20")} },
}

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestLockedDeniesHoldWhateverTheRulesSay(t *testing.T) {
	f := mustParse(t, `{"version":1,"default_accept":true,"rules":[{"net":"0.0.0.0/0","accept":true},{"net":"::/0","accept":true}],"block_host_addrs":false}`)
	for dst, reason := range map[string]string{
		"127.0.0.1":        ReasonLoopback,
		"127.9.9.9":        ReasonLoopback,
		"0.0.0.0":          ReasonLoopback,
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
		"172.16.0.6":       ReasonHostLoopback,
		"172.16.0.1":       ReasonGateway,
		"172.16.0.3":       ReasonGateway,
	} {
		v := f.Decide(testNet, TCP, a(dst), 80)
		if v.Accept || v.Reason != reason {
			t.Errorf("%s: %+v, want refused for %s", dst, v, reason)
		}
	}
	// block_host_addrs false (unprotected): the host's LAN address opens.
	if v := f.Decide(testNet, TCP, a("192.168.1.20"), 22); !v.Accept {
		t.Errorf("host address with block_host_addrs=false: %+v", v)
	}
}

func TestTheHostOpensOnlyThroughAnExactRule(t *testing.T) {
	f := mustParse(t, `{"version":1,"default_accept":true,"rules":[
		{"net":"172.16.0.6/32","ports":[8080],"proto":"tcp","accept":false,"reason":"platform:daemon"},
		{"net":"172.16.0.6","ports":[5432,8080],"accept":true},
		{"net":"192.168.1.20/32","ports":[3000],"accept":true},
		{"net":"0.0.0.0/0","accept":true}]}`)
	if v := f.Decide(testNet, TCP, a("172.16.0.6"), 5432); !v.Accept || !v.ToHostLoopback {
		t.Errorf("listed localhost port: %+v", v)
	}
	if v := f.Decide(testNet, TCP, a("172.16.0.6"), 8080); v.Accept || v.Reason != "platform:daemon" {
		t.Errorf("an earlier exact deny wins: %+v", v)
	}
	if v := f.Decide(testNet, TCP, a("172.16.0.6"), 22); v.Accept || v.Reason != ReasonHostLoopback {
		t.Errorf("unlisted port (0.0.0.0/0 does not count): %+v", v)
	}
	if v := f.Decide(testNet, TCP, a("192.168.1.20"), 3000); !v.Accept || v.ToHostLoopback {
		t.Errorf("exact host address rule: %+v", v)
	}
	if v := f.Decide(testNet, TCP, a("192.168.1.20"), 22); v.Accept || v.Reason != ReasonHostAddress {
		t.Errorf("host address, other port: %+v", v)
	}
}

func TestFirstMatchWinsWithPortsAndProtocols(t *testing.T) {
	// The internet preset's shape: resolver, user allow, defaults, accept.
	f := mustParse(t, `{"version":1,"default_accept":true,"rules":[
		{"net":"10.0.0.53/32","ports":[53],"accept":true},
		{"net":"10.1.2.0/24","ports":[443],"proto":"tcp","accept":true},
		{"net":"203.0.113.0/24","accept":false},
		{"net":"10.0.0.0/8","accept":false,"reason":"default:lan"},
		{"net":"192.168.0.0/16","accept":false,"reason":"default:lan"}]}`)
	cases := []struct {
		proto  Proto
		dst    string
		port   uint16
		accept bool
		reason string
	}{
		{UDP, "10.0.0.53", 53, true, ""},
		{TCP, "10.0.0.53", 53, true, ""},
		{UDP, "10.0.0.53", 54, false, "default:lan"},
		{TCP, "10.1.2.3", 443, true, ""},
		{UDP, "10.1.2.3", 443, false, "default:lan"},
		{TCP, "10.1.2.3", 80, false, "default:lan"},
		{TCP, "203.0.113.9", 443, false, ReasonUserDeny},
		{TCP, "192.168.4.4", 22, false, "default:lan"},
		{TCP, "93.184.216.34", 443, true, ""},
		{TCP, "::ffff:10.9.9.9", 22, false, "default:lan"},
	}
	for _, c := range cases {
		v := f.Decide(testNet, c.proto, a(c.dst), c.port)
		if v.Accept != c.accept || v.Reason != c.reason {
			t.Errorf("%s %s:%d: %+v, want accept=%v reason=%q", c.proto, c.dst, c.port, v, c.accept, c.reason)
		}
	}
}

func TestDefaultDrop(t *testing.T) {
	f := mustParse(t, `{"version":1,"default_accept":false,"rules":[{"net":"1.1.1.1","accept":true}]}`)
	if v := f.Decide(testNet, TCP, a("8.8.8.8"), 53); v.Accept || v.Reason != ReasonDefaultNone {
		t.Errorf("%+v", v)
	}
	if v := f.Decide(testNet, UDP, a("1.1.1.1"), 53); !v.Accept {
		t.Errorf("%+v", v)
	}
}

func TestStripAnswer(t *testing.T) {
	f := mustParse(t, `{"version":1,"default_accept":true,"rules":[
		{"net":"10.1.2.3/32","ports":[443],"accept":true},
		{"net":"10.9.0.0/16","accept":true},
		{"net":"10.0.0.0/8","accept":false,"reason":"default:lan"}]}`)
	for ip, want := range map[string]string{
		"127.0.0.1":       ReasonLoopback,
		"10.0.0.1":        "default:lan",
		"10.1.2.3":        "default:lan", // a port-limited allow does not keep an answer
		"169.254.169.254": ReasonMetadata,
		"192.168.1.20":    ReasonHostAddress,
		"172.16.0.6":      ReasonHostLoopback,
		"10.9.1.1":        "",
		"93.184.216.34":   "",
	} {
		strip, reason := f.StripAnswer(testNet, a(ip))
		if strip != (want != "") || reason != want {
			t.Errorf("%s: strip=%v %q, want %q", ip, strip, reason, want)
		}
	}
}

func TestParseRefusesWhatItCannotRead(t *testing.T) {
	for _, s := range []string{
		`{"version":2,"rules":[]}`,
		`{"version":1,"rules":[{"net":"example.com","accept":true}]}`,
		`{"version":1,"rules":[{"net":"10.0.0.0/33","accept":true}]}`,
		`{"version":1,"rules":[{"net":"10.0.0.0/8","proto":"icmp","accept":true}]}`,
		`{"version":1,"rules":[],"surprise":true}`,
		`not json`,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestStoreKeepsTheOldRulesWhenTheNewFileIsBad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	write := func(s string) {
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"version":1,"default_accept":false,"rules":[]}`)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	changes := 0
	s.OnChange(func(*File) { changes++ })
	write(`{"version":1,"default_accept":true,"rules":[]}`)
	if changed, err := s.Reload(); !changed || err != nil {
		t.Fatalf("reload: %v %v", changed, err)
	}
	if !s.Current().DefaultAccept || changes != 1 {
		t.Fatalf("not reloaded")
	}
	write(`{"version":1,"default_accept":`)
	if _, err := s.Reload(); err == nil {
		t.Fatal("a broken file reloaded")
	}
	if !s.Current().DefaultAccept || changes != 1 {
		t.Fatal("a broken file replaced the rules")
	}
	if changed, _ := s.Reload(); changed {
		t.Fatal("the same broken file reloaded twice")
	}
}

func TestDomainRules(t *testing.T) {
	f, err := Parse([]byte(`{"version":1,"rules":[
		{"net":"10.0.0.0/8","accept":false,"reason":"default:lan"},
		{"net":"0.0.0.0/0","accept":false,"reason":"default:none"},
		{"net":"::/0","accept":false,"reason":"default:none"}],
		"default_accept":true,
		"domains":{"allow":["pypi.org","*.github.com"],"deny":["bad.github.com"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	n := &Network{}
	ip := netip.MustParseAddr("140.82.112.3")
	// Not resolved by the gateway: the default refuses it.
	if v := f.DecideNamed(n, TCP, ip, 443, nil); v.Accept || v.Reason != "default:none" {
		t.Fatalf("unbound: %+v", v)
	}
	// Resolved for an allowed name: through.
	if v := f.DecideNamed(n, TCP, ip, 443, []string{"api.github.com."}); !v.Accept {
		t.Fatalf("allowed name: %+v", v)
	}
	// `*.github.com` is subdomains only, and a deny wins.
	if f.DomainVerdict("github.com.") != 0 || f.DomainVerdict("bad.github.com") != -1 {
		t.Fatal("wildcard and deny")
	}
	if v := f.DecideNamed(n, TCP, ip, 443, []string{"bad.github.com."}); v.Accept || v.Reason != ReasonUserDeny {
		t.Fatalf("denied name: %+v", v)
	}
	// No network by default: only allowed names are answered.
	if !f.DNSAllowed("pypi.org.") || f.DNSAllowed("example.com.") || f.DNSAllowed("bad.github.com.") {
		t.Fatal("DNS answers only allowed names under none")
	}
	if _, err := Parse([]byte(`{"version":1,"rules":[],"default_accept":true,"domains":{"allow":["not a name"]}}`)); err == nil {
		t.Fatal("a bad name is refused")
	}
}

// The Rust side lists the whole IPv4-mapped space as a reserved rule. It must
// not become 0.0.0.0/0: that refused every IPv4 destination (no internet and
// no tree for a VM behind the gateway).
func TestMappedSpaceRuleDoesNotRefuseIPv4(t *testing.T) {
	f := mustParse(t, `{"version":1,"default_accept":true,"rules":[
		{"net":"::ffff:0.0.0.0/96","accept":false,"reason":"default:reserved"},
		{"net":"::ffff:10.0.0.0/104","accept":false,"reason":"default:lan"}]}`)
	if v := f.Decide(testNet, TCP, a("140.82.113.4"), 443); !v.Accept {
		t.Errorf("a public IPv4 destination: %+v, want accepted", v)
	}
	if v := f.Decide(testNet, TCP, a("10.9.9.9"), 22); v.Accept || v.Reason != "default:lan" {
		t.Errorf("a mapped /104 rule still names its IPv4 range: %+v", v)
	}
}

// The rules files Kiko Space writes for its presets: "internet" refuses the
// private ranges (the host's LAN address among them), "lan" lifts those
// refusals and turns block_host_addrs off, so the host's own LAN addresses
// are reachable like any other LAN machine, on every port.
const internetPreset = `{"version":1,"default_accept":true,"rules":[
	{"net":"172.16.0.6/32","ports":[5432],"accept":true,"reason":"preset:localhost"},
	{"net":"172.16.0.6/32","reason":"default:host-loopback"},
	{"net":"127.0.0.0/8","reason":"default:reserved"},
	{"net":"10.0.0.0/8","reason":"default:lan"},
	{"net":"192.168.0.0/16","reason":"default:lan"}]}`

const lanPreset = `{"version":1,"default_accept":true,"block_host_addrs":false,"rules":[
	{"net":"172.16.0.6/32","ports":[5432],"accept":true,"reason":"preset:localhost"},
	{"net":"172.16.0.6/32","reason":"default:host-loopback"},
	{"net":"127.0.0.0/8","reason":"default:reserved"}]}`

func TestLANPresetReachesTheHostsLANAddresses(t *testing.T) {
	// The host's addresses change (Wi-Fi switch): HostAddrs is asked for
	// every decision.
	addrs := []netip.Addr{a("192.168.1.20"), a("10.1.1.129"), a("fe80::1")}
	n := &Network{Subnet: testNet.Subnet, HostIP: testNet.HostIP,
		HostAddrs: func() []netip.Addr { return addrs }}
	lan, inet := mustParse(t, lanPreset), mustParse(t, internetPreset)
	for _, p := range []Proto{TCP, UDP} {
		for _, port := range []uint16{22, 80, 5900} {
			for _, ip := range []string{"192.168.1.20", "10.1.1.129"} {
				if v := lan.Decide(n, p, a(ip), port); !v.Accept || v.ToHostLoopback {
					t.Errorf("lan preset, %s %s:%d: %+v", p, ip, port, v)
				}
				if v := inet.Decide(n, p, a(ip), port); v.Accept {
					t.Errorf("internet preset, %s %s:%d reached the host", p, ip, port)
				}
			}
		}
	}
	// A new address after a network switch is judged at once.
	addrs = []netip.Addr{a("10.9.9.9")}
	if v := lan.Decide(n, TCP, a("10.9.9.9"), 22); !v.Accept {
		t.Errorf("new host address: %+v", v)
	}
	if v := inet.Decide(n, TCP, a("10.9.9.9"), 22); v.Accept {
		t.Errorf("internet preset, new host address: %+v", v)
	}
	// The loopback stays closed, and the host's address in the virtual
	// network opens on the listed ports only.
	for _, f := range []*File{lan, inet} {
		if v := f.Decide(n, TCP, a("127.0.0.1"), 22); v.Accept || v.Reason != ReasonLoopback {
			t.Errorf("loopback: %+v", v)
		}
		if v := f.Decide(n, TCP, a("172.16.0.6"), 22); v.Accept || v.Reason != ReasonHostLoopback {
			t.Errorf("host alias, unlisted port: %+v", v)
		}
		if v := f.Decide(n, TCP, a("172.16.0.6"), 5432); !v.Accept || !v.ToHostLoopback {
			t.Errorf("host alias, listed port: %+v", v)
		}
	}
	// A DNS answer naming the host's LAN address is kept under lan only.
	if strip, _ := lan.StripAnswer(n, a("10.9.9.9")); strip {
		t.Error("lan preset strips the host's LAN address from an answer")
	}
	if strip, _ := inet.StripAnswer(n, a("10.9.9.9")); !strip {
		t.Error("internet preset keeps the host's LAN address in an answer")
	}
}
