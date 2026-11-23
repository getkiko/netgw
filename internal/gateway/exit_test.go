package gateway

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/events"
	"github.com/trycua/cua/libs/cua/netgw/internal/policy"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks/sockstest"
)

// A public address: nothing in these tests may reach it for real, the
// test proxy sends it to a listener on the loopback.
const publicIP = "93.184.216.34"

const allowAll = `{"version":1,"default_accept":true,"rules":[]}`

func withExit(t *testing.T, rules string, srv *sockstest.Server, edit func(*config.Config)) *harness {
	t.Helper()
	return newHarnessWith(t, rules, func(c *config.Config) {
		c.Exit = "socks5://" + srv.Addr
		if edit != nil {
			edit(c)
		}
	})
}

func udpEcho(t *testing.T) (string, uint16) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String(), uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestTCPLeavesThroughTheExit(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	srv := sockstest.Start(t)
	srv.Map = func(string, netip.AddrPort) string { return "127.0.0.1:" + itoa(port) }
	h := withExit(t, allowAll, srv, nil)

	c, err := h.dialTCP(publicIP, 443)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c)
	if seen := srv.Seen(); !slices.Equal(seen, []string{"tcp " + publicIP + ":443"}) {
		t.Fatalf("the proxy saw %v", seen)
	}
}

func TestUDPLeavesThroughTheExit(t *testing.T) {
	to, _ := udpEcho(t)
	srv := sockstest.Start(t)
	srv.Map = func(string, netip.AddrPort) string { return to }
	h := withExit(t, allowAll, srv, nil)

	c := h.dialUDP(publicIP, 443)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	for _, msg := range []string{"one", "two"} {
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("udp echo: %q %v", buf[:n], err)
		}
	}
	// One flow, one association.
	if seen := srv.Seen(); !slices.Equal(seen, []string{"udp " + publicIP + ":443"}) {
		t.Fatalf("the proxy saw %v", seen)
	}
}

// The rules come first: what they refuse is never asked of the proxy.
func TestTheRulesComeBeforeTheExit(t *testing.T) {
	srv := sockstest.Start(t)
	h := withExit(t, `{"version":1,"default_accept":true,"rules":[
		{"net":"`+publicIP+`","accept":false,"reason":"user:deny"}]}`, srv, nil)
	_, err := h.dialTCP(publicIP, 443)
	refused(t, err)
	h.waitEvent(events.Blocked, "user:deny", publicIP+":443")
	u := h.dialUDP(publicIP, 443)
	defer u.Close()
	_, _ = u.Write([]byte("hi"))
	time.Sleep(200 * time.Millisecond)
	if seen := srv.Seen(); len(seen) != 0 {
		t.Fatalf("the proxy saw %v", seen)
	}
}

// The host address keeps its own path: the host's loopback, not the proxy.
func TestTheHostAddressDoesNotUseTheExit(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	srv := sockstest.Start(t)
	srv.Map = func(string, netip.AddrPort) string { return "" }
	h := withExit(t, `{"version":1,"default_accept":true,"rules":[
		{"net":"`+hostIP+`","ports":[`+itoa(port)+`],"accept":true}]}`, srv, nil)
	c, err := h.dialTCP(hostIP, port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c)
	if seen := srv.Seen(); len(seen) != 0 {
		t.Fatalf("the proxy saw %v", seen)
	}
}

func TestWhatIsLocal(t *testing.T) {
	srv := sockstest.Start(t)
	h := withExit(t, allowAll, srv, nil)
	h.gw.network.HostAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.9")} }
	for addr, local := range map[string]bool{
		"10.1.2.3":        true,
		"192.168.1.20":    true,
		"172.20.0.1":      true,
		"169.254.10.10":   true,
		"100.100.100.1":   true,
		"203.0.113.9":     true, // the host's own
		"172.16.0.2":      true, // the virtual network
		"224.0.0.251":     true,
		publicIP:          false,
		"1.1.1.1":         false,
		"172.32.0.1":      false,
		"100.128.0.1":     false,
		"2606:4700::1":    false,
		"fd00::1":         true,
		"fe80::1":         true,
		"::ffff:10.0.0.1": true,
	} {
		a := netip.MustParseAddr(addr)
		if got := !h.gw.viaExit(policy.Verdict{Accept: true}, a); got != local {
			t.Errorf("%s: local = %v", addr, got)
		}
	}
	if h.gw.viaExit(policy.Verdict{Accept: true, ToHostLoopback: true}, netip.MustParseAddr(publicIP)) {
		t.Error("the host's loopback through the exit")
	}
}

// Without the proxy there is no way out: nothing is dialled from the host.
func TestNoExitNoConnection(t *testing.T) {
	// The listener a direct connection would reach, were one made: the
	// gateway is told that the public address is this one.
	srv := sockstest.Start(t)
	h := withExit(t, allowAll, srv, nil)
	srv.Close()

	start := time.Now()
	_, err := h.dialTCP(publicIP, 443)
	refused(t, err)
	if time.Since(start) > 2*time.Second {
		t.Fatalf("refused after %s", time.Since(start))
	}
	h.waitEvent(events.ExitFailed, ReasonExit, publicIP+":443")

	u := h.dialUDP(publicIP, 53)
	defer u.Close()
	_ = u.SetDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = u.Write([]byte("hi"))
	if _, err := u.Read(make([]byte, 16)); err == nil {
		t.Fatal("a UDP answer without the exit")
	}
	h.waitEvent(events.ExitFailed, ReasonExit, publicIP+":53")
}

// A destination the proxy cannot reach is that connection's failure, not
// the exit's.
func TestTheProxysRefusalIsNotAnExitFailure(t *testing.T) {
	srv := sockstest.Start(t)
	srv.Map = func(string, netip.AddrPort) string { return "" }
	h := withExit(t, allowAll, srv, nil)
	_, err := h.dialTCP(publicIP, 443)
	refused(t, err)
	time.Sleep(100 * time.Millisecond)
	if s := h.events.String(); strings.Contains(s, events.ExitFailed) {
		t.Fatalf("events: %s", s)
	}
}

// dnsServer answers A questions for name with addr, over UDP and TCP on
// one loopback port.
func dnsServer(t *testing.T, name, addr string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		switch {
		case q.Name != name:
			m.Rcode = dns.RcodeNameError
		case q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   net.ParseIP(addr),
			})
		}
		_ = w.WriteMsg(m)
	})
	u := &dns.Server{PacketConn: pc, Handler: h}
	s := &dns.Server{Listener: ln, Handler: h}
	go func() { _ = u.ActivateAndServe() }()
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = u.Shutdown(); _ = s.Shutdown() })
	return pc.LocalAddr().String()
}

func (h *harness) ask(name string, qtype uint16) *dns.Msg {
	h.t.Helper()
	c := h.dialUDP(gwIP, 53)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	wire, _ := q.Pack()
	if _, err := c.Write(wire); err != nil {
		h.t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		h.t.Fatal(err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(buf[:n]); err != nil {
		h.t.Fatal(err)
	}
	return m
}

func TestDNSLeavesThroughTheExit(t *testing.T) {
	for _, noUDP := range []bool{false, true} {
		name := "udp"
		if noUDP {
			name = "tcp when the proxy has no udp"
		}
		t.Run(name, func(t *testing.T) {
			upstream := dnsServer(t, "site.example.", "93.184.216.40")
			srv := sockstest.Start(t)
			srv.NoUDP = noUDP
			srv.Map = func(string, netip.AddrPort) string { return upstream }
			h := withExit(t, allowAll, srv, func(c *config.Config) {
				c.DNSUpstream = []string{"9.9.9.9:53"}
			})
			// The host's resolver is not asked.
			h.gw.dns.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
				t.Errorf("the host's resolver was asked for %s", host)
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			m := h.ask("site.example.", dns.TypeA)
			if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "93.184.216.40" {
				t.Fatalf("answer: %v", m)
			}
			if m := h.ask("missing.example.", dns.TypeA); m.Rcode != dns.RcodeNameError {
				t.Fatalf("missing name: %v", m)
			}
			want := "udp 9.9.9.9:53"
			if noUDP {
				want = "tcp 9.9.9.9:53"
			}
			if seen := srv.Seen(); len(seen) != 2 || seen[0] != want || seen[1] != want {
				t.Fatalf("the proxy saw %v", seen)
			}
		})
	}
}

// The answers that come back through the exit are filtered like any other.
func TestDNSThroughTheExitIsFiltered(t *testing.T) {
	upstream := dnsServer(t, "rebind.example.", "10.0.0.7")
	srv := sockstest.Start(t)
	srv.Map = func(string, netip.AddrPort) string { return upstream }
	h := withExit(t, `{"version":1,"default_accept":true,"rules":[
		{"net":"10.0.0.0/8","accept":false,"reason":"default:lan"}]}`, srv, nil)
	if m := h.ask("rebind.example.", dns.TypeA); len(m.Answer) != 0 {
		t.Fatalf("answer kept: %v", m)
	}
	h.waitEvent(events.DNSStripped, "default:lan", "10.0.0.7")
	// No upstream named: the public resolvers, not the host's.
	if seen := srv.Seen(); len(seen) == 0 || seen[0] != "udp 1.1.1.1:53" {
		t.Fatalf("the proxy saw %v", seen)
	}
}

func TestNoExitNoDNS(t *testing.T) {
	srv := sockstest.Start(t)
	h := withExit(t, allowAll, srv, nil)
	srv.Close()
	h.gw.dns.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		t.Errorf("the host's resolver was asked for %s", host)
		return nil, nil
	}
	if m := h.ask("site.example.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answer without the exit: %v", m)
	}
}

// A proxy that takes UDP ASSOCIATE and relays nothing: the first question
// waits for UDP, the next ones go straight to TCP.
func TestDNSSkipsUDPThatGotNoAnswer(t *testing.T) {
	upstream := dnsServer(t, "site.example.", "93.184.216.40")
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	srv := sockstest.Start(t)
	srv.Map = func(proto string, _ netip.AddrPort) string {
		if proto == "udp" {
			return silent.LocalAddr().String()
		}
		return upstream
	}
	h := withExit(t, allowAll, srv, func(c *config.Config) {
		c.DNSUpstream = []string{"9.9.9.9:53"}
	})
	h.gw.dns.client.Timeout = 300 * time.Millisecond
	for range 2 {
		m := h.ask("site.example.", dns.TypeA)
		if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "93.184.216.40" {
			t.Fatalf("answer: %v", m)
		}
	}
	want := []string{"udp 9.9.9.9:53", "tcp 9.9.9.9:53", "tcp 9.9.9.9:53"}
	if seen := srv.Seen(); !slices.Equal(seen, want) {
		t.Fatalf("the proxy saw %v, want %v", seen, want)
	}
}
