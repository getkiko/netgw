package gateway

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks/sockstest"
)

func (h *harness) reconfigure(exit string, upstream ...string) bool {
	h.t.Helper()
	changed, err := h.gw.Reconfigure(&config.Config{Exit: exit, DNSUpstream: upstream})
	if err != nil {
		h.t.Fatal(err)
	}
	return changed
}

// The exit is changed under a running gateway: new connections go the new
// way, and the open ones that went the old way are closed.
func TestTheExitIsChangedWhileRunning(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	to := func(string, netip.AddrPort) string { return "127.0.0.1:" + itoa(port) }
	a, b := sockstest.Start(t), sockstest.Start(t)
	a.Map, b.Map = to, to
	h := withExit(t, allowAll, a, nil)

	old, err := h.dialTCP(publicIP, 443)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	roundTrip(t, old)
	mark := h.gw.probe("upstream")

	if h.reconfigure("socks5://" + a.Addr) {
		t.Fatal("the same exit counted as a change")
	}
	if !h.reconfigure("socks5://" + b.Addr) {
		t.Fatal("another exit did not count as a change")
	}
	if got := h.gw.probe("upstream"); got == mark || got != "ok "+UpstreamMark("socks5://"+b.Addr, nil) {
		t.Fatalf("the mark: %s (was %s)", got, mark)
	}
	// the connection made through the first proxy is closed
	_ = old.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := old.Read(make([]byte, 1)); err == nil {
		t.Fatal("the old connection is still open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the old connection was not closed")
	}
	c, err := h.dialTCP(publicIP, 443)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()
	if len(a.Seen()) != 1 || len(b.Seen()) != 1 {
		t.Fatalf("the proxies saw %v and %v", a.Seen(), b.Seen())
	}

	// and taken away: from the host (the public address is not there)
	if !h.reconfigure("") || h.gw.Exit() != "" {
		t.Fatal("the exit stayed")
	}
	if c, err := h.dialTCP(publicIP, 443); err == nil {
		c.Close()
	}
	if len(a.Seen()) != 1 || len(b.Seen()) != 1 {
		t.Fatalf("a proxy was asked without an exit: %v and %v", a.Seen(), b.Seen())
	}
	if _, err := h.gw.Reconfigure(&config.Config{Exit: "http://127.0.0.1:1"}); err == nil {
		t.Fatal("an exit that is none was taken")
	}
}

// So are the upstream resolvers.
func TestTheResolversAreChangedWhileRunning(t *testing.T) {
	one := startSecure(t, answerFor("site.example.", "93.184.216.40"))
	two := dnsServer(t, "site.example.", "93.184.216.41")
	srv := sockstest.Start(t)
	srv.Map = func(string, netip.AddrPort) string { return two }
	h := newHarnessWith(t, allowAll, func(c *config.Config) { c.DNSUpstream = []string{"tls://" + one.tls} })
	h.gw.dns.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		t.Errorf("the host's resolver was asked for %s", host)
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	answer := func() string {
		t.Helper()
		m := h.ask("site.example.", dns.TypeA)
		if len(m.Answer) != 1 {
			t.Fatalf("answer: %v", m)
		}
		return m.Answer[0].(*dns.A).A.String()
	}
	if got := answer(); got != "93.184.216.40" {
		t.Fatalf("over TLS: %s", got)
	}
	// plain DNS through a proxy
	if !h.reconfigure("socks5://"+srv.Addr, "9.9.9.9:53") {
		t.Fatal("no change")
	}
	if got := answer(); got != "93.184.216.41" {
		t.Fatalf("through the exit: %s", got)
	}
	if seen := srv.Seen(); len(seen) != 1 || seen[0] != "udp 9.9.9.9:53" {
		t.Fatalf("the proxy saw %v", seen)
	}
	// and back, without the proxy
	if !h.reconfigure("", "tls://"+one.tls) {
		t.Fatal("no change")
	}
	if got := answer(); got != "93.184.216.40" {
		t.Fatalf("over TLS again: %s", got)
	}
	if len(srv.Seen()) != 1 {
		t.Fatalf("the proxy saw %v", srv.Seen())
	}
	if _, err := h.gw.Reconfigure(&config.Config{DNSUpstream: []string{"quic://x"}}); err == nil {
		t.Fatal("a resolver that is none was taken")
	}
}

// A question over TLS still being asked when its set of resolvers is
// closed does not keep its connection: there is no one left to close it.
func TestAClosedSetKeepsNoConnection(t *testing.T) {
	one := startSecure(t, answerFor("site.example.", "93.184.216.40"))
	h := newHarnessWith(t, allowAll, func(c *config.Config) { c.DNSUpstream = []string{"tls://" + one.tls} })
	set := h.gw.dns.up.Load()
	u := set.secure[0]
	q := new(dns.Msg)
	q.SetQuestion("site.example.", dns.TypeA)
	if _, err := h.gw.dns.exchangeTLS(set, q, u); err != nil {
		t.Fatal(err)
	}
	if len(u.pool) != 1 {
		t.Fatalf("%d connections kept, want 1", len(u.pool))
	}
	set.close()
	if len(u.pool) != 0 {
		t.Fatalf("%d connections kept after close", len(u.pool))
	}
	// as a question that was under way when the set was closed
	if _, err := h.gw.dns.exchangeTLS(set, q, u); err != nil {
		t.Fatal(err)
	}
	if len(u.pool) != 0 {
		t.Fatalf("a closed set kept %d connections", len(u.pool))
	}
}

// A connection made the old way and known only after the exit changed is
// found stale; one made the way in force is not, and a change of the
// resolvers alone leaves the exit as it is.
func TestAConnectionOfTheOldExitIsStale(t *testing.T) {
	a, b := sockstest.Start(t), sockstest.Start(t)
	h := withExit(t, allowAll, a, nil)
	public, private := netip.MustParseAddr(publicIP), netip.MustParseAddr("192.168.1.10")
	was := h.gw.exit()
	if h.gw.staleExit(was, public) {
		t.Fatal("a connection of the exit in force is stale")
	}
	h.reconfigure("socks5://"+a.Addr, "9.9.9.9:53")
	if h.gw.exit() != was || h.gw.staleExit(was, public) {
		t.Fatal("a change of the resolvers alone changed the exit")
	}
	h.reconfigure("socks5://" + b.Addr)
	if !h.gw.staleExit(was, public) {
		t.Fatal("a connection of the old exit is not stale")
	}
	if h.gw.staleExit(was, private) {
		t.Fatal("a connection to the local network is stale")
	}
	if _, err := h.gw.dialExitOf(context.Background(), was, netip.AddrPortFrom(public, 443)); err == nil {
		t.Fatal("dialled through the old exit")
	}
	h.reconfigure("")
	if h.gw.staleExit(nil, public) {
		t.Fatal("without an exit, a connection from the host is stale")
	}
}
