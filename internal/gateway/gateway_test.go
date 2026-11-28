package gateway

// End to end without a VM: a guest network stack (gVisor's netstack) on the
// other end of a QEMU-protocol connection opens connections through the
// gateway, as a guest kernel would; a test SOCKS5 server (sockstest) is
// the exit.

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks/sockstest"
)

const (
	guestIP  = "172.16.0.2"
	gwIP     = "172.16.0.1"
	hostIP   = "172.16.0.6"
	guestMAC = "5a:94:ef:e4:0c:ee"
	// A public address: nothing in these tests may reach it for real, the
	// test exit sends it to a listener on the loopback.
	publicIP = "93.184.216.34"
)

type harness struct {
	t     *testing.T
	gw    *Gateway
	guest *stack.Stack
	cfg   *config.Config
	// the exit; its Map refuses every destination until a test says
	// where they go
	exit *sockstest.Server
}

// newHarness is a gateway whose exit is a test SOCKS5 server with a user
// and password, as Kiko Space's sing-box has.
func newHarness(t *testing.T, edit func(*config.Config)) *harness {
	t.Helper()
	srv := sockstest.Start(t)
	srv.User, srv.Pass = "gw", "secret"
	srv.Map = func(string, netip.AddrPort) string { return "" }
	h := &harness{t: t, exit: srv}
	cfg := &config.Config{
		Subnet:     "172.16.0.0/29",
		GatewayIP:  gwIP,
		GatewayMAC: "5a:94:ef:e4:0c:dd",
		HostIP:     hostIP,
		Listen:     config.Listen{Qemu: "unix://unused"},
		Exit:       "socks5://gw:secret@" + srv.Addr,
	}
	if edit != nil {
		edit(cfg)
	}
	if err := cfg.Check(); err != nil {
		t.Fatal(err)
	}
	cfg.TCPConnectTimeoutSecs = 3
	gw, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.gw, h.cfg = gw, cfg

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	gwSide, guestSide := net.Pipe()
	go func() { _ = gw.AcceptQemu(ctx, gwSide) }()
	h.guest = guestStack(t, ctx, guestSide)
	return h
}

// to sends every destination of the exit to addr.
func to(addr string) func(string, netip.AddrPort) string {
	return func(string, netip.AddrPort) string { return addr }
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

func udpRoundTrip(t *testing.T, c net.Conn) error {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("hi")); err != nil {
		return err
	}
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if err == nil && string(buf[:n]) != "hi" {
		t.Fatalf("udp echo: %q", buf[:n])
	}
	return err
}

func itoa(p uint16) string { return strconv.Itoa(int(p)) }

// guestStack is a guest at 172.16.0.2/29 behind the gateway, speaking
// QEMU's stream protocol (a 32-bit length, then an Ethernet frame).
func guestStack(t *testing.T, ctx context.Context, conn net.Conn) *stack.Stack {
	mac, _ := net.ParseMAC(guestMAC)
	ch := channel.New(256, 1500, tcpip.LinkAddress(mac))
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := s.CreateNIC(1, ethernet.New(ch)); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(netip.MustParseAddr(guestIP).As4()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv4EmptySubnet,
		Gateway:     tcpip.AddrFrom4(netip.MustParseAddr(gwIP).As4()),
		NIC:         1,
	}})
	go func() {
		for {
			pkt := ch.ReadContext(ctx)
			if pkt == nil {
				return
			}
			frame := pkt.ToView().AsSlice()
			var n [4]byte
			binary.BigEndian.PutUint32(n[:], uint32(len(frame)))
			_, err := conn.Write(append(n[:], frame...))
			pkt.DecRef()
			if err != nil {
				return
			}
		}
	}()
	go func() {
		r := bufio.NewReader(conn)
		for {
			var n [4]byte
			if _, err := io.ReadFull(r, n[:]); err != nil {
				return
			}
			frame := make([]byte, binary.BigEndian.Uint32(n[:]))
			if _, err := io.ReadFull(r, frame); err != nil {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
			ch.InjectInbound(0, pkt)
			pkt.DecRef()
		}
	}()
	t.Cleanup(func() { conn.Close(); s.Close() })
	return s
}

func (h *harness) dialTCP(dst string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, h.guest, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(netip.MustParseAddr(dst).As4()),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func (h *harness) dialUDP(dst string, port uint16) *gonet.UDPConn {
	c, err := gonet.DialUDP(h.guest, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(netip.MustParseAddr(dst).As4()),
		Port: port,
	}, ipv4.ProtocolNumber)
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

// echo listens on addr and echoes each line.
func echo(t *testing.T, addr string) uint16 {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func roundTrip(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "ping\n" {
		t.Fatalf("echo: %q %v", line, err)
	}
}

func refused(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("connected")
	}
	if !strings.Contains(err.Error(), "refused") {
		t.Fatalf("not refused (a reset): %v", err)
	}
}

func TestTheFloorRefuses(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	h := newHarness(t, nil)
	h.exit.Map = to("127.0.0.1:" + itoa(port))
	for _, dst := range []string{hostIP, "169.254.169.254", "172.16.0.3", gwIP} {
		_, err := h.dialTCP(dst, port)
		refused(t, err)
	}
	if seen := h.exit.Seen(); len(seen) != 0 {
		t.Fatalf("the exit was asked for %v", seen)
	}
}

func TestTheHostPortsReachTheHostLoopback(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	other := echo(t, "127.0.0.1:0")
	uaddr, uport := udpEcho(t)
	_ = uaddr
	h := newHarness(t, func(c *config.Config) { c.HostPorts = []uint16{port, uport} })
	c, err := h.dialTCP(hostIP, port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c)
	_, err = h.dialTCP(hostIP, other)
	refused(t, err)
	u := h.dialUDP(hostIP, uport)
	defer u.Close()
	if err := udpRoundTrip(t, u); err != nil {
		t.Fatalf("udp to a host port: %v", err)
	}
	if seen := h.exit.Seen(); len(seen) != 0 {
		t.Fatalf("the host went to the exit: %v", seen)
	}
}

func TestTheHostsOwnAddress(t *testing.T) {
	var lan netip.Addr
	for _, a := range hostAddrs()() {
		if a.Is4() && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
			lan = a
			break
		}
	}
	if !lan.IsValid() {
		t.Skip("no IPv4 interface address on this host")
	}
	port := echo(t, net.JoinHostPort(lan.String(), "0"))
	h := newHarness(t, nil)
	h.exit.Map = func(_ string, dst netip.AddrPort) string { return dst.String() }
	_, err := h.dialTCP(lan.String(), port)
	refused(t, err)
	if seen := h.exit.Seen(); len(seen) != 0 {
		t.Fatalf("the exit was asked for %v", seen)
	}

	off := false
	h = newHarness(t, func(c *config.Config) { c.BlockHostAddrs = &off })
	h.exit.Map = func(_ string, dst netip.AddrPort) string { return dst.String() }
	c, err := h.dialTCP(lan.String(), port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c)
	if seen := h.exit.Seen(); !slices.Equal(seen, []string{"tcp " + lan.String() + ":" + itoa(port)}) {
		t.Fatalf("the exit saw %v", seen)
	}
}

// Public and local addresses alike go to the exit, which decides.
func TestEverythingElseGoesToTheExit(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	uaddr, _ := udpEcho(t)
	h := newHarness(t, nil)
	h.exit.Map = func(proto string, _ netip.AddrPort) string {
		if proto == "udp" {
			return uaddr
		}
		return "127.0.0.1:" + itoa(port)
	}
	for _, dst := range []string{publicIP, "10.1.2.3", "192.168.1.1", "100.64.0.1"} {
		c, err := h.dialTCP(dst, 443)
		if err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		roundTrip(t, c)
		c.Close()
	}
	u := h.dialUDP(publicIP, 443)
	defer u.Close()
	if err := udpRoundTrip(t, u); err != nil {
		t.Fatalf("udp through the exit: %v", err)
	}
	want := []string{"tcp " + publicIP + ":443", "tcp 10.1.2.3:443", "tcp 192.168.1.1:443", "tcp 100.64.0.1:443", "udp " + publicIP + ":443"}
	if seen := h.exit.Seen(); !slices.Equal(seen, want) {
		t.Fatalf("the exit saw %v, want %v", seen, want)
	}
}

// An exit that does not answer: no connection, and nothing from the host.
func TestNoExitNoConnection(t *testing.T) {
	h := newHarness(t, nil)
	h.exit.Close()
	_, err := h.dialTCP(publicIP, 443)
	refused(t, err)
}

// dnsServer answers DNS over TCP on the loopback: A records from answers,
// NXDOMAIN for other names; it counts its connections.
func dnsServer(t *testing.T, answers map[string][]string, conns *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: &countingListener{Listener: ln, n: conns}, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		ips, ok := answers[req.Question[0].Name]
		if !ok {
			m.Rcode = dns.RcodeNameError
		}
		for _, ip := range ips {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)})
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

type countingListener struct {
	net.Listener
	n *atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil && l.n != nil {
		l.n.Add(1)
	}
	return c, err
}

// ask asks the gateway's resolver at ip (UDP, or TCP).
func (h *harness) ask(ip, name string, qtype uint16, overTCP bool) *dns.Msg {
	h.t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	var c net.Conn
	if overTCP {
		var err error
		if c, err = h.dialTCP(ip, 53); err != nil {
			h.t.Fatal(err)
		}
	} else {
		c = h.dialUDP(ip, 53)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	dc := &dns.Conn{Conn: c}
	if err := dc.WriteMsg(q); err != nil {
		h.t.Fatal(err)
	}
	m, err := dc.ReadMsg()
	if err != nil {
		h.t.Fatal(err)
	}
	return m
}

func TestDNSGoesToTheExit(t *testing.T) {
	var conns atomic.Int32
	srv := dnsServer(t, map[string][]string{
		"example.com.":    {publicIP},
		"rebind.example.": {"127.0.0.1", hostIP, "169.254.169.254", "10.0.0.7", publicIP},
	}, &conns)
	h := newHarness(t, nil)
	h.exit.Map = func(proto string, dst netip.AddrPort) string {
		if proto == "tcp" && dst.String() == gwIP+":53" {
			return srv
		}
		return ""
	}
	for _, overTCP := range []bool{false, true} {
		m := h.ask(gwIP, "example.com.", dns.TypeA, overTCP)
		if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != publicIP {
			t.Fatalf("example.com (tcp %v): %v", overTCP, m)
		}
	}
	// what the floor refuses is removed; a local address is the exit's
	// to judge
	m := h.ask(gwIP, "rebind.example.", dns.TypeA, false)
	var got []string
	for _, rr := range m.Answer {
		got = append(got, rr.(*dns.A).A.String())
	}
	if !slices.Equal(got, []string{"10.0.0.7", publicIP}) {
		t.Fatalf("rebind answers: %v", got)
	}
	if m := h.ask(gwIP, "missing.example.", dns.TypeA, false); m.Rcode != dns.RcodeNameError {
		t.Fatalf("missing name: %v", m)
	}
	// one kept connection for every question
	if n := conns.Load(); n != 1 {
		t.Fatalf("%d connections to the exit's DNS", n)
	}
	asked := len(h.exit.Seen())
	// answered here, the exit not asked
	if m := h.ask(gwIP, "host.", dns.TypeA, false); len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != hostIP {
		t.Fatalf("host: %v", m)
	}
	if m := h.ask(gwIP, "metadata.google.internal.", dns.TypeA, false); m.Rcode != dns.RcodeNameError {
		t.Fatalf("metadata name: %v", m)
	}
	if m := h.ask(gwIP, "1.0.0.127.in-addr.arpa.", dns.TypePTR, false); m.Rcode != dns.RcodeNameError {
		t.Fatalf("reverse lookup of a refused address: %v", m)
	}
	if n := len(h.exit.Seen()); n != asked {
		t.Fatalf("the exit was asked: %v", h.exit.Seen())
	}
	for _, s := range h.exit.Seen() {
		if s != "tcp "+gwIP+":53" {
			t.Fatalf("the exit saw %s", s)
		}
	}
}

func TestNoExitNoDNS(t *testing.T) {
	h := newHarness(t, nil)
	h.exit.Close()
	if m := h.ask(gwIP, "example.com.", dns.TypeA, false); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("without the exit: %v", m)
	}
}

// QEMU's user-network layout: the host's address is the gateway's own; DNS
// still answers there, and the host opens on the host ports only.
func TestTheGatewayAddressCanStandForTheHost(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	other := echo(t, "127.0.0.1:0")
	srv := dnsServer(t, map[string][]string{"example.com.": {publicIP}}, nil)
	h := newHarness(t, func(c *config.Config) {
		c.HostIP = gwIP
		c.DNSIPs = []string{"172.16.0.3"}
		c.HostPorts = []uint16{port}
	})
	h.exit.Map = to(srv)
	c, err := h.dialTCP(gwIP, port)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()
	_, err = h.dialTCP(gwIP, other)
	refused(t, err)
	for _, ip := range []string{gwIP, "172.16.0.3"} {
		if m := h.ask(ip, "example.com.", dns.TypeA, false); len(m.Answer) != 1 {
			t.Fatalf("dns on %s: %v", ip, m)
		}
	}
}

func (h *harness) reconfigure(edit func(*config.Config)) bool {
	h.t.Helper()
	c := *h.cfg
	c.HostPorts = slices.Clone(c.HostPorts)
	edit(&c)
	changed, err := h.gw.Reconfigure(&c)
	if err != nil {
		h.t.Fatal(err)
	}
	return changed
}

func closed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection is still open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the connection was not closed")
	}
}

// The exit is changed under a running gateway: new connections and
// questions go the new way, and the open ones made through the old exit
// are closed; those to the host's loopback stay.
func TestTheExitIsChangedWhileRunning(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	h := newHarness(t, func(c *config.Config) { c.HostPorts = []uint16{port} })
	h.exit.Map = to("127.0.0.1:" + itoa(port))
	b := sockstest.Start(t)
	b.Map = to("127.0.0.1:" + itoa(port))

	old, err := h.dialTCP(publicIP, 443)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	roundTrip(t, old)
	host, err := h.dialTCP(hostIP, port)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	mark := h.gw.probe("mark")
	if mark != "ok "+Mark(h.cfg) {
		t.Fatalf("the mark: %s", mark)
	}

	if h.reconfigure(func(*config.Config) {}) {
		t.Fatal("the same configuration counted as a change")
	}
	if !h.reconfigure(func(c *config.Config) { c.Exit = "socks5://" + b.Addr }) {
		t.Fatal("another exit did not count as a change")
	}
	if got := h.gw.probe("mark"); got == mark {
		t.Fatalf("the mark stayed %s", got)
	}
	closed(t, old)
	roundTrip(t, host)
	c, err := h.dialTCP(publicIP, 443)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()
	if len(h.exit.Seen()) != 1 || len(b.Seen()) != 1 {
		t.Fatalf("the exits saw %v and %v", h.exit.Seen(), b.Seen())
	}
	if _, err := h.gw.Reconfigure(&config.Config{Exit: "http://127.0.0.1:1"}); err == nil {
		t.Fatal("an exit that is none was taken")
	}
	if _, err := h.gw.Reconfigure(&config.Config{}); err == nil {
		t.Fatal("no exit was taken")
	}
}

// The host ports are changed under a running gateway: a connection to a
// port no longer open is closed, a new port opens.
func TestTheHostPortsAreChangedWhileRunning(t *testing.T) {
	a := echo(t, "127.0.0.1:0")
	b := echo(t, "127.0.0.1:0")
	h := newHarness(t, func(c *config.Config) { c.HostPorts = []uint16{a} })
	ca, err := h.dialTCP(hostIP, a)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	roundTrip(t, ca)
	_, err = h.dialTCP(hostIP, b)
	refused(t, err)
	if !h.reconfigure(func(c *config.Config) { c.HostPorts = []uint16{b} }) {
		t.Fatal("other host ports did not count as a change")
	}
	closed(t, ca)
	cb, err := h.dialTCP(hostIP, b)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, cb)
	cb.Close()
	_, err = h.dialTCP(hostIP, a)
	refused(t, err)
}

// A connection decided with an exit that was replaced before it was
// registered is closed, not carried the old way.
func TestAConnectionOfTheOldExitIsStale(t *testing.T) {
	h := newHarness(t, nil)
	e := h.gw.exit()
	if h.gw.staleExit(e) {
		t.Fatal("the exit in force is stale")
	}
	h.reconfigure(func(c *config.Config) { c.Exit = "socks5://127.0.0.1:1" })
	if !h.gw.staleExit(e) {
		t.Fatal("the old exit is not stale")
	}
}

func TestTheLimiter(t *testing.T) {
	l := newLimiter(10*time.Second, 2)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	if !l.allow("a") || l.allow("a") || !l.allow("b") {
		t.Fatal("once per interval per key")
	}
	if l.allow("c") {
		t.Fatal("a full limiter lets a scan through")
	}
	now = now.Add(11 * time.Second)
	if !l.allow("a") || !l.allow("d") {
		t.Fatal("after the interval")
	}
}

// A published port: the host dials its loopback, the gateway carries the
// connection to the guest (host-initiated, so the floor does not apply).
func TestForwardsReachTheGuest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hostPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	h := newHarness(t, func(c *config.Config) {
		c.Forwards = []config.Forward{{Host: "127.0.0.1:" + strconv.Itoa(hostPort), Guest: guestIP + ":8080"}}
		c.StaticLeases = map[string]string{guestIP: guestMAC}
	})
	t.Cleanup(func() { h.gw.Close() })
	gl, err := gonet.ListenTCP(h.guest, tcpip.FullAddress{NIC: 1, Port: 8080}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer gl.Close()
	go func() {
		for {
			c, err := gl.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	if got := h.gw.probe("probe " + guestIP + ":8080"); got != "ok" {
		t.Fatalf("probe of a listening guest port: %s", got)
	}
	if got := h.gw.probe("probe " + guestIP + ":8081"); !strings.HasPrefix(got, "no ") {
		t.Fatalf("probe of a closed guest port: %s", got)
	}
	// The guest has talked to the gateway: its leased address is in use.
	if got := h.gw.probe("lease " + guestMAC); got != "ok "+guestIP {
		t.Fatalf("lease: %s", got)
	}
	if got := h.gw.probe("lease 02:00:00:00:00:01"); !strings.HasPrefix(got, "no ") {
		t.Fatalf("lease of an unknown MAC: %s", got)
	}
	if got := h.gw.probe("probe 1.1.1.1:443"); !strings.HasPrefix(got, "no ") {
		t.Fatalf("probe outside the virtual network: %s", got)
	}
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(hostPort), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c)
}
