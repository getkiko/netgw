package gateway

// End to end without a VM: a guest network stack (gVisor's netstack) on the
// other end of a stream connection (QEMU's framing) opens connections through the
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
	"testing"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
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
		Listen:     config.Listen{Vfkit: "unixgram://unused"},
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
	// (QEMU's framing: a stream the test can pipe)
	go func() { _ = gw.sw.Accept(ctx, gwSide, types.QemuProtocol) }()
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
	// (not one in the test's own virtual network: a host that is itself a
	// VM behind such a gateway has 172.16.0.2, the test guest's own)
	subnet := netip.MustParsePrefix("172.16.0.0/29")
	var lan netip.Addr
	for _, a := range hostAddrs()() {
		if a.Is4() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !subnet.Contains(a) {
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

// The guest's DNS to the gateway's address goes to the exit as it came, by
// UDP ASSOCIATE and CONNECT to 172.16.0.1:53, for it to answer: the
// gateway answers none itself. Its other ports stay refused.
func TestTheGuestsDNSGoesToTheExit(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	uaddr, _ := udpEcho(t)
	h := newHarness(t, nil)
	h.exit.Map = func(proto string, _ netip.AddrPort) string {
		if proto == "udp" {
			return uaddr
		}
		return "127.0.0.1:" + itoa(port)
	}
	u := h.dialUDP(gwIP, 53)
	defer u.Close()
	if err := udpRoundTrip(t, u); err != nil {
		t.Fatalf("udp to the gateway's DNS: %v", err)
	}
	c, err := h.dialTCP(gwIP, 53)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()
	want := []string{"udp " + gwIP + ":53", "tcp " + gwIP + ":53"}
	if seen := h.exit.Seen(); !slices.Equal(seen, want) {
		t.Fatalf("the exit saw %v, want %v", seen, want)
	}
	_, err = h.dialTCP(gwIP, 80)
	refused(t, err)
	if seen := h.exit.Seen(); len(seen) != 2 {
		t.Fatalf("the exit saw %v", seen)
	}
}

// Without the exit, a question to the gateway's DNS (even a malformed one)
// gets no answer: the gateway answers nothing itself.
func TestNoExitNoDNS(t *testing.T) {
	h := newHarness(t, nil)
	h.exit.Close()
	u := h.dialUDP(gwIP, 53)
	defer u.Close()
	_ = u.SetDeadline(time.Now().Add(time.Second))
	if _, err := u.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	if n, err := u.Read(buf); err == nil {
		t.Fatalf("answered: % x", buf[:n])
	}
}

// A UDP flow to the gateway's DNS ends after a short idle time; another
// flow keeps the usual one.
func TestTheDNSFlowEndsSoon(t *testing.T) {
	was := DNSIdleTimeout
	DNSIdleTimeout = 200 * time.Millisecond
	t.Cleanup(func() { DNSIdleTimeout = was })
	uaddr, _ := udpEcho(t)
	h := newHarness(t, nil)
	h.exit.Map = to(uaddr)
	dns := h.dialUDP(gwIP, 53)
	defer dns.Close()
	other := h.dialUDP(publicIP, 443)
	defer other.Close()
	for _, u := range []net.Conn{dns, other} {
		if err := udpRoundTrip(t, u); err != nil {
			t.Fatal(err)
		}
	}
	if n := h.gw.Open(); n != 2 {
		t.Fatalf("%d flows open", n)
	}
	for end := time.Now().Add(3 * time.Second); h.gw.Open() != 1 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	if n := h.gw.Open(); n != 1 {
		t.Fatalf("%d flows open after the DNS flow's idle time", n)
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
