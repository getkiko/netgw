package gateway

// End to end without a VM: a guest network stack (gVisor's netstack) on the
// other end of a stream connection (QEMU's framing) sends its packets
// through the gateway, as a guest kernel would; a fake packet inbound
// (fakekiko, which echoes every TCP connection and UDP datagram) is the
// exit.

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/getkiko/netgw/internal/config"
	"github.com/getkiko/netgw/internal/fakekiko"
	"github.com/getkiko/netgw/internal/fakevm"
)

const (
	guestIP  = "172.16.0.2"
	gwIP     = "172.16.0.1"
	hostIP   = "172.16.0.6"
	guestMAC = "5a:94:ef:e4:0c:ee"
	gwMAC    = "5a:94:ef:e4:0c:dd"
	// A public address: nothing in these tests may reach it for real, the
	// fake exit answers for it.
	publicIP = "93.184.216.34"
)

type harness struct {
	t     *testing.T
	gw    *Gateway
	guest *stack.Stack
	cfg   *config.Config
	// the exit
	kiko *fakekiko.Kiko
	// the guest's end of its link (QEMU's framing), for frames of the
	// test's own
	link net.Conn
}

// shortDir is a folder for sockets (macOS's paths are 104 bytes at most).
func shortDir(t *testing.T) string {
	dir, err := os.MkdirTemp("/tmp", "ngw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// newHarness is a gateway whose exit is a fake packet inbound, for a guest
// at guestIP (its static lease).
func newHarness(t *testing.T, edit func(*config.Config)) *harness {
	t.Helper()
	dir := shortDir(t)
	k := fakekiko.Start(t, filepath.Join(dir, "kiko.sock"))
	h := &harness{t: t, kiko: k}
	cfg := &config.Config{
		Subnet:       "172.16.0.0/29",
		GatewayIP:    gwIP,
		GatewayMAC:   gwMAC,
		HostIP:       hostIP,
		StaticLeases: map[string]string{guestIP: guestMAC},
		Listen:       config.Listen{Vfkit: "unixgram://unused"},
		Exit:         "unix://" + k.Path,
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
	t.Cleanup(gw.Close)
	h.gw, h.cfg = gw, cfg

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	gwSide, guestSide := net.Pipe()
	// (QEMU's framing: a stream the test can pipe)
	go func() { _ = gw.sw.Accept(ctx, gwSide, types.QemuProtocol) }()
	h.guest = guestStack(t, ctx, guestSide)
	h.link = guestSide
	gw.kiko.start()
	h.waitLive()
	return h
}

// waitLive waits for the gateway to be the exit's live peer.
func (h *harness) waitLive() {
	h.t.Helper()
	for end := time.Now().Add(5 * time.Second); !h.gw.kiko.live.Load() || !h.kiko.Live(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			h.t.Fatal("the gateway did not connect to the exit")
		}
	}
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
	s, ch := fakevm.Stack(t, guestMAC, guestIP, gwIP)
	go func() {
		for {
			pkt := ch.ReadContext(ctx)
			if pkt == nil {
				return
			}
			frame := pkt.ToView().AsSlice()
			err := sendFrame(conn, frame)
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

// sendFrame sends an Ethernet frame on a link of QEMU's framing.
func sendFrame(conn net.Conn, frame []byte) error {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(frame)))
	_, err := conn.Write(append(n[:], frame...))
	return err
}

func (h *harness) dialTCP(dst string, port uint16) (net.Conn, error) {
	return h.dialTCPWithin(dst, port, 5*time.Second)
}

func (h *harness) dialTCPWithin(dst string, port uint16, d time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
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

// refused: the connection was reset at once (by the gateway's stack).
func refused(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("connected")
	}
	if !strings.Contains(err.Error(), "refused") {
		t.Fatalf("not refused (a reset): %v", err)
	}
}

// noAnswer: a UDP datagram got no answer.
func noAnswer(t *testing.T, u net.Conn) {
	t.Helper()
	_ = u.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := u.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if n, err := u.Read(buf); err == nil {
		t.Fatalf("answered: %q", buf[:n])
	}
}

func (h *harness) exitSaw(want ...string) {
	h.t.Helper()
	if seen := h.kiko.Seen(); !slices.Equal(seen, want) {
		h.t.Fatalf("the exit saw %v, want %v", seen, want)
	}
}

func TestTheFloorRefuses(t *testing.T) {
	h := newHarness(t, nil)
	for _, dst := range []string{"169.254.169.254", "100.100.100.200", "172.16.0.3", "0.1.2.3"} {
		_, err := h.dialTCP(dst, 80)
		refused(t, err)
		u := h.dialUDP(dst, 53)
		noAnswer(t, u)
		u.Close()
	}
	h.exitSaw()
}

func TestTheHostPortsReachTheHostLoopback(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	other := echo(t, "127.0.0.1:0")
	_, uport := udpEcho(t)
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
	h.exitSaw()
}

func TestTheHostsOwnAddress(t *testing.T) {
	// (not one in the test's own virtual network: a host that is itself a
	// VM behind such a gateway has 172.16.0.2, the test guest's own)
	subnet := netip.MustParsePrefix("172.16.0.0/29")
	h := newHarness(t, nil)
	var lan netip.Addr
	for _, a := range *h.gw.hostAddrs.Load() {
		if a.Is4() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !subnet.Contains(a) {
			lan = a
			break
		}
	}
	if !lan.IsValid() {
		t.Skip("no IPv4 interface address on this host")
	}
	_, err := h.dialTCP(lan.String(), 80)
	refused(t, err)
	h.exitSaw()

	off := false
	h = newHarness(t, func(c *config.Config) { c.BlockHostAddrs = &off })
	c, err := h.dialTCP(lan.String(), 80)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c)
	h.exitSaw("tcp " + lan.String() + ":80")
}

// Public and local addresses alike go to the exit, which decides.
func TestEverythingElseGoesToTheExit(t *testing.T) {
	h := newHarness(t, nil)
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
	h.exitSaw("tcp "+publicIP+":443", "tcp 10.1.2.3:443", "tcp 192.168.1.1:443", "tcp 100.64.0.1:443", "udp "+publicIP+":443")
	// as they came: the guest's own address is their source
	for _, ip := range h.kiko.Raw() {
		if src := netip.AddrFrom4([4]byte(ip[12:16])); src.String() != guestIP {
			t.Fatalf("a packet from %s", src)
		}
	}
}

// The guest's DNS to the gateway's address goes to the exit as it came,
// UDP and TCP to 172.16.0.1:53, for it to answer: the gateway answers
// none itself. Its other ports are the gateway's: refused.
func TestTheGuestsDNSGoesToTheExit(t *testing.T) {
	h := newHarness(t, nil)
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
	_, err = h.dialTCP(gwIP, 80)
	refused(t, err)
	h.exitSaw("udp "+gwIP+":53", "tcp "+gwIP+":53")
}

// While the exit does not answer, the guest's packets to it are dropped:
// no connection, and no reset either.
func TestNoExitNoConnection(t *testing.T) {
	h := newHarness(t, nil)
	h.kiko.Stop()
	for end := time.Now().Add(5 * time.Second); h.gw.kiko.live.Load(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still live")
		}
	}
	_, err := h.dialTCPWithin(publicIP, 443, time.Second)
	if err == nil || strings.Contains(err.Error(), "refused") {
		t.Fatalf("%v", err)
	}
	u := h.dialUDP(gwIP, 53)
	defer u.Close()
	noAnswer(t, u)
}

// The exit restarts (or ends the connection): the gateway connects again,
// and the guest's new connections go through.
func TestTheGatewayConnectsAgain(t *testing.T) {
	h := newHarness(t, nil)
	h.kiko.Kick()
	for end := time.Now().Add(5 * time.Second); h.gw.kiko.connects.Load() < 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not connected again after a kick")
		}
	}
	h.waitLive()
	h.kiko.Stop()
	time.Sleep(300 * time.Millisecond)
	h.kiko.Restart()
	h.waitLive()
	if n := h.gw.kiko.connects.Load(); n != 3 {
		t.Fatalf("%d connections", n)
	}
	c, err := h.dialTCP(publicIP, 443)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()
}

// frame is an Ethernet frame from the guest to the gateway.
func frame(typ tcpip.NetworkProtocolNumber, payload []byte) []byte {
	mac := func(s string) tcpip.LinkAddress { hw, _ := net.ParseMAC(s); return tcpip.LinkAddress(hw) }
	b := make([]byte, header.EthernetMinimumSize+len(payload))
	header.Ethernet(b).Encode(&header.EthernetFields{Type: typ, SrcAddr: mac(guestMAC), DstAddr: mac(gwMAC)})
	copy(b[header.EthernetMinimumSize:], payload)
	return b
}

// udpPacket is an IPv4 UDP packet.
func udpPacket(src, dst string, srcPort, dstPort uint16, payload []byte) []byte {
	b := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(netip.MustParseAddr(src).As4()),
		DstAddr:     tcpip.AddrFrom4(netip.MustParseAddr(dst).As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	u := header.UDP(b[header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{SrcPort: srcPort, DstPort: dstPort, Length: uint16(header.UDPMinimumSize + len(payload))})
	copy(b[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)
	return b
}

// A packet from an address the guest was not leased, and one that is not
// IPv4, are dropped: the exit sees neither.
func TestSpoofedAndIPv6AreDropped(t *testing.T) {
	h := newHarness(t, nil)
	if err := sendFrame(h.link, frame(header.IPv4ProtocolNumber, udpPacket("172.16.0.3", publicIP, 1000, 443, []byte("spoof")))); err != nil {
		t.Fatal(err)
	}
	v6 := make([]byte, header.IPv6MinimumSize+8)
	v6[0] = 6 << 4
	if err := sendFrame(h.link, frame(header.IPv6ProtocolNumber, v6)); err != nil {
		t.Fatal(err)
	}
	// and then one of the guest's own
	if err := sendFrame(h.link, frame(header.IPv4ProtocolNumber, udpPacket(guestIP, publicIP, 1000, 443, []byte("own")))); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); len(h.kiko.Raw()) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the guest's own packet did not reach the exit")
		}
	}
	// (the guest answers the echo of its own with an ICMP "port
	// unreachable": nothing listens there)
	var udp int
	for _, ip := range h.kiko.Raw() {
		if src := netip.AddrFrom4([4]byte(ip[12:16])); src.String() != guestIP {
			t.Fatalf("a packet from %s", src)
		}
		if ip[9] == uint8(header.UDPProtocolNumber) {
			udp++
			if !strings.HasSuffix(string(ip), "own") {
				t.Fatalf("% x", ip)
			}
		}
	}
	if udp != 1 {
		t.Fatalf("%d UDP packets", udp)
	}
	if n := h.gw.filter.dropped.Load(); n != 2 {
		t.Fatalf("%d dropped", n)
	}
}

// From the exit, only IPv4 packets to the guest's lease, no longer than
// the MTU, reach the guest.
func TestTheExitsPacketsAreChecked(t *testing.T) {
	h := newHarness(t, nil)
	u, err := gonet.DialUDP(h.guest, &tcpip.FullAddress{NIC: 1, Port: 9999}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	// (the switch learns where the guest is from its frames)
	out := h.dialUDP(publicIP, 443)
	if err := udpRoundTrip(t, out); err != nil {
		t.Fatal(err)
	}
	out.Close()
	h.kiko.Send(udpPacket(publicIP, "172.16.0.3", 53, 9999, []byte("not yours")))
	h.kiko.Send(udpPacket(publicIP, guestIP, 53, 9999, make([]byte, 1600)))
	h.kiko.Send([]byte{0x60, 0, 0, 0})
	h.kiko.Send(udpPacket(publicIP, guestIP, 53, 9999, []byte("yours")))
	_ = u.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := u.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "yours" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	if got := h.gw.filter.refusedFromExit.Load(); got != 3 {
		t.Fatalf("%d refused", got)
	}
}

// Where each packet of the guest goes, by its header alone.
func TestTheWay(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.HostPorts = []uint16{5432} })
	tcpTo := func(src, dst string, port uint16) []byte {
		b := udpPacket(src, dst, 1000, port, nil)
		b[9] = uint8(header.TCPProtocolNumber)
		return b
	}
	icmpTo := func(dst string) []byte {
		b := udpPacket(guestIP, dst, 0, 0, nil)
		b[9] = uint8(header.ICMPv4ProtocolNumber)
		return b
	}
	fragment := func(b []byte) []byte {
		b = slices.Clone(b)
		binary.BigEndian.PutUint16(b[6:8], 100)
		return b
	}
	for name, c := range map[string]struct {
		ip   []byte
		want way
	}{
		"short":                 {[]byte{0x45, 0}, dropped},
		"not v4":                {[]byte{0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, dropped},
		"dhcp discover":         {udpPacket("0.0.0.0", "255.255.255.255", 68, 67, nil), toStack},
		"subnet broadcast":      {udpPacket(guestIP, "172.16.0.7", 68, 67, nil), toStack},
		"spoofed":               {udpPacket("172.16.0.3", publicIP, 1000, 443, nil), dropped},
		"spoofed public":        {udpPacket("8.8.8.8", publicIP, 1000, 443, nil), dropped},
		"dns udp":               {udpPacket(guestIP, gwIP, 1000, 53, nil), toExit},
		"dns tcp":               {tcpTo(guestIP, gwIP, 53), toExit},
		"dns fragment":          {fragment(udpPacket(guestIP, gwIP, 1000, 53, nil)), toExit},
		"gateway tcp":           {tcpTo(guestIP, gwIP, 80), toStack},
		"gateway dhcp":          {udpPacket(guestIP, gwIP, 68, 67, nil), toStack},
		"gateway ping":          {icmpTo(gwIP), toStack},
		"host port":             {tcpTo(guestIP, hostIP, 5432), toStack},
		"host other port":       {tcpTo(guestIP, hostIP, 22), toStack},
		"public tcp":            {tcpTo(guestIP, publicIP, 443), toExit},
		"public udp":            {udpPacket(guestIP, publicIP, 1000, 443, nil), toExit},
		"public ping":           {icmpTo(publicIP), toExit},
		"public fragment":       {fragment(tcpTo(guestIP, publicIP, 443)), toExit},
		"refused tcp":           {tcpTo(guestIP, "127.0.0.1", 80), toStack},
		"refused udp":           {udpPacket(guestIP, "169.254.169.254", 1000, 80, nil), toStack},
		"refused ping":          {icmpTo("127.0.0.1"), dropped},
		"refused fragment":      {fragment(tcpTo(guestIP, "169.254.169.254", 80)), toStack},
		"another in the subnet": {tcpTo(guestIP, "172.16.0.3", 80), toStack},
		"multicast":             {udpPacket(guestIP, "224.0.0.251", 5353, 5353, nil), toStack},
	} {
		if got, _ := h.gw.way(c.ip); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	public := tcpTo(guestIP, publicIP, 443)
	if n := testing.AllocsPerRun(1000, func() { h.gw.way(public) }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func BenchmarkTheWay(b *testing.B) {
	dir, _ := os.MkdirTemp("/tmp", "ngw")
	defer os.RemoveAll(dir)
	cfg := &config.Config{Subnet: "172.16.0.0/29", GatewayIP: gwIP, GatewayMAC: gwMAC, HostIP: hostIP,
		StaticLeases: map[string]string{guestIP: guestMAC}, Listen: config.Listen{Vfkit: "unixgram://unused"},
		Exit: "unix://" + filepath.Join(dir, "kiko.sock")}
	if err := cfg.Check(); err != nil {
		b.Fatal(err)
	}
	gw, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer gw.Close()
	ip := udpPacket(guestIP, publicIP, 1000, 443, nil)
	ip[9] = uint8(header.TCPProtocolNumber)
	b.ReportAllocs()
	for b.Loop() {
		gw.way(ip)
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

// The exit is changed under a running gateway: it connects to the new
// one, where the guest's packets go from then on; the connections to the
// host's loopback stay.
func TestTheExitIsChangedWhileRunning(t *testing.T) {
	port := echo(t, "127.0.0.1:0")
	h := newHarness(t, func(c *config.Config) { c.HostPorts = []uint16{port} })
	b := fakekiko.Start(t, filepath.Join(shortDir(t), "b.sock"))
	host, err := h.dialTCP(hostIP, port)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	if got := h.gw.probe("exit"); got != "ok unix://"+h.kiko.Path {
		t.Fatalf("exit: %s", got)
	}
	mark := h.gw.probe("mark")
	if mark != "ok "+Mark(h.cfg) {
		t.Fatalf("the mark: %s", mark)
	}
	if h.reconfigure(func(*config.Config) {}) {
		t.Fatal("the same configuration counted as a change")
	}
	if !h.reconfigure(func(c *config.Config) { c.Exit = "unix://" + b.Path }) {
		t.Fatal("another exit did not count as a change")
	}
	if got := h.gw.probe("mark"); got == mark {
		t.Fatalf("the mark stayed %s", got)
	}
	if got := h.gw.probe("exit"); got != "ok unix://"+b.Path {
		t.Fatalf("exit: %s", got)
	}
	for end := time.Now().Add(5 * time.Second); !b.Live(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the gateway did not connect to the new exit")
		}
	}
	roundTrip(t, host)
	c, err := h.dialTCP(publicIP, 443)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c)
	c.Close()
	if len(h.kiko.Seen()) != 0 || len(b.Seen()) != 1 {
		t.Fatalf("the exits saw %v and %v", h.kiko.Seen(), b.Seen())
	}
	if _, err := h.gw.Reconfigure(&config.Config{Exit: "socks5://127.0.0.1:1"}); err == nil {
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
	})
	srv, err := h.gw.Start(Endpoints{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Wait(canceled()) })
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

// canceled is a context that has ended (a server's Wait returns at once).
func canceled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// An exit that takes the connection and says nothing: halting the peer
// ends the wait for its hello at once.
func TestHaltDuringTheHello(t *testing.T) {
	path := filepath.Join(shortDir(t), "mute.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	cfg := &config.Config{Subnet: "172.16.0.0/29", GatewayIP: gwIP, GatewayMAC: gwMAC,
		StaticLeases: map[string]string{guestIP: guestMAC}, Listen: config.Listen{Vfkit: "unixgram://unused"},
		Exit: "unix://" + path}
	if err := cfg.Check(); err != nil {
		t.Fatal(err)
	}
	gw, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gw.kiko.start()
	c := <-accepted
	defer c.Close()
	start := time.Now()
	gw.Close()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("halt took %v", d)
	}
}

// A packet of the guest goes to the exit without the link's padding.
func TestTheWayTrims(t *testing.T) {
	h := newHarness(t, nil)
	ip := append(udpPacket(guestIP, publicIP, 1000, 443, []byte("x")), 0, 0, 0, 0)
	if w, n := h.gw.way(ip); w != toExit || n != len(ip)-4 {
		t.Fatalf("%d %d", w, n)
	}
	short := udpPacket(guestIP, publicIP, 1000, 443, []byte("x"))
	binary.BigEndian.PutUint16(short[2:4], uint16(len(short)+10))
	if w, _ := h.gw.way(short); w != dropped {
		t.Fatalf("a packet shorter than it says: %d", w)
	}
}

// guestSays has the guest listen on port and, on each connection, say
// "<port>\n" and then echo.
func (h *harness) guestSays(port uint16) {
	h.t.Helper()
	gl, err := gonet.ListenTCP(h.guest, tcpip.FullAddress{NIC: 1, Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { gl.Close() })
	go func() {
		for {
			c, err := gl.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.WriteString(c, itoa(port)+"\n")
				_, _ = io.Copy(c, c)
				c.Close()
			}()
		}
	}()
}

// via connects to the forward at host and checks that guest port says
// itself, then echoes.
func via(t *testing.T, host string, port uint16) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	if line, err := r.ReadString('\n'); err != nil || line != itoa(port)+"\n" {
		t.Fatalf("%s: %q %v, not guest port %d", host, line, err, port)
	}
	if _, err := c.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := r.ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("%s: echo %q %v", host, line, err)
	}
	return c
}

func loopback(t *testing.T) string {
	return "127.0.0.1:" + strconv.Itoa(freePort(t))
}

func fw(host string, port uint16) config.Forward {
	return config.Forward{Host: host, Guest: guestIP + ":" + itoa(port)}
}

// noForward: nothing listens at host any more.
func noForward(t *testing.T, host string) {
	t.Helper()
	if c, err := net.DialTimeout("tcp", host, time.Second); err == nil {
		c.Close()
		t.Fatalf("%s still listens", host)
	}
}

// The forwards are changed under a running gateway: an added one listens,
// a removed one closes with its connections, an unchanged one and its
// connections stay, one whose guest port changed goes there.
func TestTheForwardsAreChangedWhileRunning(t *testing.T) {
	a, b := loopback(t), loopback(t)
	h := newHarness(t, func(c *config.Config) { c.Forwards = []config.Forward{fw(a, 8080)} })
	h.guestSays(8080)
	h.guestSays(8081)
	srv, err := h.gw.Start(Endpoints{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Wait(canceled()) })
	ca := via(t, a, 8080)
	before := ForwardsMark(h.cfg)
	if got := h.gw.probe("forwards"); got != "ok "+before {
		t.Fatalf("forwards: %s", got)
	}
	mark := h.gw.probe("mark")
	if h.reconfigure(func(*config.Config) {}) {
		t.Fatal("the same forwards counted as a change")
	}
	add := func(c *config.Config) { c.Forwards = []config.Forward{fw(a, 8080), fw(b, 8081)} }
	if !h.reconfigure(add) {
		t.Fatal("an added forward did not count as a change")
	}
	via(t, b, 8081)
	roundTrip(t, ca) // untouched
	want := config.Config{}
	add(&want)
	if got := h.gw.probe("forwards"); got != "ok "+ForwardsMark(&want) || ForwardsMark(&want) == before {
		t.Fatalf("forwards: %s", got)
	}
	if got := h.gw.probe("mark"); got != mark {
		t.Fatalf("the floor's mark changed with the forwards: %s, not %s", got, mark)
	}
	// b to another guest port: its connections close, new ones go there
	cb := via(t, b, 8081)
	if !h.reconfigure(func(c *config.Config) { c.Forwards = []config.Forward{fw(a, 8080), fw(b, 8080)} }) {
		t.Fatal("another guest port did not count as a change")
	}
	closed(t, cb)
	via(t, b, 8080)
	roundTrip(t, ca)
	// a removed: it closes, and so do its connections
	if !h.reconfigure(func(c *config.Config) { c.Forwards = []config.Forward{fw(b, 8080)} }) {
		t.Fatal("a removed forward did not count as a change")
	}
	closed(t, ca)
	noForward(t, a)
	via(t, b, 8080)
	// added again
	h.reconfigure(func(c *config.Config) { c.Forwards = []config.Forward{fw(b, 8080), fw(a, 8081)} })
	via(t, a, 8081)
	// a configuration that is not one changes nothing
	if _, err := h.gw.Reconfigure(&config.Config{Exit: h.cfg.Exit, Forwards: []config.Forward{fw(a, 80), fw(a, 81)}}); err == nil {
		t.Fatal("a host address twice was taken")
	}
	if _, err := h.gw.Reconfigure(&config.Config{Exit: h.cfg.Exit, Forwards: []config.Forward{{Host: "10.0.0.1:80", Guest: guestIP + ":80"}}}); err == nil {
		t.Fatal("a forward off the loopback was taken")
	}
	via(t, a, 8081)
	via(t, b, 8080)
}

// A forward whose host port another program has does not listen; the
// others serve, "forwards" says it, and a reconfiguration once the port
// is free listens on it.
func TestABusyForwardLeavesTheOthers(t *testing.T) {
	a := loopback(t)
	// another program's: at the loopback, and at every address (which
	// macOS lets a loopback listener in beside)
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	busy := held.Addr().String()
	wild, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wild.Close()
	busyWild := "127.0.0.1:" + strconv.Itoa(wild.Addr().(*net.TCPAddr).Port)
	h := newHarness(t, func(c *config.Config) { c.Forwards = []config.Forward{fw(busy, 8080), fw(a, 8080)} })
	h.guestSays(8080)
	srv, err := h.gw.Start(Endpoints{})
	if err != nil {
		t.Fatalf("a busy forward failed the start: %v", err)
	}
	t.Cleanup(func() { srv.Wait(canceled()) })
	via(t, a, 8080)
	if got := h.gw.probe("forwards"); got != "ok "+ForwardsMark(h.cfg)+" failed "+busy {
		t.Fatalf("forwards: %s", got)
	}
	three := []config.Forward{fw(busy, 8080), fw(a, 8080), fw(busyWild, 8080)}
	h.reconfigure(func(c *config.Config) { c.Forwards = three })
	want := config.Config{Forwards: three}
	if got := h.gw.probe("forwards"); got != "ok "+ForwardsMark(&want)+" failed "+busy+","+busyWild {
		t.Fatalf("forwards: %s", got)
	}
	via(t, a, 8080)
	held.Close()
	if !h.reconfigure(func(c *config.Config) { c.Forwards = three }) {
		t.Fatal("a forward that listens now did not count as a change")
	}
	via(t, busy, 8080)
	if got := h.gw.probe("forwards"); got != "ok "+ForwardsMark(&want)+" failed "+busyWild {
		t.Fatalf("forwards: %s", got)
	}
}

// A server that ended does not listen again on a reconfiguration.
func TestNoForwardsAfterTheEnd(t *testing.T) {
	a, b := loopback(t), loopback(t)
	h := newHarness(t, func(c *config.Config) { c.Forwards = []config.Forward{fw(a, 8080)} })
	srv, err := h.gw.Start(Endpoints{})
	if err != nil {
		t.Fatal(err)
	}
	srv.Wait(canceled())
	noForward(t, a)
	h.reconfigure(func(c *config.Config) { c.Forwards = []config.Forward{fw(a, 8080), fw(b, 8080)} })
	noForward(t, a)
	noForward(t, b)
}

// ForwardsMark: Kiko Space computes the same (its TestForwards), its
// addresses written one way.
func TestForwardsMark(t *testing.T) {
	c := &config.Config{Forwards: []config.Forward{
		{Host: "127.0.0.1:20001", Guest: "172.16.0.2:9100"},
		{Host: "127.0.0.1:20002", Guest: "172.16.0.2:22"},
		{Host: "127.0.0.1:8080", Guest: "172.16.0.2:80"},
	}}
	if got := ForwardsMark(c); got != "4983b01a3221d776" {
		t.Fatalf("forwards mark %s", got)
	}
	c.Forwards[2].Host = "[::ffff:127.0.0.1]:8080"
	if got := ForwardsMark(c); got != "4983b01a3221d776" {
		t.Fatalf("forwards mark of another spelling %s", got)
	}
	if ForwardsMark(&config.Config{}) == ForwardsMark(c) {
		t.Fatal("no forwards, the same mark")
	}
}
