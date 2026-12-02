//go:build !windows

package gateway

// The handover in one process: gateway A serves a fake VM (fakevm: a fake
// Lume and a guest stack on A's vfkit socket); gateway B, built from the
// same configuration, takes its sockets over.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/transport"
	"golang.org/x/sys/unix"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/fakevm"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks/sockstest"
)

type handoverRig struct {
	t       *testing.T
	dir     string
	cfg     config.Config
	vm      *fakevm.VM
	a       *Server
	aEnded  chan Outcome
	forward string
	exit    *sockstest.Server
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

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// newHandoverRig starts gateway A (version "A") for a guest that echoes
// on port 8080 (published on the host) and whose exit sends everything to
// an echo server.
func newHandoverRig(t *testing.T) *handoverRig {
	dir := shortDir(t)
	exit := sockstest.Start(t)
	exit.Map = to("127.0.0.1:" + itoa(echo(t, "127.0.0.1:0")))
	r := &handoverRig{t: t, dir: dir, exit: exit, aEnded: make(chan Outcome, 1)}
	r.forward = "127.0.0.1:" + strconv.Itoa(freePort(t))
	r.cfg = config.Config{
		Subnet:       "172.16.0.0/29",
		GatewayIP:    gwIP,
		GatewayMAC:   "5a:94:ef:e4:0c:dd",
		HostIP:       hostIP,
		StaticLeases: map[string]string{guestIP: guestMAC},
		Forwards:     []config.Forward{{Host: r.forward, Guest: guestIP + ":8080"}},
		Control:      "unix://" + filepath.Join(dir, "c.sock"),
		Listen:       config.Listen{Vfkit: "unixgram://" + filepath.Join(dir, "n.sock")},
		Exit:         "socks5://" + exit.Addr,
	}
	gw := r.gateway("A", nil)
	conn, err := transport.ListenUnixgram(r.cfg.Listen.Vfkit)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := transport.Listen(r.cfg.Control)
	if err != nil {
		t.Fatal(err)
	}
	r.a, err = gw.Start(Endpoints{Vfkit: conn, Control: ln})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { r.aEnded <- r.a.Wait(ctx) }()
	r.vm = fakevm.Start(t, filepath.Join(dir, "n.sock"), filepath.Join(dir, "l.sock"), guestMAC, guestIP, gwIP)
	r.vm.Echo(t, 8080)
	// (once the device's greeting was read)
	r.works("A")
	return r
}

// gateway builds a gateway of the rig's configuration, edited.
func (r *handoverRig) gateway(version string, edit func(*config.Config)) *Gateway {
	c := r.cfg
	c.StaticLeases = map[string]string{guestIP: guestMAC}
	c.Forwards = append([]config.Forward(nil), r.cfg.Forwards...)
	if edit != nil {
		edit(&c)
	}
	if err := c.Check(); err != nil {
		r.t.Fatal(err)
	}
	c.TCPConnectTimeoutSecs = 3
	gw, err := New(&c)
	if err != nil {
		r.t.Fatal(err)
	}
	gw.Version = version
	return gw
}

func (r *handoverRig) ask(request string) string {
	r.t.Helper()
	c, err := net.DialTimeout("unix", filepath.Join(r.dir, "c.sock"), 3*time.Second)
	if err != nil {
		r.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintln(c, request)
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line)
}

// works checks the VM's network: the host reaches the guest on the
// forward, the guest reaches the exit, and the control socket answers
// version v.
func (r *handoverRig) works(v string) {
	r.t.Helper()
	c, err := net.DialTimeout("tcp", r.forward, 5*time.Second)
	if err != nil {
		r.t.Fatal(err)
	}
	roundTrip(r.t, c)
	c.Close()
	g, err := r.vm.DialTCP(netip.MustParseAddrPort(publicIP + ":80"))
	if err != nil {
		r.t.Fatalf("the guest through the exit: %v", err)
	}
	roundTrip(r.t, g)
	g.Close()
	if got := r.ask("version"); got != "ok "+v {
		r.t.Fatalf("version: %q, not %q", got, "ok "+v)
	}
}

func (r *handoverRig) running() {
	r.t.Helper()
	select {
	case o := <-r.aEnded:
		r.t.Fatalf("gateway A ended: %v", o)
	default:
	}
}

func TestHandover(t *testing.T) {
	r := newHandoverRig(t)
	r.works("A")
	// a connection of the guest's through A's stack: A's, not B's
	old, err := r.vm.DialTCP(netip.MustParseAddrPort(publicIP + ":80"))
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	roundTrip(t, old)

	b := r.gateway("B", nil)
	took, err := b.TakeOver(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if took.FromVersion != "A" || took.FromPID != os.Getpid() {
		t.Fatalf("from %s, %d", took.FromVersion, took.FromPID)
	}
	srv, err := b.Start(took.Endpoints)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Wait(canceled()) })
	if err := took.Serving(); err != nil {
		t.Fatal(err)
	}
	select {
	case o := <-r.aEnded:
		if o != HandedOver {
			t.Fatalf("A ended: %v", o)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("A goes on")
	}
	for _, f := range []string{"n.sock", "c.sock"} {
		if _, err := os.Stat(filepath.Join(r.dir, f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	r.works("B")
	// B's stack does not know the guest's connection through A: reset
	_ = old.SetDeadline(time.Now().Add(5 * time.Second))
	old.Write([]byte("ping\n"))
	if _, err := bufio.NewReader(old).ReadString('\n'); err == nil {
		t.Fatal("the guest's connection through A goes on")
	}
	// B has the guest again in its table once it talked to it
	if got := r.ask("probe " + guestIP + ":8080"); got != "ok" {
		t.Fatalf("probe: %s", got)
	}
	if got := r.ask("lease " + guestMAC); got != "ok "+guestIP {
		t.Fatalf("lease: %s", got)
	}
}

func TestNoHandoverToAnotherNetwork(t *testing.T) {
	r := newHandoverRig(t)
	for what, edit := range map[string]func(*config.Config){
		"mtu":           func(c *config.Config) { c.MTU = 1400 },
		"static_leases": func(c *config.Config) { c.StaticLeases = map[string]string{"172.16.0.3": guestMAC} },
		"gateway_mac":   func(c *config.Config) { c.GatewayMAC = "5a:94:ef:e4:0c:de" },
		"forwards": func(c *config.Config) {
			c.Forwards = []config.Forward{{Host: "127.0.0.1:" + strconv.Itoa(freePort(t)), Guest: guestIP + ":8080"}}
		},
	} {
		_, err := r.gateway("B", edit).TakeOver(context.Background(), nil)
		if err == nil || !strings.Contains(err.Error(), "the network differs ("+what+")") {
			t.Fatalf("%s: %v", what, err)
		}
		r.running()
		r.works("A")
	}
}

func TestNoHandoverOfAnotherProtocol(t *testing.T) {
	r := newHandoverRig(t)
	if got := r.ask("handover 2"); !strings.HasPrefix(got, "no handover protocol 2") {
		t.Fatalf("handover 2: %s", got)
	}
	r.running()
	r.works("A")
}

// fakeB takes A's sockets as far as its commit, and then goes.
func fakeB(t *testing.T, r *handoverRig, then func(c *net.UnixConn, rd *bufio.Reader)) {
	c, err := net.Dial("unix", filepath.Join(r.dir, "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	uc := c.(*net.UnixConn)
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintln(uc, "handover 1")
	buf := make([]byte, 65536)
	oob := make([]byte, unix.CmsgSpace(4*16))
	n, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(buf[:n]), `"version":"A"`) {
		t.Fatalf("state: %s", buf[:n])
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("rights: %v", err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 3 {
		t.Fatalf("descriptors: %v %v", fds, err)
	}
	for _, fd := range fds {
		syscall.Close(fd)
	}
	then(uc, bufio.NewReader(uc))
}

func TestAHandoverNotTakenIsUndone(t *testing.T) {
	r := newHandoverRig(t)
	r.works("A")
	// B goes after "commit": A serves again
	fakeB(t, r, func(c *net.UnixConn, rd *bufio.Reader) {
		fmt.Fprintln(c, "ready")
		if line, _ := rd.ReadString('\n'); line != "commit\n" {
			t.Fatalf("A said %q", line)
		}
	})
	time.Sleep(200 * time.Millisecond)
	r.running()
	r.works("A")
	// and B that says no before it: nothing of A changed
	fakeB(t, r, func(c *net.UnixConn, _ *bufio.Reader) { fmt.Fprintln(c, "no not mine") })
	r.running()
	r.works("A")
	// and once more, taken for real
	b := r.gateway("B", nil)
	took, err := b.TakeOver(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := b.Start(took.Endpoints)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Wait(canceled()) })
	took.Serving()
	if o := <-r.aEnded; o != HandedOver {
		t.Fatalf("A ended: %v", o)
	}
	r.works("B")
}

func TestIdentity(t *testing.T) {
	a := &config.Config{Subnet: "172.16.0.1/29", GatewayIP: "172.16.0.1", GatewayMAC: "5A:94:EF:E4:0C:DD", MTU: 1500,
		StaticLeases: map[string]string{"172.16.0.2": "5A:94:EF:E4:0C:EE"}}
	b := &config.Config{Subnet: "172.16.0.0/29", GatewayIP: "172.16.0.1", GatewayMAC: "5a:94:ef:e4:0c:dd", MTU: 1500,
		StaticLeases: map[string]string{"172.16.0.2": "5a:94:ef:e4:0c:ee"}}
	if d := identityOf(a).differs(identityOf(b)); d != "" {
		t.Fatalf("differs: %s", d)
	}
	b.HostIP, b.MTU = "172.16.0.6", 1400
	if d := identityOf(a).differs(identityOf(b)); d != "host_ip, mtu" {
		t.Fatalf("differs: %s", d)
	}
}

// A, once it sent "commit", waits for B's word however long it takes (B
// may serve from then on); B's going without it has A serve again.
func TestAfterCommitAWaitsForB(t *testing.T) {
	old := HandoverTimeout
	HandoverTimeout = 300 * time.Millisecond
	t.Cleanup(func() { HandoverTimeout = old })
	r := newHandoverRig(t)
	fakeB(t, r, func(c *net.UnixConn, rd *bufio.Reader) {
		fmt.Fprintln(c, "ready")
		if line, _ := rd.ReadString('\n'); line != "commit\n" {
			t.Fatalf("A said %q", line)
		}
		time.Sleep(4 * HandoverTimeout)
		r.a.mu.Lock()
		paused := r.a.paused != nil
		r.a.mu.Unlock()
		if !paused {
			t.Error("A serves again while B may serve")
		}
		r.running()
	})
	time.Sleep(200 * time.Millisecond)
	r.running()
	r.works("A")
}

// A B that refuses for its own reasons (a context that ended, its pid
// file) refuses before "ready": A was never paused.
func TestTakeOverRefusesBeforeReady(t *testing.T) {
	r := newHandoverRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.gateway("B", nil).TakeOver(ctx, nil); err == nil || !strings.Contains(err.Error(), "stopping") {
		t.Fatalf("an ended context: %v", err)
	}
	r.running()
	r.works("A")
	if _, err := r.gateway("B", nil).TakeOver(context.Background(), func() error { return errors.New("pid file: no room") }); err == nil || !strings.Contains(err.Error(), "no room") {
		t.Fatalf("ready failing: %v", err)
	}
	r.running()
	r.works("A")
}

// A pause of a server whose VM went (its device loop ended) does not
// wait for that loop.
func TestPauseOfAnEndedServer(t *testing.T) {
	dir := shortDir(t)
	h := newHarness(t, nil)
	conn, err := transport.ListenUnixgram("unixgram://" + filepath.Join(dir, "n.sock"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := h.gw.Start(Endpoints{Vfkit: conn, Control: ln})
	if err != nil {
		t.Fatal(err)
	}
	s.finish(VMGone)
	done := make(chan error, 1)
	go func() { done <- s.pauseAll() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("paused")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pause waits")
	}
	s.Wait(canceled())
}
