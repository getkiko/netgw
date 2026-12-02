//go:build !windows

package main

// The handover between processes: this test binary runs as cua-netgw
// (CUA_NETGW_HELPER), gateway A for a fake VM (fakevm) in the test's
// process, then B with -takeover.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trycua/cua/libs/cua/netgw/internal/fakevm"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks/sockstest"
)

func TestMain(m *testing.M) {
	if os.Getenv("CUA_NETGW_HELPER") == "1" {
		version = os.Getenv("CUA_NETGW_VERSION")
		os.Args = append([]string{"cua-netgw"}, strings.Fields(os.Getenv("CUA_NETGW_ARGS"))...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const (
	guestIP  = "172.16.0.2"
	gwIP     = "172.16.0.1"
	guestMAC = "5a:94:ef:e4:0c:ee"
)

type rig struct {
	t       *testing.T
	dir     string
	cfg     map[string]any
	forward string
	vm      *fakevm.VM
}

func newRig(t *testing.T) *rig {
	dir, err := os.MkdirTemp("/tmp", "ngw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	forward := ln.Addr().String()
	ln.Close()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					c.Write(buf[:n])
					if err != nil {
						c.Close()
						return
					}
				}
			}()
		}
	}()
	exit := sockstest.Start(t)
	exit.Map = func(string, netip.AddrPort) string { return echo.Addr().String() }
	r := &rig{t: t, dir: dir, forward: forward}
	r.cfg = map[string]any{
		"subnet":        "172.16.0.0/29",
		"gateway_ip":    gwIP,
		"gateway_mac":   "5a:94:ef:e4:0c:dd",
		"host_ip":       "172.16.0.6",
		"static_leases": map[string]string{guestIP: guestMAC},
		"forwards":      []map[string]string{{"host": forward, "guest": guestIP + ":8080"}},
		"control":       "unix://" + filepath.Join(dir, "c.sock"),
		"listen":        map[string]string{"vfkit": "unixgram://" + filepath.Join(dir, "n.sock")},
		"exit":          "socks5://" + exit.Addr,
		"pid_file":      filepath.Join(dir, "pid"),
		"log_level":     "info",
	}
	r.writeConfig(nil)
	return r
}

func (r *rig) writeConfig(edit func(map[string]any)) {
	c := map[string]any{}
	for k, v := range r.cfg {
		c[k] = v
	}
	if edit != nil {
		edit(c)
	}
	b, _ := json.Marshal(c)
	if err := os.WriteFile(filepath.Join(r.dir, "gateway.json"), b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

type proc struct {
	cmd  *exec.Cmd
	out  *syncBuf
	done chan error
}

// syncBuf is what a process printed, read while it runs.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// start runs cua-netgw version v with args, the configuration last.
func (r *rig) start(v string, args ...string) *proc {
	args = append(args, "-config", filepath.Join(r.dir, "gateway.json"))
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "CUA_NETGW_HELPER=1", "CUA_NETGW_VERSION="+v, "CUA_NETGW_ARGS="+strings.Join(args, " "))
	p := &proc{cmd: cmd, out: &syncBuf{}, done: make(chan error, 1)}
	cmd.Stdout, cmd.Stderr = p.out, p.out
	if err := cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	go func() { p.done <- cmd.Wait() }()
	r.t.Cleanup(func() {
		cmd.Process.Kill()
		<-p.done
	})
	return p
}

func (r *rig) pid() int {
	b, _ := os.ReadFile(filepath.Join(r.dir, "pid"))
	n, _ := strconv.Atoi(string(b))
	return n
}

func (r *rig) waitPID(p *proc) {
	r.t.Helper()
	for end := time.Now().Add(10 * time.Second); r.pid() != p.cmd.Process.Pid; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			r.t.Fatalf("no pid file of %d: %s", p.cmd.Process.Pid, p.out)
		}
	}
}

func (r *rig) ask(request string) string {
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

func roundTrip(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("echo: %q %v", line, err)
	}
}

// works checks the VM's network through the gateway of version v.
func (r *rig) works(v string) {
	r.t.Helper()
	c, err := net.DialTimeout("tcp", r.forward, 5*time.Second)
	if err != nil {
		r.t.Fatal(err)
	}
	roundTrip(r.t, c)
	g, err := r.vm.DialTCP(netip.MustParseAddrPort("93.184.216.34:80"))
	if err != nil {
		r.t.Fatalf("the guest through the exit: %v", err)
	}
	roundTrip(r.t, g)
	if got := r.ask("version"); got != "ok "+v {
		r.t.Fatalf("version: %q", got)
	}
}

// startA runs gateway A and its VM.
func (r *rig) startA() *proc {
	a := r.start("A")
	r.waitPID(a)
	r.vm = fakevm.Start(r.t, filepath.Join(r.dir, "n.sock"), filepath.Join(r.dir, "l.sock"), guestMAC, guestIP, gwIP)
	r.vm.Echo(r.t, 8080)
	r.works("A")
	return a
}

func exited(t *testing.T, p *proc, within time.Duration) error {
	t.Helper()
	select {
	case err := <-p.done:
		p.done <- err
		return err
	case <-time.After(within):
		t.Fatalf("still runs: %s", p.out)
		return nil
	}
}

func runs(t *testing.T, p *proc) {
	t.Helper()
	select {
	case err := <-p.done:
		p.done <- err
		t.Fatalf("ended: %v: %s", err, p.out)
	default:
	}
}

func TestTakeover(t *testing.T) {
	r := newRig(t)
	a := r.startA()
	b := r.start("B", "-takeover")
	if err := exited(t, a, 10*time.Second); err != nil {
		t.Fatalf("A: %v: %s", err, a.out)
	}
	r.waitPID(b)
	// A removed nothing of B's
	for _, f := range []string{"n.sock", "c.sock", "pid"} {
		if _, err := os.Stat(filepath.Join(r.dir, f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	r.works("B")
	if !strings.Contains(b.out.String(), "took over from cua-netgw A") {
		t.Fatalf("B said: %s", b.out)
	}
	// B ends as a gateway ends: its files go
	b.cmd.Process.Signal(syscall.SIGTERM)
	if err := exited(t, b, 10*time.Second); err != nil {
		t.Fatalf("B: %v", err)
	}
	for _, f := range []string{"n.sock", "c.sock", "pid"} {
		if _, err := os.Stat(filepath.Join(r.dir, f)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s stays: %v", f, err)
		}
	}
}

func TestNoTakeoverOfAnotherNetwork(t *testing.T) {
	r := newRig(t)
	a := r.startA()
	r.writeConfig(func(c map[string]any) { c["mtu"] = 1400 })
	b := r.start("B", "-takeover")
	err := exited(t, b, 10*time.Second)
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() == 0 || !strings.Contains(b.out.String(), "the network differs (mtu)") {
		t.Fatalf("B: %v: %s", err, b.out)
	}
	runs(t, a)
	if r.pid() != a.cmd.Process.Pid {
		t.Fatal("the pid file is not A's")
	}
	r.works("A")
}

// A B that goes after A's commit: A serves again.
func TestATakeoverNotDoneIsUndone(t *testing.T) {
	r := newRig(t)
	a := r.startA()
	c, err := net.Dial("unix", filepath.Join(r.dir, "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	uc := c.(*net.UnixConn)
	_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintln(uc, "handover 1")
	buf := make([]byte, 65536)
	oob := make([]byte, unix.CmsgSpace(4*16))
	_, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
	if err != nil {
		t.Fatal(err)
	}
	msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
	for _, m := range msgs {
		fds, _ := unix.ParseUnixRights(&m)
		for _, fd := range fds {
			syscall.Close(fd)
		}
	}
	fmt.Fprintln(uc, "ready")
	if line, _ := bufio.NewReader(uc).ReadString('\n'); line != "commit\n" {
		t.Fatalf("A said %q", line)
	}
	uc.Close()
	time.Sleep(200 * time.Millisecond)
	runs(t, a)
	r.works("A")
	if !strings.Contains(a.out.String(), "handover undone") {
		t.Fatalf("A said: %s", a.out)
	}
}

// A B whose "serving" the old gateway does not hear while the old one
// runs (it serves again) stops, and leaves it its files. The old gateway
// is the test: it sends its sockets, says "commit" and closes.
func TestTakeoverNotHeardStops(t *testing.T) {
	r := newRig(t)
	vf, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(r.dir, "n.sock"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer vf.Close()
	ctl, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(r.dir, "c.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	fw, err := net.Listen("tcp", r.forward)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	var fds []int
	for _, c := range []interface {
		File() (*os.File, error)
	}{vf, ctl, fw.(*net.TCPListener)} {
		f, err := c.File()
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		fds = append(fds, int(f.Fd()))
	}
	state, _ := json.Marshal(map[string]any{
		"protocol": 1,
		"peer":     filepath.Join(r.dir, "l.sock"),
		"pid":      os.Getpid(),
		"version":  "A",
		"network": map[string]any{
			"subnet": "172.16.0.0/29", "gateway_ip": gwIP, "gateway_mac": "5a:94:ef:e4:0c:dd",
			"host_ip": "172.16.0.6", "mtu": 1500,
			"static_leases": map[string]string{guestIP: guestMAC},
			"forwards":      []map[string]string{{"host": r.forward, "guest": guestIP + ":8080"}},
		},
	})
	b := r.start("B", "-takeover")
	ctl.SetDeadline(time.Now().Add(10 * time.Second))
	c, err := ctl.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	rd := bufio.NewReader(c)
	if line, _ := rd.ReadString('\n'); line != "handover 1\n" {
		t.Fatalf("B said %q", line)
	}
	if _, _, err := c.WriteMsgUnix(append(state, '\n'), syscall.UnixRights(fds...), nil); err != nil {
		t.Fatal(err)
	}
	if line, _ := rd.ReadString('\n'); line != "ready\n" {
		t.Fatalf("B said %q: %s", line, b.out)
	}
	fmt.Fprint(c, "commit\n")
	c.Close()
	err = exited(t, b, 10*time.Second)
	var ee *exec.ExitError
	if !errors.As(err, &ee) || !strings.Contains(b.out.String(), "did not hear") {
		t.Fatalf("B: %v: %s", err, b.out)
	}
	for _, f := range []string{"n.sock", "c.sock"} {
		if _, err := os.Stat(filepath.Join(r.dir, f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	for _, f := range []string{"pid", "pid.tmp"} {
		if _, err := os.Stat(filepath.Join(r.dir, f)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", f, err)
		}
	}
}
