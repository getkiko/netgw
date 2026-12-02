package socks_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/trycua/cua/libs/cua/netgw/internal/socks"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks/sockstest"
)

func tcpEcho(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
	return ln.Addr().String()
}

func udpEcho(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

var public = netip.MustParseAddrPort("93.184.216.34:443")

func TestParse(t *testing.T) {
	for _, bad := range []string{
		"", "127.0.0.1:1080", "http://127.0.0.1:1080", "socks5://127.0.0.1",
		"socks5://127.0.0.1:1080/path", "socks5://:secret@127.0.0.1:1080",
	} {
		if _, err := socks.Parse(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	p, err := socks.Parse("socks5://me:secret@proxy.example:1080")
	if err != nil {
		t.Fatal(err)
	}
	if s := p.String(); s != "socks5://me@proxy.example:1080" {
		t.Errorf("String() = %q", s)
	}
	// A password never ends up in an error.
	if _, err := socks.Parse("socks5://me:sec ret@[::1"); err == nil || strings.Contains(err.Error(), "sec") {
		t.Errorf("error: %v", err)
	}
}

func TestConnect(t *testing.T) {
	echo := tcpEcho(t)
	srv := sockstest.Start(t)
	srv.Map = func(string, netip.AddrPort) string { return echo }
	p, _ := socks.Parse("socks5://" + srv.Addr)
	c, err := p.Dial(ctx(t), public)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("echo: %q %v", line, err)
	}
	if seen := srv.Seen(); len(seen) != 1 || seen[0] != "tcp 93.184.216.34:443" {
		t.Fatalf("the proxy saw %v", seen)
	}
}

func TestPassword(t *testing.T) {
	echo := tcpEcho(t)
	srv := sockstest.Start(t)
	srv.User, srv.Pass = "me", "secret"
	srv.Map = func(string, netip.AddrPort) string { return echo }
	good, _ := socks.Parse("socks5://me:secret@" + srv.Addr)
	c, err := good.Dial(ctx(t), public)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	for _, u := range []string{"socks5://me:wrong@" + srv.Addr, "socks5://" + srv.Addr} {
		p, _ := socks.Parse(u)
		if _, err := p.Dial(ctx(t), public); !errors.Is(err, socks.ErrAuth) {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestRefusedDestination(t *testing.T) {
	srv := sockstest.Start(t)
	srv.Map = func(string, netip.AddrPort) string { return "" }
	p, _ := socks.Parse("socks5://" + srv.Addr)
	_, err := p.Dial(ctx(t), public)
	var refused *socks.Refused
	if !errors.As(err, &refused) || refused.Code != 4 {
		t.Fatalf("error: %v", err)
	}
}

func TestProxyThatNeverAnswers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p, _ := socks.Parse("socks5://" + ln.Addr().String())
	c, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.Dial(c, public); err == nil {
		t.Fatal("connected")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the deadline was not kept")
	}
}

func TestUDP(t *testing.T) {
	echo := udpEcho(t)
	srv := sockstest.Start(t)
	srv.Map = func(string, netip.AddrPort) string { return echo }
	p, _ := socks.Parse("socks5://" + srv.Addr)
	u, err := p.DialUDP(ctx(t), public)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	_ = u.SetDeadline(time.Now().Add(5 * time.Second))
	big := strings.Repeat("x", 1400)
	for _, msg := range []string{"one", big} {
		if n, err := u.Write([]byte(msg)); err != nil || n != len(msg) {
			t.Fatal(n, err)
		}
		buf := make([]byte, 2000)
		n, err := u.Read(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("echo: %d bytes, %v", n, err)
		}
	}
	if seen := srv.Seen(); len(seen) != 1 || seen[0] != "udp 93.184.216.34:443" {
		t.Fatalf("the proxy saw %v", seen)
	}
}

func TestUDPEndsWithTheAssociation(t *testing.T) {
	srv := sockstest.Start(t)
	p, _ := socks.Parse("socks5://" + srv.Addr)
	u, err := p.DialUDP(ctx(t), public)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	// Closing the flow's TCP connection from the proxy's side is all a
	// SOCKS5 server does to end an association; here the client does it.
	done := make(chan error, 1)
	go func() {
		_, err := u.Read(make([]byte, 16))
		done <- err
	}()
	u.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read after close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Read did not end")
	}
}

func TestUDPNotSupported(t *testing.T) {
	srv := sockstest.Start(t)
	srv.NoUDP = true
	p, _ := socks.Parse("socks5://" + srv.Addr)
	_, err := p.DialUDP(ctx(t), public)
	var refused *socks.Refused
	if !errors.As(err, &refused) || refused.Code != 7 {
		t.Fatalf("error: %v", err)
	}
}

// Against a real proxy, when NETGW_SOCKS_TEST names one
// (socks5://[user:password@]host:port): a DNS question to 1.1.1.1 over
// UDP and over TCP through it.
func TestRealProxy(t *testing.T) {
	raw := os.Getenv("NETGW_SOCKS_TEST")
	if raw == "" {
		t.Skip("NETGW_SOCKS_TEST is not set")
	}
	p, err := socks.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	server := netip.MustParseAddrPort("1.1.1.1:53")
	// one.one.one.one A, as bytes (the gateway has no DNS package)
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range []string{"one", "one", "one", "one"} {
		q = append(append(q, byte(len(l))), l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	check := func(ans []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		// the same ID, an answer, NOERROR, at least one answer record
		if len(ans) < 12 || ans[0] != 0x12 || ans[1] != 0x34 || ans[2]&0x80 == 0 || ans[3]&0x0f != 0 || ans[6]|ans[7] == 0 {
			t.Fatalf("no answer: % x", ans)
		}
	}
	t.Run("udp", func(t *testing.T) {
		u, err := p.DialUDP(ctx(t), server)
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		_ = u.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := u.Write(q); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		n, err := u.Read(buf)
		check(buf[:n], err)
	})
	t.Run("tcp", func(t *testing.T) {
		c, err := p.Dial(ctx(t), server)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write(append([]byte{0, byte(len(q))}, q...)); err != nil {
			t.Fatal(err)
		}
		var h [2]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			t.Fatal(err)
		}
		ans := make([]byte, int(h[0])<<8|int(h[1]))
		_, err = io.ReadFull(c, ans)
		check(ans, err)
	})
}
