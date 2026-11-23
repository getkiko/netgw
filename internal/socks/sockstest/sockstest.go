// Package sockstest is a small SOCKS5 server for tests: CONNECT and UDP
// ASSOCIATE, with an optional user name and password, that records what
// it was asked for and can send every destination somewhere else.
package sockstest

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
)

// Server is a running test proxy.
type Server struct {
	// Addr is host:port.
	Addr string
	// User and Pass, when set, are required.
	User, Pass string
	// Map, when set, says where a destination really goes ("" refuses
	// it with "host unreachable").
	Map func(proto string, dst netip.AddrPort) string
	// NoUDP answers UDP ASSOCIATE with "command not supported".
	NoUDP bool

	mu   sync.Mutex
	seen []string
	ln   net.Listener
}

// Start runs a proxy on the loopback until the test ends.
func Start(t testing.TB) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: ln.Addr().String(), ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

// Close stops taking connections.
func (s *Server) Close() { s.ln.Close() }

// Seen lists the requests so far: "tcp 1.2.3.4:80", "udp 1.2.3.4:53".
func (s *Server) Seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

func (s *Server) note(proto string, dst netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, proto+" "+dst.String())
}

func (s *Server) target(proto string, dst netip.AddrPort) string {
	if s.Map == nil {
		return dst.String()
	}
	return s.Map(proto, dst)
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	var b [262]byte
	if _, err := io.ReadFull(c, b[:2]); err != nil || b[0] != 5 {
		return
	}
	n := int(b[1])
	if _, err := io.ReadFull(c, b[:n]); err != nil {
		return
	}
	want := byte(0)
	if s.User != "" {
		want = 2
	}
	offered := false
	for _, m := range b[:n] {
		offered = offered || m == want
	}
	if !offered {
		_, _ = c.Write([]byte{5, 0xff})
		return
	}
	_, _ = c.Write([]byte{5, want})
	if want == 2 {
		if _, err := io.ReadFull(c, b[:2]); err != nil {
			return
		}
		ul := int(b[1])
		if _, err := io.ReadFull(c, b[:ul+1]); err != nil {
			return
		}
		user := string(b[:ul])
		pl := int(b[ul])
		if _, err := io.ReadFull(c, b[:pl]); err != nil {
			return
		}
		if user != s.User || string(b[:pl]) != s.Pass {
			_, _ = c.Write([]byte{1, 1})
			return
		}
		_, _ = c.Write([]byte{1, 0})
	}
	if _, err := io.ReadFull(c, b[:4]); err != nil || b[0] != 5 {
		return
	}
	cmd := b[1]
	var ip netip.Addr
	switch b[3] {
	case 1:
		if _, err := io.ReadFull(c, b[:4]); err != nil {
			return
		}
		ip = netip.AddrFrom4([4]byte(b[:4]))
	case 4:
		if _, err := io.ReadFull(c, b[:16]); err != nil {
			return
		}
		ip = netip.AddrFrom16([16]byte(b[:16]))
	default:
		reply(c, 8, netip.AddrPort{})
		return
	}
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return
	}
	dst := netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[:2]))
	switch cmd {
	case 1:
		s.note("tcp", dst)
		to := s.target("tcp", dst)
		if to == "" {
			reply(c, 4, netip.AddrPort{})
			return
		}
		out, err := net.Dial("tcp", to)
		if err != nil {
			reply(c, 5, netip.AddrPort{})
			return
		}
		defer out.Close()
		reply(c, 0, netip.AddrPort{})
		go func() { _, _ = io.Copy(out, c); out.Close() }()
		_, _ = io.Copy(c, out)
	case 3:
		if s.NoUDP {
			reply(c, 7, netip.AddrPort{})
			return
		}
		s.associate(c)
	default:
		reply(c, 7, netip.AddrPort{})
	}
}

func reply(c net.Conn, code byte, bound netip.AddrPort) {
	out := []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}
	if bound.IsValid() {
		copy(out[4:8], bound.Addr().AsSlice())
		binary.BigEndian.PutUint16(out[8:], bound.Port())
	}
	_, _ = c.Write(out)
}

// associate relays datagrams for one client until its TCP connection ends.
func (s *Server) associate(c net.Conn) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		reply(c, 1, netip.AddrPort{})
		return
	}
	defer relay.Close()
	// The address is left as zeros (the client uses the proxy's), the
	// port is the relay's.
	reply(c, 0, netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(relay.LocalAddr().(*net.UDPAddr).Port)))
	var mu sync.Mutex
	outs := map[netip.AddrPort]*net.UDPConn{}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, o := range outs {
			o.Close()
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, client, err := relay.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if n < 10 || buf[2] != 0 || buf[3] != 1 {
				continue
			}
			dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(buf[4:8])), binary.BigEndian.Uint16(buf[8:10]))
			mu.Lock()
			out := outs[dst]
			if out == nil {
				s.note("udp", dst)
				to := s.target("udp", dst)
				if to == "" {
					mu.Unlock()
					continue
				}
				raddr, err := net.ResolveUDPAddr("udp", to)
				if err != nil {
					mu.Unlock()
					continue
				}
				if out, err = net.DialUDP("udp", nil, raddr); err != nil {
					mu.Unlock()
					continue
				}
				outs[dst] = out
				go func() {
					back := make([]byte, 65535)
					hdr := append([]byte{0, 0, 0, 1}, dst.Addr().AsSlice()...)
					hdr = binary.BigEndian.AppendUint16(hdr, dst.Port())
					for {
						n, err := out.Read(back)
						if err != nil {
							return
						}
						_, _ = relay.WriteToUDPAddrPort(append(append([]byte(nil), hdr...), back[:n]...), client)
					}
				}()
			}
			mu.Unlock()
			_, _ = out.Write(buf[10:n])
		}
	}()
	_, _ = io.Copy(io.Discard, c)
}
