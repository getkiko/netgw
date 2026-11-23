// Package socks is a SOCKS5 client (RFC 1928, RFC 1929) for the gateway's
// exit: TCP through CONNECT and UDP through UDP ASSOCIATE, to destinations
// given by address (the gateway resolves names itself).
package socks

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"time"
)

const (
	version5 = 5

	authNone     = 0
	authPassword = 2
	authRefused  = 0xff

	cmdConnect   = 1
	cmdAssociate = 3

	atypIPv4   = 1
	atypDomain = 3
	atypIPv6   = 4
)

// Proxy is a SOCKS5 server.
type Proxy struct {
	addr string
	user string
	pass string
	auth bool
}

// Parse reads socks5://[user:password@]host:port.
func Parse(raw string) (*Proxy, error) {
	u, err := url.Parse(raw)
	if err != nil {
		// Not the error's text: it repeats the URL, password included.
		return nil, errors.New("not a URL")
	}
	if u.Scheme != "socks5" {
		return nil, fmt.Errorf("scheme %q: only socks5", u.Scheme)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return nil, errors.New("a host and a port (socks5://host:port)")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("only a host and a port (socks5://host:port)")
	}
	p := &Proxy{addr: net.JoinHostPort(u.Hostname(), u.Port())}
	if u.User != nil {
		p.user = u.User.Username()
		p.pass, _ = u.User.Password()
		p.auth = true
		if len(p.user) == 0 || len(p.user) > 255 || len(p.pass) > 255 {
			return nil, errors.New("user name of 1 to 255 bytes, password of at most 255")
		}
	}
	return p, nil
}

// String is the proxy without its password.
func (p *Proxy) String() string {
	if p.auth {
		return "socks5://" + url.User(p.user).String() + "@" + p.addr
	}
	return "socks5://" + p.addr
}

// Refused is the proxy's own answer to a request: it was reached and said
// no (the destination is unreachable, the command is not supported, ...).
type Refused struct {
	Code byte
}

func (e *Refused) Error() string {
	text := [...]string{
		1: "general failure",
		2: "not allowed by its rules",
		3: "network unreachable",
		4: "host unreachable",
		5: "connection refused",
		6: "TTL expired",
		7: "command not supported",
		8: "address type not supported",
	}
	if int(e.Code) < len(text) && text[e.Code] != "" {
		return "socks5: " + text[e.Code]
	}
	return fmt.Sprintf("socks5: reply %d", e.Code)
}

// Dial opens a TCP connection to dst through the proxy.
func (p *Proxy) Dial(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	c, _, err := p.request(ctx, cmdConnect, dst)
	return c, err
}

// DialUDP opens a UDP flow to dst through the proxy: Write sends one
// datagram to dst, Read returns the next datagram from dst. The flow ends
// when it is closed or the proxy ends the association.
func (p *Proxy) DialUDP(ctx context.Context, dst netip.AddrPort) (*UDPConn, error) {
	// The address the datagrams will come from is not known yet: zeros.
	zero := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	ctrl, relay, err := p.request(ctx, cmdAssociate, zero)
	if err != nil {
		return nil, err
	}
	raddr, err := relayAddr(ctrl, relay)
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	pc, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		ctrl.Close()
		return nil, fmt.Errorf("socks5: relay %s: %w", raddr, err)
	}
	u := &UDPConn{pc: pc, ctrl: ctrl, dst: dst, hdr: appendAddr([]byte{0, 0, 0}, dst)}
	// The association lives as long as the TCP connection that made it.
	go func() {
		_, _ = io.Copy(io.Discard, ctrl)
		u.Close()
	}()
	return u, nil
}

// relayAddr is where the datagrams go: the address the proxy named, or
// the proxy itself when it named none.
func relayAddr(ctrl net.Conn, bound bindAddr) (*net.UDPAddr, error) {
	if bound.host != "" {
		a, err := net.ResolveUDPAddr("udp", net.JoinHostPort(bound.host, fmt.Sprint(bound.port)))
		if err != nil {
			return nil, fmt.Errorf("socks5: relay %s: %w", bound.host, err)
		}
		return a, nil
	}
	ip := bound.ip
	if !ip.IsValid() || ip.IsUnspecified() {
		t, ok := ctrl.RemoteAddr().(*net.TCPAddr)
		if !ok {
			return nil, errors.New("socks5: no relay address")
		}
		ip, _ = netip.AddrFromSlice(t.IP)
		ip = ip.Unmap().WithZone(t.Zone)
	}
	if bound.port == 0 {
		return nil, errors.New("socks5: no relay port")
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, bound.port)), nil
}

// bindAddr is the address in a reply.
type bindAddr struct {
	ip   netip.Addr
	host string
	port uint16
}

// request connects to the proxy, authenticates and sends cmd for dst.
func (p *Proxy) request(ctx context.Context, cmd byte, dst netip.AddrPort) (net.Conn, bindAddr, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, bindAddr{}, err
	}
	if t, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(t)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	bound, err := p.handshake(c, cmd, dst)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		return nil, bindAddr{}, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, bound, nil
}

func (p *Proxy) handshake(c net.Conn, cmd byte, dst netip.AddrPort) (bindAddr, error) {
	hello := []byte{version5, 1, authNone}
	if p.auth {
		hello = []byte{version5, 2, authNone, authPassword}
	}
	if _, err := c.Write(hello); err != nil {
		return bindAddr{}, err
	}
	var b [2]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return bindAddr{}, fmt.Errorf("socks5: greeting: %w", err)
	}
	if b[0] != version5 {
		return bindAddr{}, errors.New("socks5: not a SOCKS5 server")
	}
	method := b[1]
	switch {
	case method == authNone:
	case method == authPassword && p.auth:
		req := append([]byte{1, byte(len(p.user))}, p.user...)
		req = append(append(req, byte(len(p.pass))), p.pass...)
		if _, err := c.Write(req); err != nil {
			return bindAddr{}, err
		}
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return bindAddr{}, fmt.Errorf("socks5: authentication: %w", err)
		}
		if b[1] != 0 {
			return bindAddr{}, ErrAuth
		}
	case method == authRefused && !p.auth:
		return bindAddr{}, fmt.Errorf("%w (it asks for a user name and password)", ErrAuth)
	default:
		return bindAddr{}, ErrAuth
	}
	if _, err := c.Write(appendAddr([]byte{version5, cmd, 0}, dst)); err != nil {
		return bindAddr{}, err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return bindAddr{}, fmt.Errorf("socks5: reply: %w", err)
	}
	if head[0] != version5 {
		return bindAddr{}, errors.New("socks5: not a SOCKS5 reply")
	}
	bound, err := readAddr(c, head[3])
	if err != nil {
		return bindAddr{}, fmt.Errorf("socks5: reply: %w", err)
	}
	if head[1] != 0 {
		return bindAddr{}, &Refused{Code: head[1]}
	}
	return bound, nil
}

// ErrAuth: the proxy refused the user name and password, or wants a way
// to authenticate this client has not.
var ErrAuth = errors.New("socks5: authentication refused")

func appendAddr(b []byte, a netip.AddrPort) []byte {
	ip := a.Addr().Unmap()
	if ip.Is4() {
		b = append(b, atypIPv4)
	} else {
		b = append(b, atypIPv6)
	}
	b = append(b, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, a.Port())
}

func readAddr(r io.Reader, atyp byte) (bindAddr, error) {
	var out bindAddr
	var buf [257]byte
	switch atyp {
	case atypIPv4:
		if _, err := io.ReadFull(r, buf[:4]); err != nil {
			return out, err
		}
		out.ip = netip.AddrFrom4([4]byte(buf[:4]))
	case atypIPv6:
		if _, err := io.ReadFull(r, buf[:16]); err != nil {
			return out, err
		}
		out.ip = netip.AddrFrom16([16]byte(buf[:16])).Unmap()
	case atypDomain:
		if _, err := io.ReadFull(r, buf[:1]); err != nil {
			return out, err
		}
		n := int(buf[0])
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return out, err
		}
		out.host = string(buf[:n])
	default:
		return out, fmt.Errorf("address type %d", atyp)
	}
	if _, err := io.ReadFull(r, buf[:2]); err != nil {
		return out, err
	}
	out.port = binary.BigEndian.Uint16(buf[:2])
	return out, nil
}

// UDPConn is one UDP flow through the proxy, to one destination.
type UDPConn struct {
	pc   *net.UDPConn
	ctrl net.Conn
	dst  netip.AddrPort
	hdr  []byte
	// Read's buffer: one reader at a time.
	buf  []byte
	once sync.Once
}

// maxDatagram is the largest datagram with its SOCKS5 header.
const maxDatagram = 65535

// Write sends b to the destination as one datagram.
func (u *UDPConn) Write(b []byte) (int, error) {
	pkt := make([]byte, 0, len(u.hdr)+len(b))
	pkt = append(append(pkt, u.hdr...), b...)
	if _, err := u.pc.Write(pkt); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Read returns the next datagram from the destination. Datagrams from
// anywhere else, fragments and malformed ones are dropped.
func (u *UDPConn) Read(b []byte) (int, error) {
	if u.buf == nil {
		u.buf = make([]byte, maxDatagram)
	}
	buf := u.buf
	for {
		n, err := u.pc.Read(buf)
		if err != nil {
			return 0, err
		}
		payload, from, ok := parseDatagram(buf[:n])
		if !ok {
			continue
		}
		// A proxy that names no source is taken at its word: the
		// association carries this one flow only.
		if from.Addr().IsValid() && !from.Addr().IsUnspecified() && from != u.dst {
			continue
		}
		return copy(b, payload), nil
	}
}

// parseDatagram splits a relayed datagram into its payload and source.
func parseDatagram(p []byte) (payload []byte, from netip.AddrPort, ok bool) {
	// RSV RSV FRAG ATYP: no fragments.
	if len(p) < 4 || p[2] != 0 {
		return nil, from, false
	}
	var ip netip.Addr
	rest := p[4:]
	switch p[3] {
	case atypIPv4:
		if len(rest) < 4 {
			return nil, from, false
		}
		ip = netip.AddrFrom4([4]byte(rest[:4]))
		rest = rest[4:]
	case atypIPv6:
		if len(rest) < 16 {
			return nil, from, false
		}
		ip = netip.AddrFrom16([16]byte(rest[:16])).Unmap()
		rest = rest[16:]
	case atypDomain:
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nil, from, false
		}
		rest = rest[1+int(rest[0]):]
	default:
		return nil, from, false
	}
	if len(rest) < 2 {
		return nil, from, false
	}
	return rest[2:], netip.AddrPortFrom(ip, binary.BigEndian.Uint16(rest[:2])), true
}

// ReadFrom is Read; the address is the destination's.
func (u *UDPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := u.Read(b)
	return n, net.UDPAddrFromAddrPort(u.dst), err
}

// WriteTo is Write: the flow has one destination.
func (u *UDPConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return u.Write(b)
}

// Close ends the flow and its association.
func (u *UDPConn) Close() error {
	u.once.Do(func() {
		u.pc.Close()
		u.ctrl.Close()
	})
	return nil
}

func (u *UDPConn) LocalAddr() net.Addr  { return u.pc.LocalAddr() }
func (u *UDPConn) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(u.dst) }

func (u *UDPConn) SetDeadline(t time.Time) error      { return u.pc.SetDeadline(t) }
func (u *UDPConn) SetReadDeadline(t time.Time) error  { return u.pc.SetReadDeadline(t) }
func (u *UDPConn) SetWriteDeadline(t time.Time) error { return u.pc.SetWriteDeadline(t) }
