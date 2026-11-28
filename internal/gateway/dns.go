package gateway

// The guest's resolver, on the gateway address (and any more DNS addresses
// of the configuration), port 53 (UDP and TCP).
//
// The gateway answers a few names itself and hands every other question to
// the exit: as DNS over TCP, through a CONNECT to the gateway's own address
// and port 53, which the exit (the VM's sing-box) takes as a question for
// its own DNS (a hijack-dns route rule). The exit's DNS servers and rules
// are the VM's; the gateway asks no resolver of its own, neither the host's
// nor one on the internet. Connections to the exit are kept, so a question
// costs no new handshake.
//
// Before an answer goes back, every address in it (A, AAAA, and the
// address hints of SVCB/HTTPS records) that the safety floor refuses on
// every port is removed, so a name that resolves to 127.0.0.1, the host
// address or a metadata address (DNS rebinding) never reaches the guest. A
// reverse lookup of such an address gets NXDOMAIN, and so do the cloud
// metadata names.
//
// Names are never logged.
//
// Two kinds of names are answered here and never leave the gateway:
//
//   - `host`: the machine that runs the VM, at the host address (only the
//     host ports answer there);
//   - `<space>.<tree>`: a member of the VM's own tree, at its tree address
//     (from the peers file). A name of another tree is not known here.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"github.com/trycua/cua/libs/cua/netgw/internal/policy"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks"
)

// dnsKeep is how many idle connections to the exit the resolver keeps.
const dnsKeep = 4

// Names that always get NXDOMAIN (cloud metadata).
var blockedNames = map[string]bool{
	"metadata.google.internal.":   true,
	"metadata.":                   true,
	"instance-data.":              true,
	"instance-data.ec2.internal.": true,
}

type resolver struct {
	g      *Gateway
	client *dns.Client
	// Where the questions go: the exit in force with its kept
	// connections. A question is asked of the one there when it came;
	// Reconfigure puts another in its place when the exit changes.
	up atomic.Pointer[dnsExit]
}

// dnsExit is the exit the resolver asks, with the connections it keeps.
type dnsExit struct {
	exit *socks.Proxy
	// where the CONNECT goes: the gateway's own address, port 53
	dst  netip.AddrPort
	pool chan *dns.Conn
	// closed: another exit is in force; a connection a question still had
	// is closed, not kept
	closed atomic.Bool
}

func (r *resolver) newDNSExit(exit *socks.Proxy) *dnsExit {
	return &dnsExit{
		exit: exit,
		dst:  netip.AddrPortFrom(netip.MustParseAddr(r.g.cfg.GatewayIP), 53),
		pool: make(chan *dns.Conn, dnsKeep),
	}
}

// close ends the kept connections, and those questions still being asked
// would keep.
func (u *dnsExit) close() {
	u.closed.Store(true)
	u.drop()
}

func (u *dnsExit) drop() {
	for {
		select {
		case c := <-u.pool:
			c.Close()
		default:
			return
		}
	}
}

func newResolver(g *Gateway) (*resolver, error) {
	r := &resolver{
		g:      g,
		client: &dns.Client{Net: "tcp", Timeout: 5 * time.Second},
	}
	r.up.Store(r.newDNSExit(g.exit()))
	mux := dns.HandlerFunc(r.serve)
	for _, ip := range append([]string{g.cfg.GatewayIP}, g.cfg.DNSIPs...) {
		addr := tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFrom4(netip.MustParseAddr(ip).As4()),
			Port: 53,
		}
		udpConn, err := gonet.DialUDP(g.stack, &addr, nil, ipv4.ProtocolNumber)
		if err != nil {
			return nil, err
		}
		tcpLn, err := gonet.ListenTCP(g.stack, addr, ipv4.ProtocolNumber)
		if err != nil {
			return nil, err
		}
		go func() {
			if err := (&dns.Server{PacketConn: udpConn, Handler: mux}).ActivateAndServe(); err != nil {
				log.Errorf("dns (udp): %v", err)
			}
		}()
		go func() {
			if err := (&dns.Server{Listener: tcpLn, Handler: mux}).ActivateAndServe(); err != nil {
				log.Errorf("dns (tcp): %v", err)
			}
		}()
	}
	return r, nil
}

func (r *resolver) serve(w dns.ResponseWriter, req *dns.Msg) {
	m := r.answer(req)
	size := dns.MinMsgSize
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		size = dns.MaxMsgSize
	}
	if e := req.IsEdns0(); e != nil {
		size = int(e.UDPSize())
	}
	m.Truncate(size)
	if err := w.WriteMsg(m); err != nil {
		log.Debugf("dns reply: %v", err)
	}
}

// answer resolves req and filters the reply.
func (r *resolver) answer(req *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	if len(req.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		return m
	}
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	if blockedNames[name] {
		m.Rcode = dns.RcodeNameError
		return m
	}
	if ip, ok := r.localName(name); ok {
		if q.Qclass == dns.ClassINET && q.Qtype == dns.TypeA && ip.IsValid() {
			hdr := dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5}
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: net.IP(ip.AsSlice())})
		} else if !ip.IsValid() {
			m.Rcode = dns.RcodeNameError
		}
		// Any other type: the name exists with no such record.
		return m
	}
	if q.Qtype == dns.TypePTR {
		if ip, ok := reverseAddr(name); ok {
			if strip, _ := r.strip(ip); strip {
				m.Rcode = dns.RcodeNameError
				return m
			}
		}
	}
	got, err := r.forward(r.up.Load(), req)
	if errors.Is(err, errNoExit) {
		// Reconfigure changed the exit meanwhile: ask the new one
		got, err = r.forward(r.up.Load(), req)
	}
	if err != nil {
		log.Debugf("dns: %v", err)
		m.Rcode = dns.RcodeServerFailure
		return m
	}
	got.Id = req.Id
	r.filter(got)
	return got
}

// HostName is the name a Space uses for the machine that runs it.
const HostName = "host."

// localName answers the names the gateway owns: `host` (an invalid
// address when this layout has no host address: NXDOMAIN) and the members
// of the VM's tree.
func (r *resolver) localName(name string) (netip.Addr, bool) {
	if name == HostName {
		if r.g.cfg.HostIP == "" {
			return netip.Addr{}, true
		}
		ip, err := netip.ParseAddr(r.g.cfg.HostIP)
		if err != nil {
			return netip.Addr{}, true
		}
		return ip, true
	}
	if r.g.tree != nil && strings.Count(strings.TrimSuffix(name, "."), ".") == 1 {
		if ip, ok := r.g.tree.Lookup(name); ok {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// forward asks the exit u, over a kept connection when there is one. A
// kept one the exit has closed since fails at once, and the next is tried,
// at last a new one.
func (r *resolver) forward(u *dnsExit, req *dns.Msg) (*dns.Msg, error) {
	for {
		var c *dns.Conn
		kept := true
		select {
		case c = <-u.pool:
		default:
			kept = false
			ctx, cancel := context.WithTimeout(context.Background(), r.client.Timeout)
			raw, err := r.g.dialExitOf(ctx, u.exit, u.dst)
			cancel()
			if err != nil {
				r.g.exitFailed(err, policy.TCP, u.dst)
				return nil, err
			}
			c = &dns.Conn{Conn: raw}
		}
		resp, _, err := r.client.ExchangeWithConn(req, c)
		if err == nil {
			if u.closed.Load() {
				c.Close() // another exit is in force
				return resp, nil
			}
			select {
			case u.pool <- c:
				// close may have emptied the pool between the check and
				// here: it marks the exit closed first, so one of the two
				// sees the other
				if u.closed.Load() {
					u.drop()
				}
			default:
				c.Close()
			}
			return resp, nil
		}
		c.Close()
		var ne net.Error
		if !kept || errors.As(err, &ne) && ne.Timeout() {
			// a kept connection the exit closed fails at once; one that
			// timed out was asked, and the next would be asked again
			return nil, err
		}
	}
}

// strip asks the floor whether an answer of ip is removed.
func (r *resolver) strip(ip netip.Addr) (bool, string) {
	return r.g.floor.Load().StripAnswer(&r.g.network, ip)
}

// filter removes the refused addresses from every section of m.
func (r *resolver) filter(m *dns.Msg) {
	m.Answer = r.filterRRs(m.Answer)
	m.Ns = r.filterRRs(m.Ns)
	m.Extra = r.filterRRs(m.Extra)
}

func (r *resolver) filterRRs(rrs []dns.RR) []dns.RR {
	out := rrs[:0]
	for _, rr := range rrs {
		keep := true
		switch v := rr.(type) {
		case *dns.A:
			keep = r.keep(v.A)
		case *dns.AAAA:
			keep = r.keep(v.AAAA)
		case *dns.SVCB:
			v.Value = r.filterHints(v.Value)
		case *dns.HTTPS:
			v.Value = r.filterHints(v.Value)
		}
		if keep {
			out = append(out, rr)
		}
	}
	return out
}

func (r *resolver) filterHints(kvs []dns.SVCBKeyValue) []dns.SVCBKeyValue {
	out := kvs[:0]
	for _, kv := range kvs {
		switch h := kv.(type) {
		case *dns.SVCBIPv4Hint:
			h.Hint = r.keepIPs(h.Hint)
			if len(h.Hint) == 0 {
				continue
			}
		case *dns.SVCBIPv6Hint:
			h.Hint = r.keepIPs(h.Hint)
			if len(h.Hint) == 0 {
				continue
			}
		}
		out = append(out, kv)
	}
	return out
}

func (r *resolver) keepIPs(ips []net.IP) []net.IP {
	out := ips[:0]
	for _, ip := range ips {
		if r.keep(ip) {
			out = append(out, ip)
		}
	}
	return out
}

func (r *resolver) keep(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	if strip, reason := r.strip(a); strip {
		if r.g.said.allow("stripped " + reason + " " + a.Unmap().String()) {
			log.Infof("dns answer %s removed: %s", a.Unmap(), reason)
		}
		return false
	}
	return true
}

// reverseAddr parses a reverse-lookup name (in-addr.arpa, ip6.arpa).
func reverseAddr(name string) (netip.Addr, bool) {
	name = strings.TrimSuffix(name, ".")
	if s, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		parts := strings.Split(s, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		for i, j := 0, 3; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		a, err := netip.ParseAddr(strings.Join(parts, "."))
		return a, err == nil
	}
	if s, ok := strings.CutSuffix(name, ".ip6.arpa"); ok {
		nibbles := strings.Split(s, ".")
		if len(nibbles) != 32 {
			return netip.Addr{}, false
		}
		var b strings.Builder
		for i := 31; i >= 0; i-- {
			b.WriteString(nibbles[i])
			if i%4 == 0 && i != 0 {
				b.WriteByte(':')
			}
		}
		a, err := netip.ParseAddr(b.String())
		return a, err == nil
	}
	return netip.Addr{}, false
}
