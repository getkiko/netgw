package gateway

// The exit: a SOCKS5 proxy the guest's traffic to public addresses leaves
// through (config.Exit). The rules are asked first, as without an exit;
// what they allow is then made through the proxy instead of from the host:
// TCP with CONNECT, UDP with one UDP ASSOCIATE for each flow, and the
// resolver's questions to its upstream servers.
//
// It fails closed: when the proxy does not answer, the connection is
// refused and reported (events.ExitFailed). The host's own network is
// never used in its place.
//
// What does not go through it, because a proxy somewhere else cannot
// reach it or must not see it: the host address and the host's own
// addresses, private, link-local and shared addresses (the local network,
// when the rules open it), and the tree.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/miekg/dns"
	log "github.com/sirupsen/logrus"

	"github.com/trycua/cua/libs/cua/netgw/internal/events"
	"github.com/trycua/cua/libs/cua/netgw/internal/policy"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks"
	"github.com/trycua/cua/libs/cua/netgw/internal/tree"
)

// ReasonExit is the reason of an ExitFailed event.
const ReasonExit = "exit:unreachable"

// The DNS servers asked through the exit when the configuration names
// none: the host's own are often on its local network, where the proxy
// is not.
var exitDNS = []string{"1.1.1.1:53", "8.8.8.8:53"}

// 100.64.0.0/10: carrier-grade NAT, and overlay networks such as Tailscale.
var sharedRange = netip.MustParsePrefix("100.64.0.0/10")

// Exit is the exit without its password ("" when there is none).
func (g *Gateway) Exit() string {
	e := g.exit()
	if e == nil {
		return ""
	}
	return e.String()
}

// exit is the exit now (nil: none).
func (g *Gateway) exit() *socks.Proxy { return g.exitp.Load() }

// errNoExit: the exit was taken away between the decision to use it and
// the dial. The connection fails; the guest's next one goes the new way.
var errNoExit = errors.New("the exit was changed")

// dialExitOf dials through e, the exit a connection was decided with,
// while it is still the one in force.
func (g *Gateway) dialExitOf(ctx context.Context, e *socks.Proxy, dst netip.AddrPort) (net.Conn, error) {
	if e == nil || g.exit() != e {
		return nil, errNoExit
	}
	return e.Dial(ctx, dst)
}

func (g *Gateway) dialExitUDPOf(ctx context.Context, e *socks.Proxy, dst netip.AddrPort) (*socks.UDPConn, error) {
	if e == nil || g.exit() != e {
		return nil, errNoExit
	}
	return e.DialUDP(ctx, dst)
}

// viaExit reports whether an allowed connection to dst leaves through the
// exit.
func (g *Gateway) viaExit(v policy.Verdict, dst netip.Addr) bool {
	return g.viaExitOf(g.exit(), v, dst)
}

// viaExitOf is viaExit with e as the exit.
func (g *Gateway) viaExitOf(e *socks.Proxy, v policy.Verdict, dst netip.Addr) bool {
	if e == nil || v.ToHostLoopback {
		return false
	}
	return !g.local(dst)
}

// staleExit reports whether a connection to dst made with the exit e (nil:
// from the host), and known to the registry by now, went a way that is no
// longer the one in force. Reconfigure stores the new exit before it closes
// what the registry holds: a connection registered after that sees the new
// exit here.
func (g *Gateway) staleExit(e *socks.Proxy, dst netip.Addr) bool {
	return !g.local(dst) && !tree.Range.Contains(dst) && g.exit() != e
}

// local: an address of the host or of the networks around it.
func (g *Gateway) local(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() ||
		a.IsUnspecified() || sharedRange.Contains(a) {
		return true
	}
	if g.network.Subnet.Contains(a) {
		return true
	}
	return g.network.HostAddrs != nil && slices.Contains(g.network.HostAddrs(), a)
}

// exitFailed reports err when it is the exit's failure rather than the
// destination's: the proxy reached the gateway's request and answered it
// with a refusal for that destination is an ordinary failed connection.
func (g *Gateway) exitFailed(err error, proto policy.Proto, dst netip.Addr, port uint16) {
	if err == nil || errors.Is(err, errNoExit) {
		return
	}
	var refused *socks.Refused
	// 7: the proxy has no such command (no UDP): the exit cannot carry it.
	if errors.As(err, &refused) && refused.Code != 7 {
		return
	}
	g.events.Emit(events.ExitFailed, ReasonExit, string(proto), netip.AddrPortFrom(dst, port))
	log.Warnf("exit %s: %v", g.Exit(), err)
}

// udpDownFor is how long questions go straight to TCP after the exit
// carried one over TCP that it gave no answer to over UDP: many proxies
// take UDP ASSOCIATE and relay nothing, and each question would wait for
// the UDP timeout first.
const udpDownFor = 5 * time.Minute

// exchangeViaExit asks name server ns through the exit: over UDP, and
// over TCP when the answer was cut short or UDP got none.
func (r *resolver) exchangeViaExit(u *upstreams, req *dns.Msg, ns string) (*dns.Msg, error) {
	dst, err := netip.ParseAddrPort(ns)
	if err != nil {
		return nil, err
	}
	var resp *dns.Msg
	tryUDP := time.Now().UnixNano() >= u.udpDown.Load()
	if tryUDP {
		ctx, cancel := context.WithTimeout(context.Background(), r.client.Timeout)
		uc, uerr := u.exit.DialUDP(ctx, dst)
		cancel()
		if uerr == nil {
			resp, _, uerr = r.client.ExchangeWithConn(req, &dns.Conn{Conn: uc, UDPSize: udpSize(req)})
			uc.Close()
		}
		if uerr != nil {
			resp = nil
		} else if resp != nil && !resp.Truncated {
			return resp, nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.client.Timeout)
	defer cancel()
	c, err := u.exit.Dial(ctx, dst)
	if err != nil {
		r.g.exitFailed(err, policy.TCP, dst.Addr(), dst.Port())
		// A cut answer is still an answer: the guest asks again over TCP.
		if resp != nil {
			return resp, nil
		}
		return nil, err
	}
	defer c.Close()
	full, _, err := (&dns.Client{Net: "tcp", Timeout: r.client.Timeout}).ExchangeWithConn(req, &dns.Conn{Conn: c})
	if err != nil {
		if resp != nil {
			return resp, nil
		}
		return nil, err
	}
	if tryUDP && resp == nil {
		// TCP answered what UDP did not.
		u.udpDown.Store(time.Now().Add(udpDownFor).UnixNano())
	}
	return full, nil
}

// udpSize is the largest answer req takes over UDP.
func udpSize(req *dns.Msg) uint16 {
	if e := req.IsEdns0(); e != nil && e.UDPSize() >= dns.MinMsgSize {
		return e.UDPSize()
	}
	return dns.MinMsgSize
}
