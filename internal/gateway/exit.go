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
	"net/netip"
	"slices"
	"time"

	"github.com/miekg/dns"
	log "github.com/sirupsen/logrus"

	"github.com/trycua/cua/libs/cua/netgw/internal/events"
	"github.com/trycua/cua/libs/cua/netgw/internal/policy"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks"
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
	if g.exit == nil {
		return ""
	}
	return g.exit.String()
}

// viaExit reports whether an allowed connection to dst leaves through the
// exit.
func (g *Gateway) viaExit(v policy.Verdict, dst netip.Addr) bool {
	if g.exit == nil || v.ToHostLoopback {
		return false
	}
	return !g.local(dst)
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
	if err == nil {
		return
	}
	var refused *socks.Refused
	// 7: the proxy has no such command (no UDP): the exit cannot carry it.
	if errors.As(err, &refused) && refused.Code != 7 {
		return
	}
	g.events.Emit(events.ExitFailed, ReasonExit, string(proto), netip.AddrPortFrom(dst, port))
	log.Warnf("exit %s: %v", g.exit, err)
}

// udpDownFor is how long questions go straight to TCP after the exit
// carried one over TCP that it gave no answer to over UDP: many proxies
// take UDP ASSOCIATE and relay nothing, and each question would wait for
// the UDP timeout first.
const udpDownFor = 5 * time.Minute

// exchangeViaExit asks name server ns through the exit: over UDP, and
// over TCP when the answer was cut short or UDP got none.
func (r *resolver) exchangeViaExit(req *dns.Msg, ns string) (*dns.Msg, error) {
	dst, err := netip.ParseAddrPort(ns)
	if err != nil {
		return nil, err
	}
	var resp *dns.Msg
	tryUDP := time.Now().UnixNano() >= r.udpDown.Load()
	if tryUDP {
		ctx, cancel := context.WithTimeout(context.Background(), r.client.Timeout)
		u, uerr := r.g.exit.DialUDP(ctx, dst)
		cancel()
		if uerr == nil {
			resp, _, uerr = r.client.ExchangeWithConn(req, &dns.Conn{Conn: u, UDPSize: udpSize(req)})
			u.Close()
		}
		if uerr != nil {
			resp = nil
		} else if resp != nil && !resp.Truncated {
			return resp, nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.client.Timeout)
	defer cancel()
	c, err := r.g.exit.Dial(ctx, dst)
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
		r.udpDown.Store(time.Now().Add(udpDownFor).UnixNano())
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
