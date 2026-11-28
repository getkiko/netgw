package gateway

// The exit: the SOCKS5 server every connection the floor lets through goes
// to (config.Exit), TCP with CONNECT and UDP with one UDP ASSOCIATE for
// each flow. In Kiko Space it is the VM's sing-box on the host's loopback,
// which applies the VM's rules, answers its DNS (dns.go) and picks the way
// out (directly, a SOCKS5 proxy, a chain of proxies).
//
// It fails closed: when the exit does not answer, the connection is
// refused and logged. The host's own network is never used in its place.
//
// What does not go to it: the host address on the host ports (carried to
// the host's loopback, which a SOCKS5 server would refuse or misplace) and
// the tree.

import (
	"context"
	"errors"
	"net"
	"net/netip"

	log "github.com/sirupsen/logrus"

	"github.com/trycua/cua/libs/cua/netgw/internal/policy"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks"
)

// Exit is the exit without its password.
func (g *Gateway) Exit() string {
	e := g.exit()
	if e == nil {
		return ""
	}
	return e.String()
}

// exit is the exit now.
func (g *Gateway) exit() *socks.Proxy { return g.exitp.Load() }

// errNoExit: the exit was changed between the decision to use it and the
// dial. The connection fails; the guest's next one goes the new way.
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

// staleExit reports whether a connection made through the exit e, and
// known to the registry by now, went a way that is no longer the one in
// force. Reconfigure stores the new exit before it closes what the
// registry holds: a connection registered after that sees the new exit
// here.
func (g *Gateway) staleExit(e *socks.Proxy) bool {
	return g.exit() != e
}

// exitFailed logs err when it is the exit's failure rather than the
// destination's: an exit that was reached and refused the destination (its
// rules, an unreachable host) is an ordinary failed connection.
func (g *Gateway) exitFailed(err error, proto policy.Proto, dst netip.AddrPort) {
	if err == nil || errors.Is(err, errNoExit) {
		return
	}
	var refused *socks.Refused
	// 7: the exit has no such command (no UDP): it cannot carry it.
	if errors.As(err, &refused) && refused.Code != 7 {
		return
	}
	if g.said.allow("exit " + err.Error()) {
		log.Warnf("exit %s: %s %s: %v", g.Exit(), proto, dst, err)
	}
}
