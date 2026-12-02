package gateway

// The published ports (the configuration's forwards): a connection to a
// host address on the loopback is carried to a guest port. Host-initiated,
// so the floor does not apply. Their listeners are the gateway's own, so
// that they can be listened on anew or taken over from the gateway this
// one replaces (handover.go).

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/inetaf/tcpproxy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

type forwards struct {
	p *tcpproxy.Proxy
	// the listeners, by host address as the configuration says it
	mu  sync.Mutex
	lns map[string]net.Listener
}

// listenForwards serves the forwards of the configuration: on the
// listeners of inherited (by host address), on new ones for the others.
func (g *Gateway) listenForwards(inherited map[string]net.Listener) (*forwards, error) {
	f := &forwards{lns: map[string]net.Listener{}}
	if len(g.cfg.Forwards) == 0 {
		return f, nil
	}
	f.p = &tcpproxy.Proxy{ListenFunc: func(network, laddr string) (net.Listener, error) {
		ln := inherited[laddr]
		if ln == nil {
			var err error
			if ln, err = net.Listen(network, laddr); err != nil {
				return nil, err
			}
		}
		f.mu.Lock()
		f.lns[laddr] = ln
		f.mu.Unlock()
		return ln, nil
	}}
	for _, fw := range g.cfg.Forwards {
		guest, err := netip.ParseAddrPort(fw.Guest)
		if err != nil {
			return nil, fmt.Errorf("forward to %s: %w", fw.Guest, err)
		}
		to := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(guest.Addr().As4()), Port: guest.Port()}
		f.p.AddRoute(fw.Host, &tcpproxy.DialProxy{
			Addr: fw.Guest,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return gonet.DialContextTCP(ctx, g.stack, to, ipv4.ProtocolNumber)
			},
		})
	}
	if err := f.p.Start(); err != nil {
		return nil, fmt.Errorf("forward: %w", err)
	}
	return f, nil
}

// listener is the listener of the forward at host.
func (f *forwards) listener(host string) net.Listener {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lns[host]
}

// close stops listening (the connections accepted go on).
func (f *forwards) close() {
	if f != nil && f.p != nil {
		f.p.Close()
	}
}
