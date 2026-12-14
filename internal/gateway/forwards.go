package gateway

// The published ports (the configuration's forwards): a connection to a
// host address on the loopback is carried to a guest port. Host-initiated,
// so the floor does not apply. Their listeners are the gateway's own, so
// that they can be listened on anew or taken over from the gateway this
// one replaces (handover.go), and changed while the gateway runs
// (Reconfigure): an added forward listens, a removed one stops listening
// and its open connections close, the others stay as they are. A host
// port that cannot be listened on (another program has it) is logged and
// said by the control socket's "forwards" (control.go); the other forwards
// serve all the same, and the next reconfiguration tries it again.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/inetaf/tcpproxy"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"github.com/getkiko/netgw/internal/config"
)

// errInUse: another program listens on a forward's host port.
var errInUse = errors.New("another program listens there")

// forwardDialTimeout bounds a forward's connection to the guest.
const forwardDialTimeout = 10 * time.Second

// forwards are the forwards in force, in the configuration's order.
type forwards struct {
	g    *Gateway
	mu   sync.Mutex
	list []*fwd
	// closed: the listeners were closed (the server ended, or handed its
	// endpoints over); nothing listens again
	closed bool
	// prev are the forwards of the server before a handover that did not
	// happen (resume): their connections go on, and close as those of
	// these forwards do when one is removed or moved
	prev []*fwd
}

// adopt takes the connections of old's forwards, the server's before a
// handover that did not happen: they close with these forwards'.
func (f *forwards) adopt(old *forwards) {
	if old == nil {
		return
	}
	old.mu.Lock()
	prev := append(slices.Clone(old.list), old.prev...)
	old.mu.Unlock()
	f.mu.Lock()
	f.prev = append(f.prev, prev...)
	f.mu.Unlock()
}

// closePrev closes the connections of the earlier forwards at host. f.mu
// is held.
func (f *forwards) closePrev(host netip.AddrPort) {
	keep := f.prev[:0]
	for _, fw := range f.prev {
		if fw.host == host {
			fw.mu.Lock()
			fw.removed = true
			fw.mu.Unlock()
			fw.closeConns()
			continue
		}
		keep = append(keep, fw)
	}
	f.prev = keep
}

// fwd is one forward.
type fwd struct {
	host netip.AddrPort
	// ln is nil while the host port could not be listened on (err says
	// why); forwards.mu
	ln  net.Listener
	err error

	mu sync.Mutex
	// guest is where its connections go; it may change (Reconfigure)
	guest netip.AddrPort
	// the connections it carries, by key
	open map[uint64]*pair
	next uint64
	// removed: a connection accepted meanwhile is closed
	removed bool
}

// pair is a connection a forward carries: the host's and, once dialed,
// the guest's.
type pair struct {
	mu     sync.Mutex
	conns  []net.Conn
	closed bool
}

// add makes c one of p's, or closes it when p was closed.
func (p *pair) add(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		c.Close()
		return false
	}
	p.conns = append(p.conns, c)
	return true
}

func (p *pair) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, c := range p.conns {
		c.Close()
	}
}

// newForwards serves list: on the listeners of inherited (by host address,
// as netip.AddrPort says it) for those it has, on new ones for the others.
// The listeners of inherited that list has not are closed.
func (g *Gateway) newForwards(list []config.Published, inherited map[string]net.Listener) *forwards {
	f := &forwards{g: g}
	f.mu.Lock()
	defer f.mu.Unlock()
	taken := map[string]bool{}
	for _, p := range list {
		fw := &fwd{host: p.Host, guest: p.Guest, open: map[uint64]*pair{}}
		if ln := inherited[p.Host.String()]; ln != nil {
			fw.ln = ln
			taken[p.Host.String()] = true
			go f.serve(fw, ln)
		} else {
			f.listen(fw)
		}
		f.list = append(f.list, fw)
	}
	for host, ln := range inherited {
		if !taken[host] {
			log.Infof("forward %s: no longer in the configuration, closed", host)
			ln.Close()
		}
	}
	return f
}

// listen listens on fw's host address, and serves it; a failure is
// logged and kept in fw.err. f.mu is held.
func (f *forwards) listen(fw *fwd) bool {
	var ln net.Listener
	err := errInUse
	// (with SO_REUSEADDR, which Go sets, macOS lets a listener at
	// 127.0.0.1 in beside another program's at 0.0.0.0, and takes that
	// one's connections: a port that answers is another program's)
	if c, derr := net.DialTimeout("tcp", fw.host.String(), time.Second); derr == nil {
		c.Close()
	} else {
		ln, err = net.Listen("tcp", fw.host.String())
	}
	if err != nil {
		log.Warnf("forward %s: not listening, the other forwards serve: %v", fw.host, err)
		fw.ln, fw.err = nil, err
		return false
	}
	fw.ln, fw.err = ln, nil
	go f.serve(fw, ln)
	return true
}

// serve accepts on ln until it closes.
func (f *forwards) serve(fw *fwd, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// (out of descriptors, say): a moment, then again
			log.Warnf("forward %s: %v", fw.host, err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go f.carry(fw, c)
	}
}

// carry carries the host's connection c to fw's guest address.
func (f *forwards) carry(fw *fwd, c net.Conn) {
	p := &pair{}
	p.add(c)
	fw.mu.Lock()
	if fw.removed {
		fw.mu.Unlock()
		c.Close()
		return
	}
	fw.next++
	key, to := fw.next, fw.guest
	fw.open[key] = p
	fw.mu.Unlock()
	defer func() {
		fw.mu.Lock()
		delete(fw.open, key)
		fw.mu.Unlock()
	}()
	defer p.close()
	ctx, cancel := context.WithTimeout(context.Background(), forwardDialTimeout)
	guest, err := gonet.DialContextTCP(ctx, f.g.stack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(to.Addr().As4()),
		Port: to.Port(),
	}, ipv4.ProtocolNumber)
	cancel()
	if err != nil {
		log.Debugf("forward %s to %s: %v", fw.host, to, err)
		return
	}
	if !p.add(guest) {
		return
	}
	remote := tcpproxy.DialProxy{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return guest, nil
		},
	}
	remote.HandleConn(c)
}

// closeConns closes the connections fw carries.
func (fw *fwd) closeConns() {
	fw.mu.Lock()
	open := make([]*pair, 0, len(fw.open))
	for _, p := range fw.open {
		open = append(open, p)
	}
	fw.mu.Unlock()
	for _, p := range open {
		p.close()
	}
}

// update puts list in force: a forward no longer in it stops listening
// and its connections close; one whose guest address changed carries its
// new connections there, and its open ones close; a new one listens; one
// that could not listen tries again; the others stay as they are. It
// reports whether anything changed.
func (f *forwards) update(list []config.Published) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		// (handed over: the listeners are another gateway's)
		return false
	}
	changed := false
	was := map[netip.AddrPort]*fwd{}
	for _, fw := range f.list {
		was[fw.host] = fw
	}
	next := make([]*fwd, 0, len(list))
	for _, p := range list {
		fw := was[p.Host]
		delete(was, p.Host)
		if fw == nil {
			fw = &fwd{host: p.Host, guest: p.Guest, open: map[uint64]*pair{}}
			if f.listen(fw) {
				log.Infof("forward %s to %s: listening", fw.host, fw.guest)
			}
			changed = true
		} else {
			fw.mu.Lock()
			moved := fw.guest != p.Guest
			fw.guest = p.Guest
			fw.mu.Unlock()
			if moved {
				log.Infof("forward %s: to %s now", fw.host, p.Guest)
				fw.closeConns()
				f.closePrev(fw.host)
				changed = true
			}
			if fw.ln == nil && f.listen(fw) {
				log.Infof("forward %s to %s: listening", fw.host, p.Guest)
				changed = true
			}
		}
		next = append(next, fw)
	}
	for _, fw := range was {
		fw.mu.Lock()
		fw.removed = true
		fw.mu.Unlock()
		if fw.ln != nil {
			fw.ln.Close()
		}
		fw.closeConns()
		f.closePrev(fw.host)
		log.Infof("forward %s: removed", fw.host)
		changed = true
	}
	f.list = next
	return changed
}

// served are the forwards listening, in the configuration's order, with
// their listeners.
func (f *forwards) served() ([]config.Forward, []net.Listener) {
	if f == nil {
		return nil, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var fs []config.Forward
	var lns []net.Listener
	for _, fw := range f.list {
		if fw.ln == nil {
			continue
		}
		fw.mu.Lock()
		fs = append(fs, config.Forward{Host: fw.host.String(), Guest: fw.guest.String()})
		fw.mu.Unlock()
		lns = append(lns, fw.ln)
	}
	return fs, lns
}

// failed are the host addresses of the forwards that are not listening.
func (f *forwards) failed() []string {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, fw := range f.list {
		if fw.ln == nil {
			out = append(out, fw.host.String())
		}
	}
	return out
}

// close stops listening (the connections accepted go on): the server
// ended, or hands its endpoints over.
func (f *forwards) close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	for _, fw := range f.list {
		if fw.ln != nil {
			fw.ln.Close()
		}
	}
}
