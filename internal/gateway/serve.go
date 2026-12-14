package gateway

// Serving a gateway on its endpoints: the VM's network device (the vfkit
// socket), the control socket and the published ports. A server can pause
// and hand them to a new gateway (handover.go), or take them back when the
// new one does not take them.

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/transport"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	log "github.com/sirupsen/logrus"

	"github.com/getkiko/netgw/internal/config"
)

// Endpoints are where a gateway is reached: listened on by a gateway that
// starts, or taken over from the one it replaces (TakeOver).
type Endpoints struct {
	// Vfkit is the socket the VM's network device sends its frames to
	// (bound at listen.vfkit). Nil: no device (tests).
	Vfkit *net.UnixConn
	// Peer is the device's address: nil until its greeting ("VFKT") says
	// it.
	Peer *net.UnixAddr
	// Control is the control socket's listener (nil: none).
	Control net.Listener
	// Forwards are the forwards' listeners taken over, by host address
	// (netip.AddrPort's String); the others are listened on, and those the
	// configuration has not are closed.
	Forwards map[string]net.Listener
}

// Outcome is how a server ended.
type Outcome int

const (
	// Stopped: Wait's context ended.
	Stopped Outcome = iota
	// VMGone: the VM's network device disconnected.
	VMGone
	// HandedOver: another gateway serves the endpoints now; they are its
	// own (nothing is to be removed).
	HandedOver
	// Failed: the device's greeting could not be read (Err says why).
	Failed
)

// Server serves a gateway on its endpoints (Start).
type Server struct {
	g      *Gateway
	ctx    context.Context
	cancel context.CancelFunc

	mu sync.Mutex
	// sock is the vfkit socket in use, vf the device's connection on it
	// (nil until the greeting)
	sock    *net.UnixConn
	vf      *vfkitConn
	control net.Listener
	// paused is set while the device's frames are not read (a handover)
	paused *pause

	// one handover at a time; the end waits for one in progress
	handing sync.Mutex

	end      sync.Once
	finished chan struct{}
	outcome  Outcome
	err      error
}

type pause struct {
	// closed when the device's loop no longer reads
	stopped chan struct{}
	// true: read again (on the server's socket in use); false: end
	next chan bool
}

// Start serves g on ep: the forwards listen (or go on with the listeners
// of ep; one that cannot listen is logged, and said by "forwards"), the
// control socket answers, the device's frames are read, and the gateway
// connects to the exit.
func (g *Gateway) Start(ep Endpoints) (*Server, error) {
	g.reconf.Lock()
	list, err := config.ParseForwards(g.network.Subnet, g.cfg.Forwards)
	if err == nil {
		g.fw = g.newForwards(list, ep.Forwards)
	}
	g.reconf.Unlock()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{g: g, ctx: ctx, cancel: cancel, sock: ep.Vfkit, control: ep.Control, finished: make(chan struct{})}
	if ep.Vfkit != nil && ep.Peer != nil {
		s.vf = &vfkitConn{UnixConn: ep.Vfkit, peer: ep.Peer}
	}
	if ep.Control != nil {
		go s.serveControl(ep.Control)
	}
	if ep.Vfkit != nil {
		go s.serveVfkit()
	}
	// the exit, from now on (a gateway taking another over connects once
	// it serves: the exit's peer is the last that connected)
	g.kiko.start()
	return s, nil
}

// Wait returns when the server ends: ctx ended, the VM disconnected, or
// the endpoints were handed over. Unless handed over, the endpoints are
// closed (their files are the caller's to remove).
func (s *Server) Wait(ctx context.Context) Outcome {
	select {
	case <-ctx.Done():
		// a handover in progress ends first: its endpoints may be
		// another gateway's by then
		s.handing.Lock()
		s.finish(Stopped)
		s.handing.Unlock()
	case <-s.finished:
	}
	s.cancel()
	s.g.kiko.halt()
	if s.outcome != HandedOver {
		s.g.reconf.Lock()
		s.g.fw.close()
		s.g.reconf.Unlock()
		s.mu.Lock()
		if s.sock != nil {
			s.sock.Close()
		}
		if s.control != nil {
			s.control.Close()
		}
		s.mu.Unlock()
	}
	return s.outcome
}

func (s *Server) finish(o Outcome) {
	s.end.Do(func() {
		s.outcome = o
		close(s.finished)
	})
}

func (s *Server) fail(err error) {
	s.end.Do(func() {
		s.outcome, s.err = Failed, err
		close(s.finished)
	})
}

// Err is why the server Failed.
func (s *Server) Err() error { return s.err }

func (s *Server) ended() bool {
	select {
	case <-s.finished:
		return true
	default:
		return false
	}
}

// serveVfkit reads the device's frames until it disconnects, waiting
// while paused.
func (s *Server) serveVfkit() {
	s.mu.Lock()
	sock, vf := s.sock, s.vf
	s.mu.Unlock()
	if vf == nil {
		// the device's greeting says where it is
		c, err := transport.AcceptVfkit(sock)
		if err != nil {
			if s.ctx.Err() == nil {
				s.fail(fmt.Errorf("vfkit: %w", err))
			}
			return
		}
		peer, ok := c.RemoteAddr().(*net.UnixAddr)
		if !ok {
			s.fail(fmt.Errorf("vfkit: the device's address is %v", c.RemoteAddr()))
			return
		}
		s.mu.Lock()
		s.vf = &vfkitConn{UnixConn: sock, peer: peer}
		s.mu.Unlock()
	}
	for {
		s.mu.Lock()
		vf := s.vf
		s.mu.Unlock()
		err := s.g.sw.Accept(s.ctx, vf, types.VfkitProtocol)
		s.mu.Lock()
		p := s.paused
		s.mu.Unlock()
		if p != nil {
			close(p.stopped)
			if <-p.next {
				continue
			}
			return
		}
		if s.ctx.Err() == nil {
			if err != nil {
				log.Warnf("vfkit connection ended: %v", err)
			}
			// The VM is gone: so is its network.
			s.finish(VMGone)
		}
		return
	}
}

// serveControl answers on ln until it closes, one request per connection
// (control.go; "handover", handover.go).
func (s *Server) serveControl(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			r := bufio.NewReader(c)
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSpace(line)
			if arg, ok := strings.CutPrefix(line, "handover "); ok {
				s.handOver(c, r, strings.TrimSpace(arg))
				return
			}
			fmt.Fprintln(c, s.g.probe(line))
		}()
	}
}

// vfkitConn is the device's connection on the vfkit socket: frames are
// sent to the device's address (the socket is not connected; the device
// said its address in its greeting, or the gateway taken over said it).
type vfkitConn struct {
	*net.UnixConn
	peer *net.UnixAddr
}

func (c *vfkitConn) RemoteAddr() net.Addr { return c.peer }

func (c *vfkitConn) Write(b []byte) (int, error) { return c.WriteTo(b, c.peer) }
