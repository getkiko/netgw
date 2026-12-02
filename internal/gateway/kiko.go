package gateway

// The exit's side: the gateway is the peer of a packet inbound (Kiko's
// core's "packet") at the socket of config.Exit. It connects, both say the
// hello ("KPKT" and the version, 1), and then each way each IP packet is a
// frame: its length (2 bytes, big-endian) and the packet. The inbound
// serves one peer: the last that said its hello. A connection that ends
// is made again, after 50 ms and then up to a second between tries;
// meanwhile the guest's packets to the exit are dropped, as a link drops
// them (its connections time out or are retried; the inbound's own state
// is its own). Packets wait in a queue of their own; when it is full they
// are dropped.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	kikoMagic   = "KPKT"
	kikoVersion = 1
	// kikoQueue is how many packets wait for the exit.
	kikoQueue = 1024
)

var kikoHello = append([]byte(kikoMagic), kikoVersion)

// The tries to connect: the first again after kikoRetryMin, then twice as
// long each time, up to kikoRetryMax. Variables for tests.
var (
	kikoRetryMin     = 50 * time.Millisecond
	kikoRetryMax     = time.Second
	kikoHelloTimeout = 5 * time.Second
)

// kikoPeer is the gateway's connection to the exit.
type kikoPeer struct {
	g    *Gateway
	path atomic.Pointer[string]
	// frames for the exit, each its length and a packet
	queue chan *[]byte
	// live: connected, the hellos said
	live atomic.Bool

	mu sync.Mutex
	// stop ends the connection's loop (nil: not running); stopped closes
	// once it ended
	stop, stopped chan struct{}
	// conn is the connection now (kick ends it: a new path)
	conn net.Conn

	// connects counts the connections made (tests).
	connects atomic.Uint64
}

func newKikoPeer(g *Gateway, path string) *kikoPeer {
	p := &kikoPeer{g: g, queue: make(chan *[]byte, kikoQueue)}
	p.path.Store(&path)
	return p
}

var framePool = sync.Pool{New: func() any { b := make([]byte, 0, 2+2048); return &b }}

// send queues the guest's IP packet ip for the exit; it reports whether it
// was queued (not while there is no connection, nor when the queue is
// full).
func (p *kikoPeer) send(ip []byte) bool {
	if !p.live.Load() || len(ip) > 0xffff {
		return false
	}
	b := framePool.Get().(*[]byte)
	frame := append((*b)[:0], byte(len(ip)>>8), byte(len(ip)))
	frame = append(frame, ip...)
	*b = frame
	select {
	case p.queue <- b:
		return true
	default:
		framePool.Put(b)
		return false
	}
}

// start connects to the exit, and again whenever the connection ends,
// until stop.
func (p *kikoPeer) start() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stop != nil {
		return
	}
	p.stop, p.stopped = make(chan struct{}), make(chan struct{})
	go p.run(p.stop, p.stopped)
}

// halt ends the connection and does not make it again; it returns once
// it is closed.
func (p *kikoPeer) halt() {
	p.mu.Lock()
	stop, stopped := p.stop, p.stopped
	p.stop, p.stopped = nil, nil
	if stop != nil {
		close(stop)
	}
	if p.conn != nil {
		p.conn.Close()
	}
	p.mu.Unlock()
	if stopped != nil {
		<-stopped
	}
}

// setPath has the peer connect to the exit at path from now on.
func (p *kikoPeer) setPath(path string) {
	p.path.Store(&path)
	p.mu.Lock()
	if p.conn != nil {
		p.conn.Close()
	}
	p.mu.Unlock()
}

func (p *kikoPeer) run(stop, stopped chan struct{}) {
	defer close(stopped)
	wait := kikoRetryMin
	for {
		select {
		case <-stop:
			return
		default:
		}
		path := *p.path.Load()
		c, err := p.dial(path)
		if err == nil {
			p.mu.Lock()
			if p.stop != stop {
				// halted meanwhile
				p.mu.Unlock()
				c.Close()
				return
			}
			p.conn = c
			p.mu.Unlock()
			p.connects.Add(1)
			wait = kikoRetryMin
			log.Infof("exit: connected to %s", path)
			err = p.serve(c, stop)
			p.mu.Lock()
			p.conn = nil
			p.mu.Unlock()
			select {
			case <-stop:
				return
			default:
			}
			log.Warnf("exit %s: the connection ended (%v): connecting again", path, err)
			continue
		}
		if p.g.said.allow("exit dial " + err.Error()) {
			log.Warnf("exit %s: %v (the guest's packets to it are dropped until it answers)", path, err)
		}
		select {
		case <-stop:
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, kikoRetryMax)
	}
}

// dial connects to the exit at path and says the hellos.
func (p *kikoPeer) dial(path string) (net.Conn, error) {
	c, err := net.DialTimeout("unix", path, kikoHelloTimeout)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(kikoHelloTimeout))
	if _, err := c.Write(kikoHello); err != nil {
		c.Close()
		return nil, err
	}
	got := make([]byte, len(kikoHello))
	if _, err := io.ReadFull(c, got); err != nil {
		c.Close()
		return nil, err
	}
	if !bytes.Equal(got, kikoHello) {
		c.Close()
		return nil, errors.New("not a packet inbound of version 1")
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// serve carries the packets both ways on c until it ends or stop.
func (p *kikoPeer) serve(c net.Conn, stop chan struct{}) error {
	// what waited from before goes: the guest sent it to a connection
	// that ended
	for len(p.queue) > 0 {
		framePool.Put(<-p.queue)
	}
	p.live.Store(true)
	defer p.live.Store(false)
	readErr := make(chan error, 1)
	go func() {
		r := bufio.NewReaderSize(c, 64<<10)
		var n [2]byte
		buf := make([]byte, 0xffff)
		for {
			if _, err := io.ReadFull(r, n[:]); err != nil {
				readErr <- err
				return
			}
			ip := buf[:binary.BigEndian.Uint16(n[:])]
			if _, err := io.ReadFull(r, ip); err != nil {
				readErr <- err
				return
			}
			p.g.toGuest(ip)
		}
	}()
	w := bufio.NewWriterSize(c, 64<<10)
	defer c.Close()
	for {
		select {
		case <-stop:
			return errors.New("stopped")
		case err := <-readErr:
			return err
		case b := <-p.queue:
			_, err := w.Write(*b)
			framePool.Put(b)
			if err == nil && len(p.queue) == 0 {
				err = w.Flush()
			}
			if err != nil {
				return err
			}
		}
	}
}
