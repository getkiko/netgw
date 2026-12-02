package gateway

// The exit's side: the gateway is the peer of a packet inbound (Kiko's
// core's "packet") at the socket of config.Exit. It connects, both say the
// hello ("KPKT" and the version, 1), and then each way each IP packet is a
// frame: its length (2 bytes, big-endian) and the packet. The inbound
// serves one peer: the last that said its hello. A connection that ends
// is made again at once when it served a second or more, else (and a
// connection that fails) after 50 ms and then up to a second between tries;
// meanwhile the guest's packets to the exit are dropped, as a link drops
// them (its connections time out or are retried; the inbound's own state
// is its own). Packets wait in a queue of their own; when it is full they
// are dropped.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip/header"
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
	// conn is the connection now, from its dial on (halt and setPath
	// close it)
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-stop
		cancel()
	}()
	wait := kikoRetryMin
	pause := func() bool {
		select {
		case <-stop:
			return false
		case <-time.After(wait):
		}
		wait = min(wait*2, kikoRetryMax)
		return true
	}
	for {
		select {
		case <-stop:
			return
		default:
		}
		path := *p.path.Load()
		c, err := p.dial(ctx, stop, path)
		if err == nil && *p.path.Load() != path {
			// setPath meanwhile: the new path at once
			p.drop(c)
			continue
		}
		if err == nil {
			p.connects.Add(1)
			log.Infof("exit: connected to %s", path)
			began := time.Now()
			err = p.serve(c, stop)
			p.drop(c)
			select {
			case <-stop:
				return
			default:
			}
			log.Warnf("exit %s: the connection ended (%v): connecting again", path, err)
			if time.Since(began) >= time.Second {
				// it served: again at once
				wait = kikoRetryMin
				continue
			}
			// one that ends at once (another peer taking the exit, say)
			// is not made again at once
			if !pause() {
				return
			}
			continue
		}
		if errors.Is(err, errHalted) {
			return
		}
		if p.g.said.allow("exit dial " + err.Error()) {
			log.Warnf("exit %s: %v (the guest's packets to it are dropped until it answers)", path, err)
		}
		if !pause() {
			return
		}
	}
}

// errHalted: halt came during a dial.
var errHalted = errors.New("halted")

// drop forgets the connection c (closed).
func (p *kikoPeer) drop(c net.Conn) {
	c.Close()
	p.mu.Lock()
	if p.conn == c {
		p.conn = nil
	}
	p.mu.Unlock()
}

// dial connects to the exit at path and says the hellos; the connection
// is the peer's from its making on, so that halt (or setPath) ends it
// during the hellos too.
func (p *kikoPeer) dial(ctx context.Context, stop chan struct{}, path string) (net.Conn, error) {
	var d net.Dialer
	dctx, cancel := context.WithTimeout(ctx, kikoHelloTimeout)
	defer cancel()
	c, err := d.DialContext(dctx, "unix", path)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errHalted
		}
		return nil, err
	}
	p.mu.Lock()
	if p.stop != stop {
		// halted meanwhile
		p.mu.Unlock()
		c.Close()
		return nil, errHalted
	}
	p.conn = c
	p.mu.Unlock()
	_ = c.SetDeadline(time.Now().Add(kikoHelloTimeout))
	if _, err := c.Write(kikoHello); err != nil {
		p.drop(c)
		return nil, p.why(ctx, err)
	}
	got := make([]byte, len(kikoHello))
	if _, err := io.ReadFull(c, got); err != nil {
		p.drop(c)
		return nil, p.why(ctx, err)
	}
	if !bytes.Equal(got, kikoHello) {
		p.drop(c)
		return nil, errors.New("not a packet inbound of version 1")
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func (p *kikoPeer) why(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return errHalted
	}
	return err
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
		// room for the Ethernet header before each packet (toGuest)
		buf := make([]byte, header.EthernetMinimumSize+0xffff)
		for {
			if _, err := io.ReadFull(r, n[:]); err != nil {
				readErr <- err
				return
			}
			frame := buf[:header.EthernetMinimumSize+int(binary.BigEndian.Uint16(n[:]))]
			if _, err := io.ReadFull(r, frame[header.EthernetMinimumSize:]); err != nil {
				readErr <- err
				return
			}
			p.g.toGuest(frame)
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
