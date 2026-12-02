// Package fakekiko is a packet inbound for tests, as Kiko's core has one:
// it listens on a unix socket, takes the peer that says the hello ("KPKT"
// and 1; the last one is the live one) and feeds the IP packets of its
// frames (a 2-byte big-endian length, then the packet) to a network stack
// of its own, which answers for every address: TCP and UDP are echoed.
// Its answers go back to the live peer the same way.
package fakekiko

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var hello = []byte("KPKT\x01")

// Kiko is a fake packet inbound.
type Kiko struct {
	Path string
	t    testing.TB
	s    *stack.Stack
	ch   *channel.Endpoint

	mu    sync.Mutex
	ln    net.Listener
	live  net.Conn
	conns []net.Conn
	seen  []string
	// Hellos counts the peers that said their hello.
	hellos int
	// Raw: every packet a peer sent, as it came.
	raw [][]byte
}

// Start listens at path.
func Start(t testing.TB, path string) *Kiko {
	k := &Kiko{Path: path, t: t}
	k.ch = channel.New(1024, 65535, "")
	k.s = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := k.s.CreateNIC(1, k.ch); err != nil {
		t.Fatal(err)
	}
	k.s.SetSpoofing(1, true)
	k.s.SetPromiscuousMode(1, true)
	k.s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	k.s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(k.s, 0, 64, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		k.note("tcp", id.LocalAddress, id.LocalPort)
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		r.Complete(err != nil)
		if err != nil {
			return
		}
		c := gonet.NewTCPConn(&wq, ep)
		go func() { _, _ = io.Copy(c, c); c.Close() }()
	}).HandlePacket)
	k.s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(k.s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		k.note("udp", id.LocalAddress, id.LocalPort)
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		c := gonet.NewUDPConn(&wq, ep)
		go func() {
			buf := make([]byte, 65535)
			for {
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, from, err := c.ReadFrom(buf)
				if err != nil {
					c.Close()
					return
				}
				_, _ = c.WriteTo(buf[:n], from)
			}
		}()
		return true
	}).HandlePacket)
	go k.out()
	k.listen()
	t.Cleanup(k.Close)
	return k
}

func (k *Kiko) note(proto string, a tcpip.Address, port uint16) {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	k.mu.Lock()
	k.seen = append(k.seen, proto+" "+netip.AddrPortFrom(ip, port).String())
	k.mu.Unlock()
}

// Seen are the flows the inbound took ("tcp 1.2.3.4:80").
func (k *Kiko) Seen() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.seen...)
}

// Raw are the packets the peers sent.
func (k *Kiko) Raw() [][]byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([][]byte(nil), k.raw...)
}

// Hellos is how many peers said their hello.
func (k *Kiko) Hellos() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.hellos
}

// Live reports whether a peer is live.
func (k *Kiko) Live() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.live != nil
}

func (k *Kiko) listen() {
	ln, err := net.Listen("unix", k.Path)
	if err != nil {
		k.t.Fatal(err)
	}
	k.mu.Lock()
	k.ln = ln
	k.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go k.serve(c)
		}
	}()
}

func (k *Kiko) serve(c net.Conn) {
	defer c.Close()
	got := make([]byte, len(hello))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, hello) {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if _, err := c.Write(hello); err != nil {
		return
	}
	k.mu.Lock()
	if k.live != nil {
		k.live.Close()
	}
	k.live = c
	k.hellos++
	k.conns = append(k.conns, c)
	k.mu.Unlock()
	defer func() {
		k.mu.Lock()
		if k.live == c {
			k.live = nil
		}
		k.mu.Unlock()
	}()
	r := bufio.NewReader(c)
	var n [2]byte
	for {
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return
		}
		ip := make([]byte, binary.BigEndian.Uint16(n[:]))
		if _, err := io.ReadFull(r, ip); err != nil {
			return
		}
		k.mu.Lock()
		k.raw = append(k.raw, ip)
		k.mu.Unlock()
		if len(ip) > 0 && ip[0]>>4 == 4 {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(ip)})
			k.ch.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}
}

// out sends the stack's answers to the live peer.
func (k *Kiko) out() {
	for {
		pkt := k.ch.ReadContext(context.Background())
		if pkt == nil {
			return
		}
		ip := pkt.ToView().AsSlice()
		k.Send(ip)
		pkt.DecRef()
	}
}

// Send sends the IP packet ip to the live peer, as it is.
func (k *Kiko) Send(ip []byte) {
	frame := make([]byte, 2+len(ip))
	binary.BigEndian.PutUint16(frame, uint16(len(ip)))
	copy(frame[2:], ip)
	k.mu.Lock()
	live := k.live
	k.mu.Unlock()
	if live != nil {
		_, _ = live.Write(frame)
	}
}

// Kick ends the live peer's connection.
func (k *Kiko) Kick() {
	k.mu.Lock()
	if k.live != nil {
		k.live.Close()
	}
	k.mu.Unlock()
}

// Stop stops listening and ends the peers' connections (a core that
// stopped); Restart listens again.
func (k *Kiko) Stop() {
	k.mu.Lock()
	if k.ln != nil {
		k.ln.Close()
		k.ln = nil
	}
	for _, c := range k.conns {
		c.Close()
	}
	k.conns = nil
	k.mu.Unlock()
}

func (k *Kiko) Restart() { k.listen() }

// Close stops it for good.
func (k *Kiko) Close() {
	k.Stop()
	k.ch.Close()
	k.s.Close()
}
