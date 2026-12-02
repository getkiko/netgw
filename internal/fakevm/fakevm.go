// Package fakevm is a VM for tests, without a VM: a guest network stack
// (gVisor's netstack) behind a fake Lume, a unixgram socket that greets
// the gateway's vfkit socket ("VFKT") and then sends and receives Ethernet
// frames as datagrams, as Virtualization.framework's file-handle device
// does.
package fakevm

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// VM is a guest at IP (its MAC address MAC) whose router is the gateway.
type VM struct {
	Stack *stack.Stack
}

// Stack is a guest network stack at ip/prefix behind gateway gw, its
// frames on ch.
func Stack(t testing.TB, mac, ip, gw string) (*stack.Stack, *channel.Endpoint) {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		t.Fatal(err)
	}
	ch := channel.New(256, 1500, tcpip.LinkAddress(hw))
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := s.CreateNIC(1, ethernet.New(ch)); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(netip.MustParseAddr(ip).As4()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv4EmptySubnet,
		Gateway:     tcpip.AddrFrom4(netip.MustParseAddr(gw).As4()),
		NIC:         1,
	}})
	return s, ch
}

// Start connects a guest to the gateway's vfkit socket at vfkit, from a
// socket of its own at lume (short paths: macOS's are 104 bytes at most).
func Start(t testing.TB, vfkit, lume, mac, ip, gw string) *VM {
	s, ch := Stack(t, mac, ip, gw)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: lume, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	to := &net.UnixAddr{Name: vfkit, Net: "unixgram"}
	if _, err := conn.WriteTo([]byte("VFKT"), to); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			pkt := ch.ReadContext(ctx)
			if pkt == nil {
				return
			}
			frame := pkt.ToView().AsSlice()
			_, err := conn.WriteTo(frame, to)
			pkt.DecRef()
			if err != nil && ctx.Err() != nil {
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			frame := append([]byte(nil), buf[:n]...)
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
			ch.InjectInbound(0, pkt)
			pkt.DecRef()
		}
	}()
	t.Cleanup(func() { cancel(); conn.Close(); s.Close() })
	return &VM{Stack: s}
}

// DialTCP opens a TCP connection from the guest.
func (v *VM) DialTCP(dst netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, v.Stack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(dst.Addr().As4()),
		Port: dst.Port(),
	}, ipv4.ProtocolNumber)
}

// Echo has the guest echo what comes on TCP port.
func (v *VM) Echo(t testing.TB, port uint16) {
	ln, err := gonet.ListenTCP(v.Stack, tcpip.FullAddress{NIC: 1, Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						c.Write(buf[:n])
					}
					if err != nil {
						c.Close()
						return
					}
				}
			}()
		}
	}()
}
