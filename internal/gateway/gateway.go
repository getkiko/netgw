// Copyright The gvisor-tap-vsock Authors.
// Copyright Cua AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License. You may obtain a
// copy of the License at http://www.apache.org/licenses/LICENSE-2.0 (also in
// libs/cua/netgw/LICENSES/Apache-2.0-gvisor-tap-vsock.txt).
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//
// MODIFIED: adapted from gvisor-tap-vsock v0.9.0,
// pkg/virtualnetwork/virtualnetwork.go and pkg/virtualnetwork/services.go.
// Changes by Cua: the stack's TCP and UDP handlers are the policy-checked
// forwarders of this package (no NAT table, no ICMP forwarder, no HTTP
// API; port forwards come from the configuration only), and DHCP is
// optional.
// Changes by Kiko Space: what the safety floor lets through goes to the
// exit (a SOCKS5 server that applies the VM's rules), the guest's DNS to
// the gateway's address included: the gateway has no DNS service.

// Package gateway is the Cua network gateway: a user-mode network (gVisor's
// netstack, through gvisor-tap-vsock's switch, link and DHCP) for one VM,
// where every connection the guest opens is checked against the safety
// floor (policy package) and then made through the exit (exit.go), which
// applies the VM's own rules.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/services/forwarder"
	"github.com/containers/gvisor-tap-vsock/pkg/tap"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	log "github.com/sirupsen/logrus"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/policy"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks"
)

// Gateway is one VM's network.
type Gateway struct {
	cfg     *config.Config
	stack   *stack.Stack
	sw      *tap.Switch
	network policy.Network
	// The safety floor in force; it can be changed while the gateway runs
	// (reconfigure.go).
	floor atomic.Pointer[policy.Floor]
	conns *registry
	// Refusals and failures, logged at most once in a while each.
	said  *limiter
	ports *forwarder.PortsForwarder
	pool  *tap.IPPool
	// Where every connection the floor lets through goes. It can be
	// changed while the gateway runs (reconfigure.go).
	exitp atomic.Pointer[socks.Proxy]
	// Reconfigure, one at a time.
	reconf sync.Mutex

	// HostLoopback is where a connection to the host address goes on a
	// host port (127.0.0.1; tests change it).
	HostLoopback netip.Addr

	dialTimeout time.Duration
}

// New builds the network of cfg. The floor is checked on every new
// connection; a change of it (Reconfigure) also closes the open
// connections it no longer allows.
func New(cfg *config.Config) (*Gateway, error) {
	subnet := netip.MustParsePrefix(cfg.Subnet)
	pool, err := tap.NewIPPool(cfg.Subnet)
	if err != nil {
		return nil, fmt.Errorf("subnet: %w", err)
	}
	if err := pool.Reserve(cfg.GatewayIP, cfg.GatewayMAC); err != nil {
		return nil, fmt.Errorf("gateway address: %w", err)
	}
	for ip, mac := range cfg.StaticLeases {
		if err := pool.Reserve(ip, mac); err != nil {
			return nil, fmt.Errorf("static lease %s: %w", ip, err)
		}
	}
	var virtualIPs []string
	var hostIP netip.Addr
	if cfg.HostIP != "" {
		hostIP = netip.MustParseAddr(cfg.HostIP)
		// (another address than the gateway's: config.Check)
		virtualIPs = append(virtualIPs, cfg.HostIP)
		// Never leased: it stands for the host.
		if err := pool.Reserve(cfg.HostIP, "reserved:host"); err != nil {
			return nil, fmt.Errorf("host address: %w", err)
		}
	}
	link, err := tap.NewLinkEndpoint(false, uint32(cfg.MTU), cfg.GatewayMAC, cfg.GatewayIP, virtualIPs)
	if err != nil {
		return nil, fmt.Errorf("link: %w", err)
	}
	sw := tap.NewSwitch(false)
	link.Connect(sw)
	sw.Connect(link)

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := s.CreateNIC(1, link); err != nil {
		return nil, errors.New(err.String())
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(netip.MustParseAddr(cfg.GatewayIP).As4()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return nil, errors.New(err.String())
	}
	// Spoofing and promiscuous mode: the stack answers for every
	// destination, so the forwarders see each connection the guest opens.
	s.SetSpoofing(1, true)
	s.SetPromiscuousMode(1, true)
	sub, err := tcpip.NewSubnet(
		tcpip.AddrFrom4(subnet.Masked().Addr().As4()),
		tcpip.MaskFromBytes(net.CIDRMask(subnet.Bits(), 32)),
	)
	if err != nil {
		return nil, fmt.Errorf("subnet: %w", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: sub, NIC: 1}})

	g := &Gateway{
		cfg:   cfg,
		stack: s,
		sw:    sw,
		network: policy.Network{
			Subnet:    subnet.Masked(),
			HostIP:    hostIP,
			GatewayIP: netip.MustParseAddr(cfg.GatewayIP),
			HostAddrs: hostAddrs(),
		},
		conns:        newRegistry(),
		said:         newLimiter(10*time.Second, 256),
		pool:         pool,
		HostLoopback: netip.MustParseAddr("127.0.0.1"),
		dialTimeout:  time.Duration(cfg.TCPConnectTimeoutSecs) * time.Second,
	}
	p, err := socks.Parse(cfg.Exit)
	if err != nil {
		return nil, fmt.Errorf("exit: %w", err)
	}
	g.exitp.Store(p)
	g.floor.Store(cfg.Floor())
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, g.tcpForwarder().HandlePacket)
	// (nothing of the gateway's own listens on port 53: the guest's DNS
	// reaches the forwarders, and the exit)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, g.udpForwarder().HandlePacket)

	if len(cfg.Forwards) > 0 {
		g.ports = forwarder.NewPortsForwarder(s)
		for _, f := range cfg.Forwards {
			if err := g.ports.Expose(types.TCP, f.Host, f.Guest); err != nil {
				return nil, fmt.Errorf("forward %s: %w", f.Host, err)
			}
		}
	}
	if cfg.DHCP {
		srv, err := newDHCPServer(&types.Configuration{
			MTU:               cfg.MTU,
			Subnet:            cfg.Subnet,
			GatewayIP:         cfg.GatewayIP,
			GatewayMacAddress: cfg.GatewayMAC,
			DHCPStaticLeases:  cfg.StaticLeases,
		}, s, pool)
		if err != nil {
			return nil, fmt.Errorf("dhcp: %w", err)
		}
		go func() {
			if err := srv.Serve(); err != nil {
				log.Errorf("dhcp: %v", err)
			}
		}()
	}
	return g, nil
}

// Close stops the published ports.
func (g *Gateway) Close() error {
	if g.ports != nil {
		return g.ports.Close()
	}
	return nil
}

// AcceptVfkit serves a Virtualization.framework file-handle device.
func (g *Gateway) AcceptVfkit(ctx context.Context, conn net.Conn) error {
	return g.sw.Accept(ctx, conn, types.VfkitProtocol)
}

// decide is the floor's answer, logged when it refuses.
func (g *Gateway) decide(proto policy.Proto, dst netip.Addr, port uint16) policy.Verdict {
	v := g.floor.Load().Decide(&g.network, proto, dst, port)
	if !v.Accept {
		g.refused(v.Reason, proto, netip.AddrPortFrom(dst, port))
	}
	return v
}

// refused logs a refused connection, once in a while for each destination
// and reason.
func (g *Gateway) refused(reason string, proto policy.Proto, dst netip.AddrPort) {
	if g.said.allow("refused " + reason + " " + string(proto) + " " + dst.String()) {
		log.Infof("refused %s %s: %s", proto, dst, reason)
	}
}

// staleFloor reports whether a connection decided with verdict v, and
// known to the registry by now, is one the floor in force decides
// otherwise: Reconfigure stores the new floor before it rechecks what the
// registry holds, so a connection registered after that is seen here.
func (g *Gateway) staleFloor(proto policy.Proto, dst netip.Addr, port uint16, v policy.Verdict) bool {
	now := g.floor.Load().Decide(&g.network, proto, dst, port)
	return !now.Accept || now.ToHostLoopback != v.ToHostLoopback
}

// recheck closes the open connections the floor in force refuses, or
// that would now go another way (to the host's loopback or to the exit).
func (g *Gateway) recheck() {
	f := g.floor.Load()
	for _, c := range g.conns.snapshot() {
		v := f.Decide(&g.network, c.proto, c.dst, c.port)
		if !v.Accept || v.ToHostLoopback != c.toHost {
			if !v.Accept {
				g.refused(v.Reason, c.proto, netip.AddrPortFrom(c.dst, c.port))
			}
			c.close()
		}
	}
}

// hostAddrs lists the host's interface addresses, refreshed at most every
// two seconds (they change when the host changes networks).
func hostAddrs() func() []netip.Addr {
	var (
		mu   sync.Mutex
		at   time.Time
		last []netip.Addr
	)
	return func() []netip.Addr {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) < 2*time.Second && last != nil {
			return last
		}
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			log.Warnf("host addresses: %v", err)
			return last
		}
		out := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, p.Addr().Unmap().WithZone(""))
			}
		}
		last, at = out, time.Now()
		return last
	}
}

func toAddr(a tcpip.Address) netip.Addr {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return ip.Unmap()
}
