package gateway

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// probe answers one request line of the control socket (Server):
//
//   - "probe <guest address>:<port>": "ok" when the gateway can open a TCP
//     connection to that port in the guest (readiness of a published port),
//     "no <why>" otherwise. Only addresses in the virtual network.
//   - "lease <mac>": "ok <address>" when the gateway's DHCP has leased an
//     address to that MAC address (how a host finds its guest's address),
//     "no <why>" otherwise.
//   - "mark": "ok <mark>", the mark of the exit and the floor's settings
//     in force (Mark): how who wrote a new configuration and sent SIGHUP
//     learns that it was taken.
//   - "forwards": "ok <mark>", the mark of the forwards in force
//     (ForwardsMark), the same after a SIGHUP; when some of them are not
//     listening (their host port could not be listened on: another
//     program has it), "ok <mark> failed <host address>,…", those in the
//     configuration's order.
//   - "version": "ok <version>", the gateway's version.
//   - "exit": "ok <exit>", the exit in force (unix://<path>; it says no
//     secret).
//
// ("handover 1" is the Server's: handover.go.)
func (g *Gateway) probe(line string) string {
	if mac, ok := strings.CutPrefix(line, "lease "); ok {
		return g.lease(strings.TrimSpace(mac))
	}
	if line == "version" {
		return "ok " + g.Version
	}
	if line == "exit" {
		return "ok " + g.Exit()
	}
	if line == "mark" {
		g.reconf.Lock()
		defer g.reconf.Unlock()
		return "ok " + Mark(g.cfg)
	}
	if line == "forwards" {
		g.reconf.Lock()
		defer g.reconf.Unlock()
		if failed := g.fw.failed(); len(failed) > 0 {
			return "ok " + ForwardsMark(g.cfg) + " failed " + strings.Join(failed, ",")
		}
		return "ok " + ForwardsMark(g.cfg)
	}
	arg, ok := strings.CutPrefix(line, "probe ")
	if !ok {
		return "no unknown request"
	}
	ap, err := netip.ParseAddrPort(strings.TrimSpace(arg))
	if err != nil || !ap.Addr().Is4() || !g.network.Subnet.Contains(ap.Addr()) {
		return "no not an address and port in the virtual network"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, g.stack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(ap.Addr().As4()),
		Port: ap.Port(),
	}, ipv4.ProtocolNumber)
	if err != nil {
		return "no " + err.Error()
	}
	conn.Close()
	return "ok"
}

func (g *Gateway) lease(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return "no not a MAC address"
	}
	// The address the guest uses: one the gateway's DHCP leased to it
	// that the guest has also answered for (the gateway's neighbor table
	// has it), so a lease nobody took up yet is not reported.
	leased := map[string]bool{}
	for ip, m := range g.pool.Leases() {
		if l, err := net.ParseMAC(m); err == nil && l.String() == hw.String() {
			leased[ip] = true
		}
	}
	neighbors, tcpErr := g.stack.Neighbors(1, ipv4.ProtocolNumber)
	if tcpErr != nil {
		return "no " + tcpErr.String()
	}
	for _, n := range neighbors {
		ip := toAddr(n.Addr).String()
		if net.HardwareAddr(n.LinkAddr).String() == hw.String() && leased[ip] {
			return "ok " + ip
		}
	}
	return "no lease in use"
}
