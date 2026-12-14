// Package config reads the gateway's configuration file (JSON, written by
// Kiko Space: internal/netgw).
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/getkiko/netgw/internal/policy"
)

// Config is one gateway: one virtual network for one VM.
type Config struct {
	// Subnet of the virtual network ("172.16.0.0/29").
	Subnet string `json:"subnet"`
	// GatewayIP is the gateway's address in Subnet: the guest's router, its
	// DNS server (port 53 goes to the exit, which answers it) and its DHCP
	// server when on.
	GatewayIP string `json:"gateway_ip"`
	// GatewayMAC is the gateway's MAC address.
	GatewayMAC string `json:"gateway_mac"`
	// HostIP, when set, is an address in Subnet that stands for the host:
	// a connection to it goes to the host's loopback, on HostPorts only.
	// Not GatewayIP, whose port 53 is the guest's DNS.
	HostIP string `json:"host_ip,omitempty"`
	// MTU of the virtual link (default 1500).
	MTU int `json:"mtu,omitempty"`
	// DHCP hands out addresses in Subnet (guests that ask, such as
	// Windows and macOS VMs).
	DHCP bool `json:"dhcp,omitempty"`
	// StaticLeases are DHCP leases: address -> MAC address. They are the
	// addresses the guest may send from, and those the exit's packets may
	// go to (gateway/filter.go): a guest without one has no way out.
	StaticLeases map[string]string `json:"static_leases,omitempty"`
	// Forwards publish guest ports on the host: connections to Host (an
	// address and port on the host's loopback) are carried to Guest (an
	// address in Subnet and a port). They are host-initiated, so the rules
	// do not apply to them. SIGHUP reads them again (gateway.Reconfigure):
	// the added ones listen, the removed ones close; a host port that
	// cannot be listened on leaves the others as they are.
	Forwards []Forward `json:"forwards,omitempty"`
	// Control, when set (unix://<path> or tcp://127.0.0.1:<port>), answers
	// requests such as "probe <guest address>:<port>" (gateway/control.go)
	// and, a unix socket, hands the gateway's sockets to a new gateway
	// (gateway/handover.go).
	Control string `json:"control,omitempty"`
	// Listen is where the VM's network device connects.
	Listen Listen `json:"listen"`
	// Exit (unix:///<absolute path>) is the socket of a packet inbound
	// (Kiko's core's "packet": a stream of IP packets, each after its
	// length) where every packet of the guest the safety floor (policy
	// package) lets through goes, as it is: the VM's own rules, its DNS and
	// its way out are the exit's (in Kiko Space the VM's inbound of Kiko's
	// core); its answers come back to the guest. The guest's DNS to
	// GatewayIP:53 goes there too, for it to answer. Nothing falls back to
	// the host's own network: while the exit does not answer, those
	// packets are dropped (the gateway connects to it again). Only the
	// host address (on HostPorts) keeps a way of its own.
	Exit string `json:"exit"`
	// HostPorts are the ports of the host's loopback the guest reaches at
	// HostIP (TCP and UDP); every other port of HostIP is refused.
	HostPorts []uint16 `json:"host_ports,omitempty"`
	// BlockHostAddrs refuses the host's own interface addresses (on unless
	// false). Off, they go to the exit like any other address.
	BlockHostAddrs *bool `json:"block_host_addrs,omitempty"`
	// PIDFile gets the gateway's process id.
	PIDFile string `json:"pid_file,omitempty"`
	// LogLevel: "debug", "info", "warning" (default) or "error".
	LogLevel string `json:"log_level,omitempty"`
	// TCPConnectTimeoutSecs bounds an outbound dial (default 30).
	TCPConnectTimeoutSecs int `json:"tcp_connect_timeout_secs,omitempty"`
}

// Forward is one published port (TCP).
type Forward struct {
	Host  string `json:"host"`
	Guest string `json:"guest"`
}

// MaxForwards is the most forwards a configuration has (their listeners
// pass in one message at a handover).
const MaxForwards = 64

// Published is a forward read: where the host connects (on its loopback)
// and where that goes in the guest's network.
type Published struct {
	Host, Guest netip.AddrPort
}

// ParseForwards reads forwards for the network subnet: each host address
// once, on the host's loopback, each guest address in subnet, at most
// MaxForwards.
func ParseForwards(subnet netip.Prefix, fs []Forward) ([]Published, error) {
	if len(fs) > MaxForwards {
		return nil, fmt.Errorf("forwards: %d, at most %d", len(fs), MaxForwards)
	}
	out := make([]Published, 0, len(fs))
	for _, f := range fs {
		h, err := netip.ParseAddrPort(f.Host)
		if err != nil || !h.Addr().IsLoopback() || h.Port() == 0 {
			return nil, fmt.Errorf("forward %q: an address and port on the host's loopback", f.Host)
		}
		h = netip.AddrPortFrom(h.Addr().Unmap(), h.Port())
		g, err := netip.ParseAddrPort(f.Guest)
		if err != nil || !subnet.Contains(g.Addr().Unmap()) || g.Port() == 0 {
			return nil, fmt.Errorf("forward to %q: an address in %s and a port", f.Guest, subnet)
		}
		g = netip.AddrPortFrom(g.Addr().Unmap(), g.Port())
		for _, o := range out {
			if o.Host == h {
				return nil, fmt.Errorf("forward %q: listed twice", f.Host)
			}
		}
		out = append(out, Published{Host: h, Guest: g})
	}
	return out, nil
}

// Listen names the endpoint a VM's network device connects to.
type Listen struct {
	// Vfkit: unixgram://<path>, Ethernet frames as datagrams after a
	// "VFKT" greeting (Virtualization.framework's file-handle device).
	Vfkit string `json:"vfkit,omitempty"`
}

// Load reads path; relative file names in it are relative to its folder.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	dir := filepath.Dir(path)
	abs := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	abs(&c.PIDFile)
	if err := c.Check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// ExitPath is the socket path of exit (unix:///<absolute path>).
func ExitPath(exit string) (string, error) {
	path, ok := strings.CutPrefix(exit, "unix://")
	if !ok || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("exit %q: unix:///<absolute path>", exit)
	}
	return path, nil
}

// Floor is the safety floor the configuration says (policy package).
func (c *Config) Floor() *policy.Floor {
	return &policy.Floor{
		HostPorts:      slices.Clone(c.HostPorts),
		BlockHostAddrs: c.BlockHostAddrs == nil || *c.BlockHostAddrs,
	}
}

// Check validates the configuration and fills defaults.
func (c *Config) Check() error {
	sub, err := netip.ParsePrefix(c.Subnet)
	if err != nil || !sub.Addr().Is4() {
		return fmt.Errorf("subnet %q: an IPv4 CIDR", c.Subnet)
	}
	gw, err := netip.ParseAddr(c.GatewayIP)
	if err != nil || !sub.Contains(gw) {
		return fmt.Errorf("gateway_ip %q: an address in %s", c.GatewayIP, c.Subnet)
	}
	if _, err := net.ParseMAC(c.GatewayMAC); err != nil {
		return fmt.Errorf("gateway_mac %q: %w", c.GatewayMAC, err)
	}
	if c.HostIP != "" {
		h, err := netip.ParseAddr(c.HostIP)
		if err != nil || !sub.Contains(h) {
			return fmt.Errorf("host_ip %q: an address in %s", c.HostIP, c.Subnet)
		}
		if h == gw {
			// the gateway's address is the guest's DNS, which goes to the
			// exit
			return fmt.Errorf("host_ip %q: another address than gateway_ip", c.HostIP)
		}
	}
	for ip, mac := range c.StaticLeases {
		a, err := netip.ParseAddr(ip)
		if err != nil || !sub.Contains(a) {
			return fmt.Errorf("static lease %q: an address in %s", ip, c.Subnet)
		}
		if _, err := net.ParseMAC(mac); err != nil {
			return fmt.Errorf("static lease %q: %w", ip, err)
		}
	}
	if _, err := ParseForwards(sub, c.Forwards); err != nil {
		return err
	}
	if c.MTU == 0 {
		c.MTU = 1500
	}
	if c.MTU < 576 || c.MTU > 65535 {
		return fmt.Errorf("mtu %d: 576 to 65535", c.MTU)
	}
	if c.Listen.Vfkit == "" {
		return fmt.Errorf("listen: no endpoint (vfkit)")
	}
	if c.TCPConnectTimeoutSecs <= 0 {
		c.TCPConnectTimeoutSecs = 30
	}
	if c.Exit == "" {
		return fmt.Errorf("exit: none (unix:///path)")
	}
	if _, err := ExitPath(c.Exit); err != nil {
		return err
	}
	for i, p := range c.HostPorts {
		if p == 0 || slices.Contains(c.HostPorts[:i], p) {
			return fmt.Errorf("host_ports: %d (ports, each once)", p)
		}
	}
	if len(c.HostPorts) > 0 && c.HostIP == "" {
		return fmt.Errorf("host_ports: no host_ip")
	}
	return nil
}
