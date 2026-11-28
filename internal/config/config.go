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

	"github.com/trycua/cua/libs/cua/netgw/internal/policy"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks"
)

// Config is one gateway: one virtual network for one VM.
type Config struct {
	// Subnet of the virtual network ("172.16.0.0/29").
	Subnet string `json:"subnet"`
	// GatewayIP is the gateway's address in Subnet; it also answers DNS
	// (and DHCP when on).
	GatewayIP string `json:"gateway_ip"`
	// GatewayMAC is the gateway's MAC address.
	GatewayMAC string `json:"gateway_mac"`
	// HostIP, when set, is an address in Subnet that stands for the host:
	// a connection to it goes to the host's loopback, but only when an
	// exact rule allows it (the localhost preset's ports). It may be the
	// gateway's own address (QEMU's user network has the host there): the
	// gateway still answers DNS and DHCP on it.
	HostIP string `json:"host_ip,omitempty"`
	// DNSIPs are more addresses in Subnet where the gateway answers DNS
	// (QEMU's user network has its resolver at 10.0.2.3; a guest restored
	// from a snapshot keeps using it).
	DNSIPs []string `json:"dns_ips,omitempty"`
	// MTU of the virtual link (default 1500).
	MTU int `json:"mtu,omitempty"`
	// DHCP hands out addresses in Subnet (guests that ask, such as
	// Windows and macOS VMs).
	DHCP bool `json:"dhcp,omitempty"`
	// StaticLeases are DHCP leases: address -> MAC address.
	StaticLeases map[string]string `json:"static_leases,omitempty"`
	// SearchDomains are handed out with DHCP.
	SearchDomains []string `json:"search_domains,omitempty"`
	// Forwards publish guest ports on the host: connections to Host (an
	// address and port on the host's loopback) are carried to Guest (an
	// address in Subnet and a port). They are host-initiated, so the rules
	// do not apply to them.
	Forwards []Forward `json:"forwards,omitempty"`
	// Control, when set (unix://<path> or tcp://127.0.0.1:<port>), answers
	// "probe <guest address>:<port>" with "ok" when the gateway can open a
	// TCP connection to that guest port (readiness checks of published
	// ports), "no <why>" otherwise.
	Control string `json:"control,omitempty"`
	// Listen is where the VM's network device connects.
	Listen Listen `json:"listen"`
	// Exit (socks5://[user:password@]host:port) is where every connection
	// and UDP flow the safety floor (policy package) lets through goes, by
	// CONNECT and UDP ASSOCIATE: the VM's own rules, its DNS and its way
	// out are the exit's (in Kiko Space the VM's sing-box). The guest's DNS
	// questions to the gateway are sent to it as DNS over TCP to
	// GatewayIP:53, for it to answer. Nothing falls back to the host's own
	// network: when the exit does not answer, those connections fail. Only
	// the host address (on HostPorts) and the tree keep a way of their own.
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
	// Tree, when set, carries TCP between this VM and the other running
	// VMs of its tree (tree package).
	Tree *Tree `json:"tree,omitempty"`
}

// Tree is a VM's place in its tree.
type Tree struct {
	// Peers is the peers file (tree package), reloaded when it changes.
	Peers string `json:"peers"`
	// Ingress is the Unix socket where the tree's members connect.
	Ingress string `json:"ingress"`
	// GuestIP is the guest's address in Subnet: where a member's
	// connection goes.
	GuestIP string `json:"guest_ip"`
}

// Forward is one published port (TCP).
type Forward struct {
	Host  string `json:"host"`
	Guest string `json:"guest"`
}

// Listen names the endpoints a VM's network device connects to; at least
// one is set.
type Listen struct {
	// Vfkit: unixgram://<path>, Ethernet frames as datagrams after a
	// "VFKT" greeting (Virtualization.framework's file-handle device).
	Vfkit string `json:"vfkit,omitempty"`
	// Qemu: unix://<path> or tcp://127.0.0.1:<port>, frames with a 32-bit
	// big-endian length (QEMU's -netdev stream).
	Qemu string `json:"qemu,omitempty"`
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
	if c.Tree != nil {
		abs(&c.Tree.Peers)
	}
	if err := c.Check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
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
	}
	for _, ip := range c.DNSIPs {
		a, err := netip.ParseAddr(ip)
		if err != nil || !sub.Contains(a) || a == gw {
			return fmt.Errorf("dns_ips %q: another address in %s", ip, c.Subnet)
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
	for _, f := range c.Forwards {
		h, err := netip.ParseAddrPort(f.Host)
		if err != nil || !h.Addr().IsLoopback() {
			return fmt.Errorf("forward %q: an address and port on the host's loopback", f.Host)
		}
		g, err := netip.ParseAddrPort(f.Guest)
		if err != nil || !sub.Contains(g.Addr()) {
			return fmt.Errorf("forward to %q: an address in %s and a port", f.Guest, c.Subnet)
		}
	}
	if c.MTU == 0 {
		c.MTU = 1500
	}
	if c.MTU < 576 || c.MTU > 65535 {
		return fmt.Errorf("mtu %d: 576 to 65535", c.MTU)
	}
	if c.Listen.Vfkit == "" && c.Listen.Qemu == "" {
		return fmt.Errorf("listen: no endpoint (vfkit or qemu)")
	}
	if c.TCPConnectTimeoutSecs <= 0 {
		c.TCPConnectTimeoutSecs = 30
	}
	if c.Exit == "" {
		return fmt.Errorf("exit: none (socks5://host:port)")
	}
	if _, err := socks.Parse(c.Exit); err != nil {
		return fmt.Errorf("exit: %w", err)
	}
	for i, p := range c.HostPorts {
		if p == 0 || slices.Contains(c.HostPorts[:i], p) {
			return fmt.Errorf("host_ports: %d (ports, each once)", p)
		}
	}
	if len(c.HostPorts) > 0 && c.HostIP == "" {
		return fmt.Errorf("host_ports: no host_ip")
	}
	if t := c.Tree; t != nil {
		g, err := netip.ParseAddr(t.GuestIP)
		if err != nil || !sub.Contains(g) {
			return fmt.Errorf("tree.guest_ip %q: an address in %s", t.GuestIP, c.Subnet)
		}
		if t.Peers == "" || t.Ingress == "" {
			return fmt.Errorf("tree: a peers file and an ingress socket")
		}
	}
	return nil
}
