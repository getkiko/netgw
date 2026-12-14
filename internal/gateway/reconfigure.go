package gateway

// Changing the exit, the safety floor's settings (host ports, the host's
// own addresses) and the forwards of a gateway that runs.
//
// The rest of the configuration (the network, the sockets) is what the VM
// was started with and stays.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/getkiko/netgw/internal/config"
)

// Reconfigure puts the exit, the host ports, block_host_addrs and the
// forwards of cfg in force; it reports whether they differ from those
// that were (or a forward that could not listen does now). Packets go the
// new way at once. When the exit changed, the gateway connects to the new
// one (the old one's connection ends). When the floor changed, the open
// connections to the host it now refuses are closed. The forwards change
// as forwards.update says: one whose host port cannot be listened on is
// logged and said by "forwards" (control.go), the others serve. An error
// (a configuration that is not one) leaves everything as it was.
func (g *Gateway) Reconfigure(cfg *config.Config) (bool, error) {
	return g.Reload(func() (*config.Config, error) { return cfg, nil })
}

// Reload is Reconfigure with the configuration load gives, read once no
// other reconfiguration nor a handover is in progress (one waits for the
// other): a configuration file read before a handover that took long
// could be older than the one its writer put back meanwhile.
func (g *Gateway) Reload(load func() (*config.Config, error)) (bool, error) {
	g.reconf.Lock()
	defer g.reconf.Unlock()
	cfg, err := load()
	if err != nil {
		return false, err
	}
	path, err := config.ExitPath(cfg.Exit)
	if err != nil {
		return false, err
	}
	floor := cfg.Floor()
	for i, p := range floor.HostPorts {
		if p == 0 || slices.Contains(floor.HostPorts[:i], p) {
			return false, fmt.Errorf("host_ports: %d (ports, each once)", p)
		}
	}
	fws, err := config.ParseForwards(g.network.Subnet, cfg.Forwards)
	if err != nil {
		return false, err
	}
	exitChanged := cfg.Exit != g.cfg.Exit
	old := g.floor.Load()
	floorChanged := !slices.Equal(old.HostPorts, floor.HostPorts) || old.BlockHostAddrs != floor.BlockHostAddrs
	fwChanged := !slices.Equal(g.cfg.Forwards, cfg.Forwards)
	g.cfg.Forwards = slices.Clone(cfg.Forwards)
	if g.fw.update(fws) {
		fwChanged = true
	}
	if !exitChanged && !floorChanged {
		return fwChanged, nil
	}
	g.cfg.Exit = cfg.Exit
	g.cfg.HostPorts, g.cfg.BlockHostAddrs = slices.Clone(cfg.HostPorts), cfg.BlockHostAddrs
	if floorChanged {
		g.floor.Store(floor)
	}
	if exitChanged {
		g.kiko.setPath(path)
	}
	if floorChanged {
		g.recheck()
	}
	return true, nil
}

// Mark names the exit and the floor's settings of cfg without saying
// them: the control socket answers "mark" with the mark of those in force.
func Mark(cfg *config.Config) string {
	f := cfg.Floor()
	ports := make([]string, len(f.HostPorts))
	for i, p := range f.HostPorts {
		ports[i] = strconv.Itoa(int(p))
	}
	sum := sha256.Sum256([]byte(cfg.Exit + "\n" + strings.Join(ports, ",") + "\n" + strconv.FormatBool(f.BlockHostAddrs)))
	return hex.EncodeToString(sum[:8])
}

// ForwardsMark names the forwards of cfg (their addresses written one
// way, in order) without saying them: the control socket answers
// "forwards" with the mark of those in force.
func ForwardsMark(cfg *config.Config) string {
	fws := make([]string, len(cfg.Forwards))
	for i, fw := range cfg.Forwards {
		fws[i] = addrPort(fw.Host) + ">" + addrPort(fw.Guest)
	}
	sum := sha256.Sum256([]byte(strings.Join(fws, ",")))
	return hex.EncodeToString(sum[:8])
}

// addrPort is an address and port written one way (as it was when it is
// none).
func addrPort(s string) string {
	if a, err := netip.ParseAddrPort(s); err == nil {
		return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()).String()
	}
	return s
}
