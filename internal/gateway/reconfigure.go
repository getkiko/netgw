package gateway

// Changing the exit and the safety floor's settings (host ports, the
// host's own addresses) of a gateway that runs.
//
// The rest of the configuration (the network, the forwards, the sockets)
// is what the VM was started with and stays.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks"
)

// Reconfigure puts the exit, the host ports and block_host_addrs of cfg in
// force; it reports whether they differ from those that were. New
// connections and questions go the new way at once. When the exit
// changed, the open connections made through it are closed: what the
// guest opens in their place takes the new one. When the floor changed,
// the open connections it now refuses (or would send another way) are
// closed. An error leaves everything as it was.
func (g *Gateway) Reconfigure(cfg *config.Config) (bool, error) {
	exit, err := socks.Parse(cfg.Exit)
	if err != nil {
		return false, fmt.Errorf("exit: %w", err)
	}
	floor := cfg.Floor()
	for i, p := range floor.HostPorts {
		if p == 0 || slices.Contains(floor.HostPorts[:i], p) {
			return false, fmt.Errorf("host_ports: %d (ports, each once)", p)
		}
	}
	g.reconf.Lock()
	defer g.reconf.Unlock()
	exitChanged := cfg.Exit != g.cfg.Exit
	old := g.floor.Load()
	floorChanged := !slices.Equal(old.HostPorts, floor.HostPorts) || old.BlockHostAddrs != floor.BlockHostAddrs
	if !exitChanged && !floorChanged {
		return false, nil
	}
	g.cfg.Exit = cfg.Exit
	g.cfg.HostPorts, g.cfg.BlockHostAddrs = slices.Clone(cfg.HostPorts), cfg.BlockHostAddrs
	if floorChanged {
		g.floor.Store(floor)
	}
	if exitChanged {
		g.exitp.Store(exit)
		g.dns.up.Swap(g.dns.newDNSExit(exit)).close()
		for _, c := range g.conns.snapshot() {
			if !c.toHost && !c.tree {
				c.close()
			}
		}
	}
	if floorChanged {
		g.recheck()
	}
	return true, nil
}

// Mark names the exit and the floor's settings of cfg without saying them
// (the exit holds a password): the control socket answers "mark" with the
// mark of those in force.
func Mark(cfg *config.Config) string {
	f := cfg.Floor()
	ports := make([]string, len(f.HostPorts))
	for i, p := range f.HostPorts {
		ports[i] = strconv.Itoa(int(p))
	}
	sum := sha256.Sum256([]byte(cfg.Exit + "\n" + strings.Join(ports, ",") + "\n" + strconv.FormatBool(f.BlockHostAddrs)))
	return hex.EncodeToString(sum[:8])
}
