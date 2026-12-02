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
)

// Reconfigure puts the exit, the host ports and block_host_addrs of cfg in
// force; it reports whether they differ from those that were. Packets go
// the new way at once. When the exit changed, the gateway connects to the
// new one (the old one's connection ends). When the floor changed, the
// open connections to the host it now refuses are closed. An error leaves
// everything as it was.
func (g *Gateway) Reconfigure(cfg *config.Config) (bool, error) {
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
		g.kiko.setPath(path)
	}
	if floorChanged {
		g.recheck()
	}
	return true, nil
}

// Mark names the exit and the floor's settings of cfg without saying them:
// the control socket answers "mark" with the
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
