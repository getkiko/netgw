package gateway

// Changing the exit and the upstream resolvers of a gateway that runs.
//
// The rest of the configuration (the network, the forwards, the sockets)
// is what the VM was started with and stays.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks"
	"github.com/trycua/cua/libs/cua/netgw/internal/tree"
)

// Reconfigure puts the exit and the upstream resolvers of cfg in force; it
// reports whether they differ from those that were. New connections and
// questions go the new way at once. When the exit changed, the open
// connections to public addresses are closed: they were made the old way,
// and what the guest opens in their place takes the new one. An error
// leaves everything as it was.
func (g *Gateway) Reconfigure(cfg *config.Config) (bool, error) {
	var exit *socks.Proxy
	if cfg.Exit != "" {
		p, err := socks.Parse(cfg.Exit)
		if err != nil {
			return false, fmt.Errorf("exit: %w", err)
		}
		exit = p
	}
	for _, ns := range cfg.DNSUpstream {
		if _, err := config.ParseUpstream(ns); err != nil {
			return false, fmt.Errorf("dns_upstream %q: %w", ns, err)
		}
	}
	g.reconf.Lock()
	defer g.reconf.Unlock()
	exitChanged := cfg.Exit != g.cfg.Exit
	if !exitChanged && slices.Equal(cfg.DNSUpstream, g.cfg.DNSUpstream) {
		return false, nil
	}
	g.cfg.Exit, g.cfg.DNSUpstream = cfg.Exit, slices.Clone(cfg.DNSUpstream)
	if exitChanged {
		g.exitp.Store(exit)
	} else {
		// the same: a connection compares the exit it was made with to
		// the one in force (staleExit)
		exit = g.exit()
	}
	old := g.dns.up.Swap(g.dns.newUpstreams(g.cfg.DNSUpstream, exit))
	old.close()
	if exitChanged {
		for _, c := range g.conns.snapshot() {
			if !g.local(c.dst) && !tree.Range.Contains(c.dst) {
				c.close()
			}
		}
	}
	return true, nil
}

// UpstreamMark names an exit and a list of upstream resolvers without
// saying them (the exit may hold a password).
func UpstreamMark(exit string, upstream []string) string {
	sum := sha256.Sum256([]byte(exit + "\n" + strings.Join(upstream, "\n")))
	return hex.EncodeToString(sum[:8])
}
