// cua-netgw is the Cua network gateway: the user-mode network of one VM
// (Virtualization.framework's file-handle device), where every connection
// the guest opens, its DNS to the gateway included, is checked against a
// safety floor and then handed, as IP packets, to the exit: a packet
// inbound that applies the VM's own rules (in Kiko Space the VM's inbound
// of Kiko's core, on a unix socket).
//
//	cua-netgw -config gateway.json
//	cua-netgw -takeover -config gateway.json
//
// The configuration is written by Kiko Space (internal/netgw). SIGHUP reads
// it again for its exit, host ports, block_host_addrs and forwards
// (gateway.Reconfigure); the rest of it counts at the start only.
//
// -takeover takes the sockets of the gateway that runs with this
// configuration over (gateway/handover.go): the VM's network goes on
// without its restart, served by this one. Should the running gateway not
// hand them over, this one exits with an error and the running one goes
// on as it was.
//
// Built on gvisor-tap-vsock (Apache-2.0); see NOTICE.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/containers/gvisor-tap-vsock/pkg/transport"
	log "github.com/sirupsen/logrus"

	"github.com/getkiko/netgw/internal/config"
	"github.com/getkiko/netgw/internal/gateway"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "cua-netgw: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfgPath := flag.String("config", "", "the gateway's configuration (JSON)")
	takeover := flag.Bool("takeover", false, "take the sockets of the gateway running with this configuration over")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("cua-netgw", version)
		return nil
	}
	if *cfgPath == "" {
		return errors.New("-config is required")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	switch cfg.LogLevel {
	case "debug":
		log.SetLevel(log.DebugLevel)
	case "info":
		log.SetLevel(log.InfoLevel)
	case "error":
		log.SetLevel(log.ErrorLevel)
	default:
		log.SetLevel(log.WarnLevel)
	}
	gw, err := gateway.New(cfg)
	if err != nil {
		return err
	}
	gw.Version = version
	defer gw.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// The pid file says the gateway listens (cua waits for it); written
	// beside it first, then put in place. A gateway that takes another's
	// sockets over writes it before it says it is ready, and puts it in
	// place once it serves them.
	pidTmp := ""
	writePID := func() error {
		if cfg.PIDFile == "" {
			return nil
		}
		tmp := cfg.PIDFile + ".tmp"
		if err := os.WriteFile(tmp, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return fmt.Errorf("pid file: %w", err)
		}
		pidTmp = tmp
		return nil
	}
	placePID := func() error {
		if pidTmp == "" {
			return nil
		}
		if err := os.Rename(pidTmp, cfg.PIDFile); err != nil {
			return fmt.Errorf("pid file: %w", err)
		}
		return nil
	}
	dropPID := func() {
		if pidTmp != "" {
			os.Remove(pidTmp)
		}
	}

	var ep gateway.Endpoints
	var took *gateway.Takeover
	if *takeover {
		// nothing of the running gateway's is removed should this fail
		if took, err = gw.TakeOver(ctx, writePID); err != nil {
			dropPID()
			return fmt.Errorf("takeover: %w", err)
		}
		ep = took.Endpoints
	} else if ep, err = listen(cfg); err != nil {
		return err
	}
	files := []string{endpointPath(cfg.Listen.Vfkit, "unixgram"), endpointPath(cfg.Control, "unix"), cfg.PIDFile}
	remove := func() {
		for _, p := range files {
			if p != "" {
				os.Remove(p)
			}
		}
	}
	srv, err := gw.Start(ep)
	if err != nil {
		if took != nil {
			// the running gateway takes its sockets back
			took.Abandon()
			dropPID()
		} else {
			if ep.Vfkit != nil {
				ep.Vfkit.Close()
			}
			if ep.Control != nil {
				ep.Control.Close()
			}
			remove()
		}
		return err
	}
	if took != nil {
		if err := took.Serving(); err != nil && took.OldRuns() {
			// the old gateway serves again: this one stops, and leaves
			// it its files
			cancel()
			srv.Wait(ctx)
			dropPID()
			return fmt.Errorf("takeover: the old gateway did not hear that this one serves (%v): it goes on", err)
		}
		if err := placePID(); err != nil {
			// (the VM's network goes on all the same)
			log.Errorf("%v", err)
		}
		log.Infof("took over from cua-netgw %s (process %d): cua-netgw %s serves the VM's network", took.FromVersion, took.FromPID, version)
	} else {
		err := writePID()
		if err == nil {
			err = placePID()
		}
		if err != nil {
			cancel()
			srv.Wait(ctx)
			remove()
			return err
		}
	}
	log.Infof("exit: %s", gw.Exit())

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			// (read once a handover in progress is over: Reload)
			var c *config.Config
			changed, err := gw.Reload(func() (*config.Config, error) {
				var err error
				c, err = config.Load(*cfgPath)
				return c, err
			})
			if err != nil {
				log.Errorf("configuration not reloaded (the exit, the host ports and the forwards stay as they are): %v", err)
			} else if changed {
				log.Infof("reloaded: exit %s, %d host ports, %d forwards", gw.Exit(), len(c.HostPorts), len(c.Forwards))
			}
		}
	}()

	switch srv.Wait(ctx) {
	case gateway.HandedOver:
		// the sockets and the pid file are the new gateway's
		return nil
	case gateway.Failed:
		remove()
		return srv.Err()
	}
	// stopped, or the VM is gone: so is its network
	remove()
	return nil
}

// listen opens the endpoints of cfg anew.
func listen(cfg *config.Config) (gateway.Endpoints, error) {
	var ep gateway.Endpoints
	if cfg.Listen.Vfkit != "" {
		conn, err := transport.ListenUnixgram(cfg.Listen.Vfkit)
		if err != nil {
			return ep, fmt.Errorf("listen %s: %w", cfg.Listen.Vfkit, err)
		}
		uc, ok := any(conn).(*net.UnixConn)
		if !ok {
			conn.Close()
			return ep, fmt.Errorf("listen %s: not a unix socket", cfg.Listen.Vfkit)
		}
		ep.Vfkit = uc
	}
	if cfg.Control != "" {
		ln, err := transport.Listen(cfg.Control)
		if err != nil {
			if ep.Vfkit != nil {
				ep.Vfkit.Close()
				os.Remove(endpointPath(cfg.Listen.Vfkit, "unixgram"))
			}
			return ep, fmt.Errorf("listen %s: %w", cfg.Control, err)
		}
		ep.Control = ln
	}
	return ep, nil
}

// endpointPath is the socket file of a unix endpoint URL of scheme.
func endpointPath(endpoint, scheme string) string {
	if u, err := url.Parse(endpoint); err == nil && u.Scheme == scheme {
		return u.Path
	}
	return ""
}
