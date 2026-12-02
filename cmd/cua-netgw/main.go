// cua-netgw is the Cua network gateway: the user-mode network of one VM
// (Virtualization.framework's file-handle device), where every connection
// the guest opens, its DNS to the gateway included, is checked against a
// safety floor and then handed to the exit, a SOCKS5 server that applies
// the VM's own rules (in Kiko Space the VM's inbound of Kiko's core).
//
//	cua-netgw -config gateway.json
//
// The configuration is written by Kiko Space (internal/netgw). SIGHUP reads
// it again for its exit, host ports and block_host_addrs
// (gateway.Reconfigure); the rest of it counts at the start only.
//
// Built on gvisor-tap-vsock (Apache-2.0); see NOTICE.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/containers/gvisor-tap-vsock/pkg/transport"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/gateway"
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
	log.Infof("exit: %s", gw.Exit())
	defer gw.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if c, err := config.Load(*cfgPath); err != nil {
				log.Errorf("configuration not reloaded (the exit and the host ports stay as they are): %v", err)
			} else if changed, err := gw.Reconfigure(c); err != nil {
				log.Errorf("configuration not reloaded (the exit and the host ports stay as they are): %v", err)
			} else if changed {
				log.Infof("reloaded: exit %s, %d host ports", gw.Exit(), len(c.HostPorts))
			}
		}
	}()

	g, ctx := errgroup.WithContext(ctx)
	if cfg.Listen.Vfkit != "" {
		conn, err := transport.ListenUnixgram(cfg.Listen.Vfkit)
		if err != nil {
			return fmt.Errorf("listen %s: %w", cfg.Listen.Vfkit, err)
		}
		g.Go(func() error {
			<-ctx.Done()
			conn.Close()
			if u, err := url.Parse(cfg.Listen.Vfkit); err == nil {
				os.Remove(u.Path)
			}
			return nil
		})
		g.Go(func() error {
			vf, err := transport.AcceptVfkit(conn)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("vfkit: %w", err)
			}
			if err := gw.AcceptVfkit(ctx, vf); err != nil && ctx.Err() == nil {
				log.Warnf("vfkit connection ended: %v", err)
			}
			// The VM is gone: so is its network.
			return errVMGone
		})
	}
	if cfg.Control != "" {
		ln, err := transport.Listen(cfg.Control)
		if err != nil {
			return fmt.Errorf("listen %s: %w", cfg.Control, err)
		}
		go gw.ServeControl(ln)
		defer func() {
			ln.Close()
			if u, err := url.Parse(cfg.Control); err == nil && u.Scheme == "unix" {
				os.Remove(u.Path)
			}
		}()
	}
	// The pid file says the gateway listens (cua waits for it).
	if cfg.PIDFile != "" {
		tmp := cfg.PIDFile + ".tmp"
		if err := os.WriteFile(tmp, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return fmt.Errorf("pid file: %w", err)
		}
		if err := os.Rename(tmp, cfg.PIDFile); err != nil {
			return fmt.Errorf("pid file: %w", err)
		}
		defer os.Remove(cfg.PIDFile)
	}
	if err := g.Wait(); err != nil && !errors.Is(err, errVMGone) {
		return err
	}
	return nil
}

var errVMGone = errors.New("the VM disconnected")
