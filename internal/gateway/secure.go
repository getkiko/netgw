package gateway

// Upstream resolvers asked over TLS (RFC 7858) or HTTPS (RFC 8484):
// entries `tls://host[:port]` and `https://host[:port]/path` of
// dns_upstream. The guest still asks the gateway in plain DNS; what leaves
// the gateway is encrypted, and leaves through the exit when there is one.
//
// A server named rather than numbered is looked up first, in plain DNS:
// through the exit (exitDNS) when there is one, else by the host's
// resolver. Only that one name is asked that way.
//
// Connections are kept: a TLS handshake for each question, through a
// proxy, would make every name slow.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/policy"
)

// upstreamRoots are the certificate authorities the servers are checked
// against; nil means the system's. (The tests bring their own.)
var upstreamRoots *x509.CertPool

// bootstrapFor is how long the address of a named server is kept.
const bootstrapFor = 10 * time.Minute

type secureUpstream struct {
	config.Upstream
	pool chan *dns.Conn // tls: idle connections
	http *http.Client   // https
}

type bootstrapped struct {
	ip    netip.Addr
	until time.Time
}

// secureUpstreams returns, for each name server, how it is asked when it
// is one over TLS or HTTPS, and nil for one in plain DNS.
func (r *resolver) secureUpstreams(set *upstreams) []*secureUpstream {
	out := make([]*secureUpstream, len(set.nameservers))
	for i, s := range set.nameservers {
		u, err := config.ParseUpstream(s)
		if err != nil || u.Kind == "" {
			continue
		}
		su := &secureUpstream{Upstream: u}
		switch u.Kind {
		case "tls":
			su.pool = make(chan *dns.Conn, 4)
		case "https":
			su.http = &http.Client{
				Timeout: r.client.Timeout + 3*time.Second,
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
						host, port, err := net.SplitHostPort(addr)
						if err != nil {
							return nil, err
						}
						return r.dialUpstream(ctx, set, host, port)
					},
					TLSClientConfig:     &tls.Config{RootCAs: upstreamRoots, MinVersion: tls.VersionTLS12},
					ForceAttemptHTTP2:   true,
					MaxIdleConns:        4,
					IdleConnTimeout:     90 * time.Second,
					TLSHandshakeTimeout: r.client.Timeout,
				},
			}
		}
		out[i] = su
	}
	return out
}

// dialUpstream connects to a name server: through the exit when there is
// one, never around it.
func (r *resolver) dialUpstream(ctx context.Context, set *upstreams, host, port string) (net.Conn, error) {
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if ip, err = r.bootstrap(ctx, set, host); err != nil {
			return nil, err
		}
	}
	dst := netip.AddrPortFrom(ip, uint16(p))
	if set.exit != nil {
		c, err := set.exit.Dial(ctx, dst)
		if err != nil {
			r.g.exitFailed(err, policy.TCP, dst.Addr(), dst.Port())
		}
		return c, err
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", dst.String())
}

// bootstrap finds the address of a name server that was named.
func (r *resolver) bootstrap(ctx context.Context, set *upstreams, name string) (netip.Addr, error) {
	set.bootMu.Lock()
	b, ok := set.boot[name]
	set.bootMu.Unlock()
	if ok && time.Now().Before(b.until) {
		return b.ip, nil
	}
	var ip netip.Addr
	if set.exit == nil {
		ips, err := r.lookup(ctx, "ip4", name)
		if err != nil {
			return ip, err
		}
		for _, a := range ips {
			if a = a.Unmap(); a.Is4() && !ip.IsValid() {
				ip = a
			}
		}
	} else {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), dns.TypeA)
		for _, ns := range exitDNS {
			resp, err := r.exchangeViaExit(set, q, ns)
			if err != nil || resp == nil {
				continue
			}
			for _, rr := range resp.Answer {
				if a, ok := rr.(*dns.A); ok && !ip.IsValid() {
					if v, ok := netip.AddrFromSlice(a.A); ok {
						ip = v.Unmap()
					}
				}
			}
			break
		}
	}
	if !ip.IsValid() {
		return ip, fmt.Errorf("no address of the name server %s", name)
	}
	set.bootMu.Lock()
	if set.boot == nil {
		set.boot = map[string]bootstrapped{}
	}
	set.boot[name] = bootstrapped{ip, time.Now().Add(bootstrapFor)}
	set.bootMu.Unlock()
	return ip, nil
}

func (r *resolver) exchangeSecure(set *upstreams, req *dns.Msg, u *secureUpstream) (*dns.Msg, error) {
	if u.Kind == "https" {
		resp, err := r.exchangeHTTPS(req, u)
		if set.closed.Load() {
			// the connection went back to the client's idle ones after
			// close emptied them
			u.drop()
		}
		return resp, err
	}
	return r.exchangeTLS(set, req, u)
}

// drop closes the connections kept to the server.
func (u *secureUpstream) drop() {
	if u.http != nil {
		u.http.CloseIdleConnections()
	}
	for u.pool != nil {
		select {
		case c := <-u.pool:
			c.Close()
			continue
		default:
		}
		break
	}
}

// exchangeTLS asks over a kept connection when there is one. A kept one
// the server has closed since fails at once, and the next is tried, at
// last a new one.
func (r *resolver) exchangeTLS(set *upstreams, req *dns.Msg, u *secureUpstream) (*dns.Msg, error) {
	client := &dns.Client{Net: "tcp", Timeout: r.client.Timeout}
	for {
		var c *dns.Conn
		kept := true
		select {
		case c = <-u.pool:
		default:
			kept = false
			ctx, cancel := context.WithTimeout(context.Background(), r.client.Timeout)
			raw, err := r.dialUpstream(ctx, set, u.Host, u.Port)
			if err == nil {
				t := tls.Client(raw, &tls.Config{ServerName: u.Host, RootCAs: upstreamRoots, MinVersion: tls.VersionTLS12})
				if err = t.HandshakeContext(ctx); err != nil {
					raw.Close()
				} else {
					c = &dns.Conn{Conn: t}
				}
			}
			cancel()
			if err != nil {
				return nil, err
			}
		}
		resp, _, err := client.ExchangeWithConn(req, c)
		if err == nil {
			if set.closed.Load() {
				c.Close() // the set is no longer in force
				return resp, nil
			}
			select {
			case u.pool <- c:
				// close may have emptied the pool between the check and
				// here: it marks the set closed first, so one of the two
				// sees the other
				if set.closed.Load() {
					u.drop()
				}
			default:
				c.Close()
			}
			return resp, nil
		}
		c.Close()
		if !kept {
			return nil, err
		}
	}
}

func (r *resolver) exchangeHTTPS(req *dns.Msg, u *secureUpstream) (*dns.Msg, error) {
	q := req.Copy()
	q.Id = 0 // RFC 8484: so that the same question is the same request
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequest(http.MethodPost, u.URL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/dns-message")
	hreq.Header.Set("Accept", "application/dns-message")
	hresp, err := u.http.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer hresp.Body.Close()
	if hresp.StatusCode != http.StatusOK {
		return nil, errors.New(hresp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(hresp.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, err
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, err
	}
	resp.Id = req.Id
	return resp, nil
}

// bootState is what a set of upstreams keeps of its named servers.
type bootState struct {
	bootMu sync.Mutex
	boot   map[string]bootstrapped
}
