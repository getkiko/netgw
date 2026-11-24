package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/trycua/cua/libs/cua/netgw/internal/config"
	"github.com/trycua/cua/libs/cua/netgw/internal/events"
	"github.com/trycua/cua/libs/cua/netgw/internal/socks/sockstest"
)

// answerFor answers A questions for name with addr.
func answerFor(name, addr string) func(req *dns.Msg) *dns.Msg {
	return func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		switch {
		case q.Name != name:
			m.Rcode = dns.RcodeNameError
		case q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   net.ParseIP(addr),
			})
		}
		return m
	}
}

// secureServers starts a DNS-over-HTTPS and a DNS-over-TLS server on the
// loopback, with a certificate for 127.0.0.1 and example.com that the
// gateway is made to trust. They count the connections and the questions.
type secureServers struct {
	https, tls       string // host:port
	conns, questions atomic.Int32
}

func startSecure(t *testing.T, answer func(*dns.Msg) *dns.Msg) *secureServers {
	t.Helper()
	s := &secureServers{}
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := new(dns.Msg)
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" ||
			r.Header.Get("Content-Type") != "application/dns-message" || req.Unpack(body) != nil || req.Id != 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.questions.Add(1)
		wire, _ := answer(req).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	hs.EnableHTTP2 = true
	hs.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			s.conns.Add(1)
		}
	}
	hs.StartTLS()
	t.Cleanup(hs.Close)
	s.https = hs.Listener.Addr().String()

	pool := x509.NewCertPool()
	pool.AddCert(hs.Certificate())
	old := upstreamRoots
	upstreamRoots = pool
	t.Cleanup(func() { upstreamRoots = old })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	counted := &countingListener{Listener: ln, n: &s.conns}
	tl := tls.NewListener(counted, &tls.Config{Certificates: hs.TLS.Certificates})
	srv := &dns.Server{Listener: tl, Net: "tcp-tls", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		s.questions.Add(1)
		_ = w.WriteMsg(answer(req))
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	s.tls = ln.Addr().String()
	return s
}

type countingListener struct {
	net.Listener
	n *atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

func noHostResolver(t *testing.T, h *harness) {
	h.gw.dns.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		t.Errorf("the host's resolver was asked for %s", host)
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
}

// Without an exit: what the guest asks in plain DNS leaves over TLS or
// HTTPS, addresses too (the host's resolver is not asked), over one
// connection.
func TestDNSOverTLSAndHTTPS(t *testing.T) {
	for _, kind := range []string{"tls", "https"} {
		t.Run(kind, func(t *testing.T) {
			s := startSecure(t, answerFor("site.example.", "93.184.216.40"))
			up := "tls://" + s.tls
			if kind == "https" {
				up = "https://" + s.https + "/dns-query"
			}
			h := newHarnessWith(t, allowAll, func(c *config.Config) { c.DNSUpstream = []string{up} })
			noHostResolver(t, h)
			for i := 0; i < 3; i++ {
				m := h.ask("site.example.", dns.TypeA)
				if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "93.184.216.40" {
					t.Fatalf("answer: %v", m)
				}
			}
			if m := h.ask("missing.example.", dns.TypeA); m.Rcode != dns.RcodeNameError {
				t.Fatalf("missing name: %v", m)
			}
			if q, c := s.questions.Load(), s.conns.Load(); q != 4 || c != 1 {
				t.Fatalf("%d questions over %d connections", q, c)
			}
		})
	}
}

// With an exit they leave through it, and a server that is named is looked
// up through it as well.
func TestSecureDNSLeavesThroughTheExit(t *testing.T) {
	for _, kind := range []string{"tls", "https"} {
		t.Run(kind, func(t *testing.T) {
			s := startSecure(t, answerFor("site.example.", "93.184.216.40"))
			plain := dnsServer(t, "example.com.", publicIP)
			srv := sockstest.Start(t)
			srv.Map = func(_ string, dst netip.AddrPort) string {
				switch dst.Port() {
				case 53:
					return plain
				case 853:
					return s.tls
				}
				return s.https
			}
			up, want := "tls://example.com", "tcp "+publicIP+":853"
			if kind == "https" {
				up, want = "https://example.com/dns-query", "tcp "+publicIP+":443"
			}
			h := withExit(t, allowAll, srv, func(c *config.Config) { c.DNSUpstream = []string{up} })
			noHostResolver(t, h)
			for i := 0; i < 2; i++ {
				m := h.ask("site.example.", dns.TypeA)
				if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "93.184.216.40" {
					t.Fatalf("answer: %v", m)
				}
			}
			// the server's name was asked once, of the public resolvers
			// and through the proxy; then one connection to it
			if seen := srv.Seen(); !slices.Equal(seen, []string{"udp 1.1.1.1:53", want}) {
				t.Fatalf("the proxy saw %v", seen)
			}
			if q := s.questions.Load(); q != 2 {
				t.Fatalf("%d questions", q)
			}
		})
	}
}

// The answers are filtered like any other.
func TestSecureDNSIsFiltered(t *testing.T) {
	s := startSecure(t, answerFor("rebind.example.", "10.0.0.7"))
	h := newHarnessWith(t, `{"version":1,"default_accept":true,"rules":[
		{"net":"10.0.0.0/8","accept":false,"reason":"default:lan"}]}`, func(c *config.Config) {
		c.DNSUpstream = []string{"tls://" + s.tls}
	})
	if m := h.ask("rebind.example.", dns.TypeA); len(m.Answer) != 0 {
		t.Fatalf("answer kept: %v", m)
	}
	h.waitEvent(events.DNSStripped, "default:lan", "10.0.0.7")
}

// A server whose certificate is not for its name is not asked, and the
// question is not sent anywhere else.
func TestSecureDNSChecksTheCertificate(t *testing.T) {
	s := startSecure(t, answerFor("site.example.", "93.184.216.40"))
	_, port, _ := net.SplitHostPort(s.tls)
	plain := dnsServer(t, "wrong.example.", "127.0.0.1")
	srv := sockstest.Start(t)
	srv.Map = func(_ string, dst netip.AddrPort) string {
		if dst.Port() == 53 {
			return plain
		}
		return s.tls
	}
	h := withExit(t, allowAll, srv, func(c *config.Config) { c.DNSUpstream = []string{"tls://wrong.example:" + port} })
	if m := h.ask("site.example.", dns.TypeA); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answer: %v", m)
	}
	if s.questions.Load() != 0 {
		t.Fatal("the question reached the server")
	}
	for _, seen := range srv.Seen() {
		if strings.HasSuffix(seen, ":53") && seen != "udp 1.1.1.1:53" && seen != "tcp 1.1.1.1:53" {
			t.Fatalf("the proxy saw %v", srv.Seen())
		}
	}
}
