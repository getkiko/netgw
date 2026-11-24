package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Upstream is one entry of dns_upstream.
type Upstream struct {
	// Kind is "" (plain DNS over UDP and TCP), "tls" (DNS over TLS,
	// RFC 7858) or "https" (DNS over HTTPS, RFC 8484).
	Kind string
	// Host is the server: an address, or with tls and https also a name.
	Host string
	Port string
	// URL is where the questions are posted (https).
	URL string
}

// ParseUpstream reads an entry of dns_upstream:
//
//	1.1.1.1:53
//	tls://1.1.1.1            tls://dns.example:853
//	https://1.1.1.1/dns-query   https://dns.example/dns-query
//
// The port of tls is 853 and the path of https /dns-query when none is
// given.
func ParseUpstream(s string) (Upstream, error) {
	switch {
	case strings.HasPrefix(s, "tls://"):
		rest := s[len("tls://"):]
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host, port = strings.TrimSuffix(strings.TrimPrefix(rest, "["), "]"), "853"
		}
		if !hostOK(host) || !portOK(port) {
			return Upstream{}, fmt.Errorf("tls://host[:port]")
		}
		return Upstream{Kind: "tls", Host: host, Port: port}, nil
	case strings.HasPrefix(s, "https://"):
		u, err := url.Parse(s)
		if err != nil || u.User != nil || u.Fragment != "" || !hostOK(u.Hostname()) {
			return Upstream{}, fmt.Errorf("https://host[:port]/path")
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if !portOK(port) {
			return Upstream{}, fmt.Errorf("https://host[:port]/path")
		}
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		return Upstream{Kind: "https", Host: u.Hostname(), Port: port, URL: u.String()}, nil
	case strings.Contains(s, "://"):
		return Upstream{}, fmt.Errorf("tls:// or https://")
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || !portOK(port) {
		return Upstream{}, fmt.Errorf("an address and a port")
	}
	return Upstream{Host: host, Port: port}, nil
}

func portOK(p string) bool {
	n, err := strconv.ParseUint(p, 10, 16)
	return err == nil && n > 0
}

// hostOK: an address, or a name of letters, digits, dots and dashes.
func hostOK(h string) bool {
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}
