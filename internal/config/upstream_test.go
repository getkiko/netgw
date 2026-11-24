package config

import "testing"

func TestParseUpstream(t *testing.T) {
	for in, want := range map[string]Upstream{
		"1.1.1.1:53":                       {Host: "1.1.1.1", Port: "53"},
		"tls://1.1.1.1":                    {Kind: "tls", Host: "1.1.1.1", Port: "853"},
		"tls://dns.example:8853":           {Kind: "tls", Host: "dns.example", Port: "8853"},
		"tls://[2606:4700:4700::1111]":     {Kind: "tls", Host: "2606:4700:4700::1111", Port: "853"},
		"tls://[2606:4700:4700::1111]:853": {Kind: "tls", Host: "2606:4700:4700::1111", Port: "853"},
		"https://1.1.1.1":                  {Kind: "https", Host: "1.1.1.1", Port: "443", URL: "https://1.1.1.1/dns-query"},
		"https://dns.example:8443/q":       {Kind: "https", Host: "dns.example", Port: "8443", URL: "https://dns.example:8443/q"},
	} {
		if got, err := ParseUpstream(in); err != nil || got != want {
			t.Errorf("%s: %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "1.1.1.1", "tls://", "tls://a b", "tls://dns.example:0", "tls://dns.example/x",
		"https://", "https://me@dns.example/", "http://dns.example/dns-query", "quic://dns.example", "https://dns.example:99999/"} {
		if got, err := ParseUpstream(in); err == nil {
			t.Errorf("%q was taken: %+v", in, got)
		}
	}
}
