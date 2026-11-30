package vless

import (
	"testing"

	"ashgate/internal/logging"
)

func TestHostFromServerName(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"DOH//dns.example.com", "dns.example.com"},
		{"doh//dns.example.com", "dns.example.com"},
		{"DOHL//dns.example.com:443", "dns.example.com"},
		{"TCP//198.51.100.53:53", "198.51.100.53"},
		{"TCPL//[2001:db8::1]:53", "2001:db8::1"},
		{"UDP:100.64.1.2:53", "100.64.1.2"},
		{"udp://100.64.1.2:53", "100.64.1.2"},
		{"https://dns.example.com/dns-query", "dns.example.com"},
		{"https://1.1.1.1/dns-query", "1.1.1.1"},
		{"localhost", "localhost"},
		{"[2001:db8::1]:53", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		{"203.0.113.53:53", "203.0.113.53"},
		{"example.com", "example.com"},
	}
	for _, c := range cases {
		if got := hostFromServerName(c.in); got != c.want {
			t.Errorf("hostFromServerName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMaskedHostPort(t *testing.T) {
	cases := []struct {
		host string
		port uint16
		want string
	}{
		{"203.0.113.10", 443, "203.0.113.10:443"},
		{"203.0.113.10", 0, "203.0.113.10"},
		{"2a00:1450:4001:80f::200e", 443, "[2a00:1450:4001:80f::200e]:443"},
		{"[2a00:1450:4001:80f::200e]", 443, "[2a00:1450:4001:80f::200e]:443"},
		{"[2001:db8::1]", 0, "2001:db8::1"},
		{"vpn-node.example.com", 443, "vpn-node.example.com:443"},
		{"", 443, ""},
	}
	for _, c := range cases {
		if got := maskedHostPort(c.host, c.port); got != c.want {
			t.Errorf("maskedHostPort(%q, %d) = %q, want %q", c.host, c.port, got, c.want)
		}
	}

	// The bug this helper fixes: an IPv6 address must keep a single pair of
	// brackets through MaskServerAddr.
	if got := logging.MaskServerAddr(maskedHostPort("2a00:1450:4001:80f::200e", 443)); got != "[2a00:1450:*:*]:443" {
		t.Errorf("masked IPv6 host:port = %q, want [2a00:1450:*:*]:443", got)
	}
	if got := logging.MaskServerAddr(maskedHostPort("[2a00:1450:4001:80f::200e]", 443)); got != "[2a00:1450:*:*]:443" {
		t.Errorf("masked bracketed IPv6 host:port = %q, want [2a00:1450:*:*]:443", got)
	}
	if got := logging.MaskServerAddr(maskedHostPort("203.0.113.10", 443)); got != "203.0.*.*:443" {
		t.Errorf("masked IPv4 host:port = %q, want 203.0.*.*:443", got)
	}
	if got := logging.MaskServerAddr(maskedHostPort("vpn-node.example.com", 443)); got != "v***.example.com:443" {
		t.Errorf("masked domain host:port = %q, want v***.example.com:443", got)
	}
}
