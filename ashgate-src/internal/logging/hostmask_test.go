package logging

import "testing"

// TestMaskHostsInTextMasks covers the four passes: bracketed IPv6 (+port),
// bare IPv6, IPv4 (+port), and domains (+port), plus the CGNAT range.
func TestMaskHostsInTextMasks(t *testing.T) {
	cases := []struct{ in, want string }{
		// Domains.
		{"host1.example.com", "h***.example.com"},
		{"vpn-node.example.com:443", "v***.example.com:443"},
		{"resolve vpn-node.example.com now", "resolve v***.example.com now"},
		{"myvps.example.com:443", "m***.example.com:443"},

		// IPv4.
		{"203.0.113.10", "203.0.*.*"},
		{"dial tcp 203.0.113.10:443: i/o timeout", "dial tcp 203.0.*.*:443: i/o timeout"},
		{"route 203.0.113.7", "route 203.0.*.*"},
		{"203.0.113.9:53", "203.0.*.*:53"},

		// IPv6, bracketed and bare.
		{"[2001:db8:85a3::8a2e:370:7334]:443", "[2001:db8:*:*]:443"},
		{"[2001:db8::1]", "[2001:db8:*:*]"},
		{"2001:db8::1", "2001:db8:*:*"},
		{"via 2001:db8:1::2", "via 2001:db8:*:*"},

		// CGNAT 100.64.0.0/10.
		{"resolver 100.64.1.2:53", "resolver 100.64.*.*:53"},
		{"100.64.0.9", "100.64.*.*"},

		// The reply form Xray logs on a failed lookup (Info severity).
		{
			"[Info] app/dns: failed to lookup ip for domain example.com at server DOH//dns.example.com in serial query mode > context deadline exceeded",
			"[Info] app/dns: failed to lookup ip for domain e***.com at server DOH//d***.example.com in serial query mode > context deadline exceeded",
		},
		{
			"[Warning] app/dns: failed to lookup ip for domain api.example.com at server TCP//100.64.1.2:53 in parallel query mode > i/o timeout",
			"[Warning] app/dns: failed to lookup ip for domain a***.example.com at server TCP//100.64.*.*:53 in parallel query mode > i/o timeout",
		},

		// freedom dial text with IPv6.
		{"[Info] proxy/freedom: tcp:[2001:db8:85a3::1]:443", "[Info] proxy/freedom: tcp:[2001:db8:*:*]:443"},
		{"[Info] proxy/freedom: tcp:2001:db8::1", "[Info] proxy/freedom: tcp:2001:db8:*:*"},
	}
	for _, c := range cases {
		if got := MaskHostsInText(c.in); got != c.want {
			t.Errorf("MaskHostsInText(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestMaskHostsInTextLeavesSafeText pins the false positives the function
// must not mask: Go identifiers and types, source locations and file names,
// route/package tokens and version numbers.
func TestMaskHostsInTextLeavesSafeText(t *testing.T) {
	safe := []string{
		// Go identifiers and types: the TLD is not lower-case letters.
		"context.Canceled",
		"net.OpError",
		"io.EOF",
		"errors.Is(err, context.Canceled)",
		// Source locations and file names.
		"xray.go:123",
		"internal/logging/sanitize.go",
		"foo.json",
		"bar.log",
		"baz.md",
		"rules.yaml",
		"main.kt:42",
		"lib.so",
		"archive.zip",
		"config.conf",
		"app.ini",
		"index.php",
		"script.py",
		"lib.rs",
		"bundle.js",
		"types.ts",
		"server.pem",
		"cert.crt",
		"private.key",
		// Package and route tokens have no dot TLD.
		"app/dns",
		"proxy/freedom",
		"inboundTag app/dns -> dns-out",
		// Versions: numeric last label.
		"1.8.24",
		"v1.260327.1",
		"go 1.27.3",
		// A function-call token: a domain followed by "(".
		"fn.call() failed",
		"then fn.call(1)",
	}
	for _, s := range safe {
		if got := MaskHostsInText(s); got != s {
			t.Errorf("MaskHostsInText(%q) = %q, want unchanged", s, got)
		}
	}
}

// TestMaskHostsInTextAlreadyMasked checks idempotency and that the values
// MaskServerAddr already produced are never masked a second time.
func TestMaskHostsInTextAlreadyMasked(t *testing.T) {
	already := []string{
		"203.0.*.*",
		"203.0.*.*:443",
		"100.64.*.*",
		"100.64.*.*:53",
		"[2001:db8:*:*]",
		"[2001:db8:*:*]:443",
		"h***.example.com",
		"v***.example.com:443",
	}
	for _, s := range already {
		if got := MaskHostsInText(s); got != s {
			t.Errorf("MaskHostsInText(%q) = %q, want unchanged", s, got)
		}
	}

	inputs := []string{
		"dial 203.0.113.10:443 and [2001:db8:85a3::1]:443",
		"host vpn-node.example.com:443, cgnat 100.64.1.2:53",
		"[Info] app/dns: failed to lookup ip for domain example.com at server DOH//dns.example.com",
	}
	for _, in := range inputs {
		once := MaskHostsInText(in)
		twice := MaskHostsInText(once)
		if twice != once {
			t.Errorf("not idempotent:\n once  = %q\n twice = %q", once, twice)
		}
	}
}

// TestMaskHostsInTextAfterSanitize pins the pipeline order: SanitizeText
// handles credentials, MaskHostsInText handles addresses.
func TestMaskHostsInTextAfterSanitize(t *testing.T) {
	in := `dial 203.0.113.10:443 password=hunter2 host vpn-node.example.com`
	want := `dial 203.0.*.*:443 password=[REDACTED] host v***.example.com`
	if got := MaskHostsInText(SanitizeText(in)); got != want {
		t.Errorf("pipeline = %q, want %q", got, want)
	}
}

// TestMaskServerAddrCGNAT pins that the shared address range 100.64.0.0/10 is
// masked like any other public IPv4 address (it is not RFC1918).
func TestMaskServerAddrCGNAT(t *testing.T) {
	cases := []struct{ in, want string }{
		{"100.64.1.2:53", "100.64.*.*:53"},
		{"100.64.0.1", "100.64.*.*"},
		{"100.127.255.254:443", "100.127.*.*:443"},
	}
	for _, c := range cases {
		if got := MaskServerAddr(c.in); got != c.want {
			t.Errorf("MaskServerAddr(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
