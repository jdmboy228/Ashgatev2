package vless

import (
	"encoding/json"
	"testing"
)

func TestExtractProxyServer(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "vless ipv4",
			raw:  `{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"203.0.113.10","port":443}]}},{"tag":"direct","protocol":"freedom"}]}`,
			want: "203.0.113.10:443",
		},
		{
			name: "vless ipv6",
			raw:  `{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"2001:db8::1","port":8443}]}}]}`,
			want: "[2001:db8::1]:8443",
		},
		{
			name: "vless domain",
			raw:  `{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"vpn.example.org","port":443}]}}]}`,
			want: "vpn.example.org:443",
		},
		{
			name: "socks flat settings",
			raw:  `{"outbounds":[{"tag":"proxy","protocol":"socks","settings":{"address":"192.0.2.10","port":1080}}]}`,
			want: "192.0.2.10:1080",
		},
		{
			name: "http servers list",
			raw:  `{"outbounds":[{"tag":"proxy","protocol":"http","settings":{"servers":[{"address":"192.0.2.11","port":3128}]}}]}`,
			want: "192.0.2.11:3128",
		},
		{
			name: "proxy tag second",
			raw:  `{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.2","port":443}]}}]}`,
			want: "198.51.100.2:443",
		},
		{
			name: "freedom only",
			raw:  `{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`,
			want: "",
		},
		{
			name: "invalid json",
			raw:  `{`,
			want: "",
		},
		{
			name: "invalid port",
			raw:  `{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"203.0.113.10","port":0}]}}]}`,
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractProxyServer([]byte(tc.raw)); got != tc.want {
				t.Fatalf("extractProxyServer() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRunRegistersAndRemovesHandshakeGate(t *testing.T) {
	const srvHost = "203.0.113.55"
	const srvPort = 8443
	const server = "203.0.113.55:8443"

	out, err := Outbound(srvHost, srvPort, Params{
		UUID:      "11111111-2222-4333-8444-555555555555",
		Network:   "xhttp",
		Security:  "reality",
		SNI:       "www.example.org",
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		ShortID:   "ab12",
		Path:      "/xh",
		Mode:      "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"access": "none", "error": "none", "loglevel": "none"},
		"outbounds": []any{out},
	})
	if err != nil {
		t.Fatal(err)
	}

	if gateLimit(server) != 0 {
		t.Fatalf("gate already registered before Run")
	}

	c, err := Run(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := gateLimit(server); got != gateHigh {
		_ = c.Close()
		t.Fatalf("gateLimit during Run = %d, want %d", got, gateHigh)
	}

	_ = c.Close()
	if got := gateLimit(server); got != 0 {
		t.Fatalf("gateLimit after Close = %d, want 0", got)
	}

	// Failed Run (invalid config after proxy outbound) must clean up the gate entry.
	badRaw, err := json.Marshal(map[string]any{
		"outbounds": []any{
			out,
			map[string]any{"tag": "broken", "protocol": "nonexistent-protocol"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Run(badRaw); err == nil {
		t.Fatal("expected Run to fail on invalid outbound protocol")
	}
	if got := gateLimit(server); got != 0 {
		t.Fatalf("gateLimit after failed Run = %d, want 0", got)
	}
}
