package vless

import (
	"encoding/json"
	"strings"
	"testing"

	"ashgate/internal/golden"
)

func xrayGoldenClient(p Params) ClientConfig {
	p.UUID = "00000000-0000-4000-8000-000000000001"
	return ClientConfig{
		Server: "192.0.2.1", ServerPort: 443, Params: p,
		Port: 1080, User: "private-test", Pass: "fake-private",
	}
}

func TestXrayGoldenTransports(t *testing.T) {
	for _, tc := range []struct {
		name   string
		params Params
	}{
		{"tcp_defaults", Params{}},
		{"raw_http", Params{Network: "raw", HeaderType: "http"}},
		{"reality_vision", Params{Security: "reality", SNI: "example.com", PublicKey: strings.Repeat("A", 43), ShortID: "00112233", Flow: "xtls-rprx-vision"}},
		{"tls_vision_udp443", Params{Security: "tls", SNI: "vpn.example.test", Fingerprint: "chrome", ALPN: "h2,http/1.1", PinnedSHA256: strings.Repeat("ab", 32), Flow: "xtls-rprx-vision-udp443"}},
		{"ws_tls", Params{Network: "ws", Security: "tls", SNI: "example.com", Host: "vpn.example.test", Path: "/ws", Flow: "xtls-rprx-vision"}},
		{"grpc", Params{Network: "grpc", ServiceName: "test"}},
		{"grpc_multi_tls", Params{Network: "grpc", Security: "tls", SNI: "example.com", ServiceName: "test", Authority: "vpn.example.test", Mode: "multi"}},
		{"httpupgrade", Params{Network: "httpupgrade", Host: "example.com", Path: "/upgrade"}},
		{"xhttp_reality", Params{Network: "xhttp", Security: "reality", SNI: "example.com", PublicKey: strings.Repeat("A", 43), SpiderX: "/test", Mode: "stream-one", Path: "/stream"}},
		{"xhttp_auto", Params{Network: "xhttp", Security: "tls", SNI: "example.com", Mode: "auto"}},
		{"xhttp_stream_up", Params{Network: "xhttp", Security: "tls", SNI: "example.com", Mode: "stream-up"}},
		{"xhttp_tls_extra", Params{Network: "xhttp", Security: "tls", SNI: "example.com", Host: "vpn.example.test", Path: "/packet", Mode: "packet-up", Extra: json.RawMessage(`{"xPaddingBytes":"200-400","xmux":{"maxConnections":3}}`)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := ClientJSON(xrayGoldenClient(tc.params))
			if err != nil {
				t.Fatal(err)
			}
			golden.Check(t, "xray_"+tc.name, json.RawMessage(raw))
		})
	}
}

func TestXrayGoldenRouting(t *testing.T) {
	c := xrayGoldenClient(Params{Security: "tls", SNI: "vpn.example.test"})
	c.Published = Inbound{Port: 2080, User: "published-test", Pass: "fake-published"}
	c.Routing = Routing{
		Direct:         []string{"ru", "example.com"},
		ExcludeDomains: []string{"proxy.example.com"},
		ExcludeIPs:     []string{"198.51.100.0/24", "203.0.113.1/32"},
		RUProtection:   true, ProtectPublished: true,
		DNS: []string{"https://example.com/dns-query", "tcp://192.0.2.53:53"}, Raw: "192.0.2.53:53",
	}

	// runtime.RoutingFor maps GlobalProxy to TunnelDNS. startBridge leaves
	// RU CIDRs to the in-process guard, while ClientJSON emits the full list.
	for _, tc := range []struct {
		name      string
		tunnelDNS bool
	}{{"apps", false}, {"global_proxy", true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := c
			cfg.Routing.TunnelDNS = tc.tunnelDNS
			raw, err := clientJSON(cfg, false, true)
			if err != nil {
				t.Fatal(err)
			}
			golden.Check(t, "xray_"+tc.name, json.RawMessage(raw))
		})
	}
	t.Run("probe", func(t *testing.T) {
		cfg := c
		cfg.Published = Inbound{}
		raw, err := clientJSON(cfg, false, false)
		if err != nil {
			t.Fatal(err)
		}
		golden.Check(t, "xray_probe", json.RawMessage(raw))
	})
	t.Run("full_ru", func(t *testing.T) {
		raw, err := ClientJSON(c)
		if err != nil {
			t.Fatal(err)
		}
		golden.Check(t, "xray_full_ru", json.RawMessage(raw))
	})
	t.Run("direct_no_raw_dns", func(t *testing.T) {
		cfg := c
		cfg.Routing = Routing{Direct: []string{"example.com"}, DNS: []string{"https://example.com/dns-query"}}
		raw, err := ClientJSON(cfg)
		if err != nil {
			t.Fatal(err)
		}
		golden.Check(t, "xray_direct_no_raw_dns", json.RawMessage(raw))
	})
}
