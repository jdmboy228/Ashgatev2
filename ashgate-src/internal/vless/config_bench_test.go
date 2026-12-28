package vless

import (
	"net/url"
	"testing"

	"ashgate/internal/rubypass"
)

func BenchmarkParseLink(b *testing.B) {
	const base = "vless://" + sampleUUID + "@203.0.113.10:443?security=reality&sni=example.com&fp=chrome&pbk=" + samplePBK + "&sid=abcd"
	extra := url.QueryEscape(`{"xPaddingBytes":"200-400","xmux":{"maxConnections":3}}`)
	for _, tc := range []struct{ name, raw string }{
		{"TCPVision", base + "&type=tcp&flow=xtls-rprx-vision#node"},
		{"XHTTPExtra", base + "&type=xhttp&path=%2Fx&mode=packet-up&extra=" + extra + "#node"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				p, err := ParseLink(tc.raw)
				if err != nil {
					b.Fatal(err)
				}
				if p.Address != "203.0.113.10:443" {
					b.Fatal("unexpected address")
				}
			}
		})
	}
}

func BenchmarkXrayClientJSON(b *testing.B) {
	cfg := xrayGoldenClient(Params{
		Network: "tcp", Security: "reality", SNI: "example.com",
		PublicKey: samplePBK, ShortID: "abcd", Flow: "xtls-rprx-vision",
	})
	for _, tc := range []struct {
		name    string
		routing Routing
	}{
		{"Plain", Routing{}},
		{"RUProtection", Routing{Direct: rubypass.BuiltinDomainsASCII(), RUProtection: true}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			c := cfg
			c.Routing = tc.routing
			b.ReportAllocs()
			for b.Loop() {
				// startBridge leaves RU CIDRs to the in-process guard.
				raw, err := clientJSON(c, false, true)
				if err != nil {
					b.Fatal(err)
				}
				if len(raw) == 0 {
					b.Fatal("empty client config")
				}
			}
		})
	}
}
