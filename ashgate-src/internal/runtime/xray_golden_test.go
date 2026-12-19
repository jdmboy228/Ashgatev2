package runtime

import (
	"slices"
	"testing"

	"ashgate/internal/config"
	"ashgate/internal/golden"
)

func TestXrayGoldenRoutingModes(t *testing.T) {
	cfg := config.Config{
		DirectDomains:   []string{"example.com", "proxy.example.com"},
		RUBypassExclude: []string{"proxy.example.com", "198.51.100.0/24", "203.0.113.1"},
		DNS:             config.DNS{Servers: []string{"192.0.2.53:53", "198.51.100.53:5353"}},
	}
	modes := make(map[string]any)
	for _, mode := range []struct{ name, proxy string }{{"apps", ""}, {"global_proxy", "test"}} {
		cfg.GlobalProxy = mode.proxy
		rt := RoutingFor(&cfg)
		// Sample Direct without snapshotting the entire built-in RU list.
		modes[mode.name] = map[string]any{
			"tunnelDNS": rt.TunnelDNS, "dns": rt.DNS, "raw": rt.Raw,
			"ruProtection": rt.RUProtection, "protectPublished": rt.ProtectPublished,
			"excludeDomains": rt.ExcludeDomains, "excludeIPs": rt.ExcludeIPs,
			"direct": map[string]bool{
				"ru":                slices.Contains(rt.Direct, "ru"),
				"example.com":       slices.Contains(rt.Direct, "example.com"),
				"proxy.example.com": slices.Contains(rt.Direct, "proxy.example.com"),
			},
		}
	}
	golden.Check(t, "xray_routing_modes", modes)
}
