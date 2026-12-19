package mobilecfg

import (
	"encoding/json"
	"testing"

	"ashgate/internal/golden"
)

func TestXrayGoldenMobileRouting(t *testing.T) {
	p, err := FromLink("vless://00000000-0000-4000-8000-000000000001@vpn.example.test:443?security=tls&type=xhttp&path=%2Fstream")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name            string
		allowDirectIPv6 bool
	}{{"ipv4", false}, {"dual_stack", true}} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := XrayJSONCompact(p, "192.0.2.1", tc.allowDirectIPv6)
			if err != nil {
				t.Fatal(err)
			}
			golden.Check(t, "xray_mobile_"+tc.name, json.RawMessage(raw))
		})
	}
}
