//go:build !race

package mobile

import (
	"bytes"
	"context"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf/serial"

	"ashgate/internal/mobilecfg"
)

func TestCompactYandexRoutes(t *testing.T) {
	p, err := mobilecfg.FromLink(fakeLink)
	if err != nil {
		t.Fatal(err)
	}
	for _, ipv6 := range []bool{false, true} {
		raw, err := mobilecfg.XrayJSONCompact(p, "192.0.2.99", ipv6)
		if err != nil {
			t.Fatal(err)
		}
		raw = bytes.ReplaceAll(raw, []byte(`,"geosite:category-ru"`), nil)
		cfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		inst, err := core.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer inst.Close()
		router := inst.GetFeature(routing.RouterType()).(routing.Router)
		for _, network := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
			for _, ip := range []string{"192.0.2.10", "2001:db8::10"} {
				web := mobilecfg.TagDirect
				if !ipv6 && ip == "2001:db8::10" {
					web = mobilecfg.TagBlock
					if network == xnet.Network_TCP {
						web = "ru-https-v4"
					}
				}
				for host, want := range map[string]string{
					"yandex.ru": web, "ya.ru": web, "mail.ru": web,
					"yastatic.net": web, "avatars.mds.yandex.net": web,
					"common.dot.dns.yandex.net": mobilecfg.TagBlock,
					"resolver.dns.yandex.ru":    mobilecfg.TagBlock,
					"yandex.ru.example.org":     mobilecfg.TagProxy,
				} {
					if got := pickRoute(router, mobilecfg.TagTun, network, ip, 443, host); got != want {
						t.Errorf("IPv6=%t %v %s %s: got %s, want %s", ipv6, network, ip, host, got, want)
					}
				}
			}
		}
	}
}

func pickRoute(router routing.Router, inbound string, network xnet.Network, ip string, port uint16, domain string) string {
	out := &session.Outbound{Target: xnet.Destination{Network: network, Address: xnet.ParseAddress(ip), Port: xnet.Port(port)}}
	if domain != "" {
		out.RouteTarget = xnet.Destination{Network: network, Address: xnet.DomainAddress(domain), Port: xnet.Port(port)}
	}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: inbound})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{out})
	if route, err := router.PickRoute(routingsession.AsRoutingContext(ctx)); err == nil {
		return route.GetOutboundTag()
	}
	return mobilecfg.TagProxy
}

// TestRouterWithoutGeodata verifies real Xray routing from mobilecfg without
// requiring geosite.dat (stripping only geosite:category-ru from the JSON),
// including Yandex DoH/DoT blocking, RU CIDRs, and allowDirectIPv6 fast-fail.
func TestRouterWithoutGeodata(t *testing.T) {
	p, err := mobilecfg.FromLink(fakeLink)
	if err != nil {
		t.Fatal(err)
	}
	stripGeosite := func(raw []byte) []byte {
		return bytes.ReplaceAll(raw, []byte(`,"geosite:category-ru"`), nil)
	}

	for _, allowIPv6 := range []bool{true, false} {
		name := "allowIPv6"
		ruV6Want := mobilecfg.TagDirect
		if !allowIPv6 {
			name = "blockIPv6"
			ruV6Want = mobilecfg.TagBlock
		}
		t.Run(name, func(t *testing.T) {
			raw, err := mobilecfg.XrayJSONWithOptions(p, "192.0.2.99", allowIPv6)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := serial.LoadJSONConfig(bytes.NewReader(stripGeosite(raw)))
			if err != nil {
				t.Fatal(err)
			}
			inst, err := core.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer inst.Close()
			router := inst.GetFeature(routing.RouterType()).(routing.Router)

			cases := []struct {
				what    string
				inbound string
				network xnet.Network
				ip      string
				port    uint16
				domain  string
				want    string
			}{
				{"Yandex DoT IP", mobilecfg.TagTun, xnet.Network_TCP, "77.88.8.8", 853, "", mobilecfg.TagBlock},
				{"Yandex DoT domain", mobilecfg.TagTun, xnet.Network_TCP, "87.250.250.242", 853, "common.dot.dns.yandex.net", mobilecfg.TagBlock},
				{"Yandex DoH IPv6", mobilecfg.TagTun, xnet.Network_TCP, "2a02:6b8::feed:0ff", 443, "", mobilecfg.TagBlock},
				{"Foreign DoT", mobilecfg.TagTun, xnet.Network_TCP, "1.1.1.1", 853, "", mobilecfg.TagProxy},
				{"RU domain v4", mobilecfg.TagTun, xnet.Network_TCP, "1.1.1.1", 443, "example.ru", mobilecfg.TagDirect},
				{"RU ecosystem domain v4", mobilecfg.TagTun, xnet.Network_TCP, "1.1.1.1", 443, "wbbasket.net", mobilecfg.TagDirect},
				{"RU domain v6", mobilecfg.TagTun, xnet.Network_TCP, "2606:4700:4700::1111", 443, "example.ru", ruV6Want},
				{"RU v4 CIDR", mobilecfg.TagTun, xnet.Network_TCP, "87.250.250.242", 443, "", mobilecfg.TagDirect},
				{"RU v6 CIDR", mobilecfg.TagTun, xnet.Network_TCP, "2a02:6b8::1", 443, "", ruV6Want},
				{"Foreign v6", mobilecfg.TagTun, xnet.Network_TCP, "2606:4700:4700::1111", 443, "", mobilecfg.TagProxy},
				{"LAN v6", mobilecfg.TagTun, xnet.Network_TCP, "fd00::10", 443, "", mobilecfg.TagDirect},
			}
			for _, c := range cases {
				got := pickRoute(router, c.inbound, c.network, c.ip, c.port, c.domain)
				if got != c.want {
					t.Errorf("%s goes to %q, want %q", c.what, got, c.want)
				}
			}
		})
	}
}
