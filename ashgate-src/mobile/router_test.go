package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf/serial"

	"ashgate/internal/mobilecfg"
)

// Fake servers only: documentation addresses and made-up keys.
const fakeLink = "vless://11111111-2222-4333-8444-555555555555@server.example:8443?type=xhttp&security=reality" +
	"&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12&sni=www.example.org&path=%2Fapi#Test"

// TestRouter loads each kind of profile into the real Xray with the geodata
// the APK ships and asks its router where connections go. CI sets
// ASHGATE_GEODATA to the directory with geoip.dat and geosite.dat.
func TestRouter(t *testing.T) {
	dir := os.Getenv("ASHGATE_GEODATA")
	if dir == "" {
		t.Skip("ASHGATE_GEODATA is not set")
	}
	if _, err := os.Stat(filepath.Join(dir, "geosite.dat")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("xray.location.asset", dir)

	link, err := ParseLink(fakeLink)
	if err != nil {
		t.Fatal(err)
	}
	socks, err := ParseProxy("socks5", "", "192.0.2.10", 1080, "user", "secret")
	if err != nil {
		t.Fatal(err)
	}
	httpProxy, err := ParseProxy("http", "", "192.0.2.11", 3128, "", "")
	if err != nil {
		t.Fatal(err)
	}

	type conn struct {
		what    string
		inbound string
		network xnet.Network
		ip      string
		port    uint16
		domain  string // the sniffed name, if any
		want    string
	}
	// russian is an address in Russia outside Yandex DNS; russianV6 is a RU IPv6 address outside Yandex DNS.
	const foreign, russian, russianV6, yandexDNS = "1.1.1.1", "87.250.250.242", "2a02:6b8::1", "77.88.8.8"
	common := []conn{
		{"a foreign site", mobilecfg.TagTun, xnet.Network_TCP, foreign, 443, "example.com", mobilecfg.TagProxy},
		{"a foreign address without a name", mobilecfg.TagTun, xnet.Network_TCP, foreign, 443, "", mobilecfg.TagProxy},
		{"a foreign IPv6 address", mobilecfg.TagTun, xnet.Network_TCP, "2606:4700:4700::1111", 443, "", mobilecfg.TagProxy},
		{".ru", mobilecfg.TagTun, xnet.Network_TCP, foreign, 443, "example.ru", mobilecfg.TagDirect},
		{"a subdomain of .ru", mobilecfg.TagTun, xnet.Network_TCP, foreign, 80, "www.example.ru", mobilecfg.TagDirect},
		{".su", mobilecfg.TagTun, xnet.Network_TCP, foreign, 443, "example.su", mobilecfg.TagDirect},
		{".рф", mobilecfg.TagTun, xnet.Network_TCP, foreign, 443, "example.xn--p1ai", mobilecfg.TagDirect},
		{"geosite:category-ru", mobilecfg.TagTun, xnet.Network_TCP, foreign, 443, "vk.com", mobilecfg.TagDirect},
		{"non-.ru RU ecosystem domain", mobilecfg.TagTun, xnet.Network_TCP, foreign, 443, "wbbasket.net", mobilecfg.TagDirect},
		{"a Russian address without a name", mobilecfg.TagTun, xnet.Network_TCP, russian, 443, "", mobilecfg.TagDirect},
		{"a Russian address with a foreign name", mobilecfg.TagTun, xnet.Network_TCP, russian, 443, "example.com", mobilecfg.TagDirect},
		{"a local address", mobilecfg.TagTun, xnet.Network_TCP, "192.168.1.10", 443, "", mobilecfg.TagDirect},
		{"a local IPv6 address", mobilecfg.TagTun, xnet.Network_TCP, "fd00::10", 443, "", mobilecfg.TagDirect},
		{"a name that only ends like .ru", mobilecfg.TagTun, xnet.Network_TCP, foreign, 443, "example.guru", mobilecfg.TagProxy},
		{"DNS over UDP", mobilecfg.TagTun, xnet.Network_UDP, foreign, 53, "", mobilecfg.TagDNS},
		{"DNS over TCP", mobilecfg.TagTun, xnet.Network_TCP, foreign, 53, "", mobilecfg.TagDNS},
		{"DNS to a Russian server", mobilecfg.TagTun, xnet.Network_UDP, yandexDNS, 53, "", mobilecfg.TagDNS},
		// Non-Russian DoT goes through the proxy; Yandex DoH/DoT is blocked.
		{"DoT to a foreign resolver", mobilecfg.TagTun, xnet.Network_TCP, foreign, 853, "", mobilecfg.TagProxy},
		{"DoT to a Russian resolver", mobilecfg.TagTun, xnet.Network_TCP, yandexDNS, 853, "", mobilecfg.TagBlock},
		{"DoT by a Russian name", mobilecfg.TagTun, xnet.Network_TCP, russian, 853, "common.dot.dns.yandex.net", mobilecfg.TagBlock},
		{"DoQ to a Russian resolver", mobilecfg.TagTun, xnet.Network_UDP, yandexDNS, 853, "", mobilecfg.TagBlock},
		{"DoH to a Russian resolver's address", mobilecfg.TagTun, xnet.Network_TCP, yandexDNS, 443, "", mobilecfg.TagBlock},
		{"DoH to a Russian resolver's name", mobilecfg.TagTun, xnet.Network_TCP, russian, 443, "common.dot.dns.yandex.net", mobilecfg.TagBlock},
		{"DoH to Yandex DNS over IPv6", mobilecfg.TagTun, xnet.Network_TCP, "2a02:6b8::feed:0ff", 443, "", mobilecfg.TagBlock},
		{"another Yandex site stays direct", mobilecfg.TagTun, xnet.Network_TCP, russian, 443, "ya.ru", mobilecfg.TagDirect},
		{"Xray's own DNS query", mobilecfg.TagDNSIn, xnet.Network_TCP, foreign, 443, "", mobilecfg.TagProxy},
	}
	for name, tc := range map[string]struct {
		profile string
		udp     string // where foreign UDP goes
	}{
		"vless":  {link, mobilecfg.TagProxy},
		"socks5": {socks, mobilecfg.TagProxy},
		"http":   {httpProxy, mobilecfg.TagBlock},
	} {
		for _, allowIPv6 := range []bool{true, false} {
			subName := name + "/ipv6-direct"
			ruV6Want := mobilecfg.TagDirect
			if !allowIPv6 {
				subName = name + "/ipv6-block"
				ruV6Want = mobilecfg.TagBlock
			}
			t.Run(subName, func(t *testing.T) {
				var p mobilecfg.Profile
				if err := json.Unmarshal([]byte(tc.profile), &p); err != nil {
					t.Fatal(err)
				}
				raw, err := mobilecfg.XrayJSONWithOptions(p, "", allowIPv6)
				if err != nil {
					t.Fatal(err)
				}
				cfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				if len(cfg.Inbound) != 1 {
					t.Fatalf("%d inbounds", len(cfg.Inbound))
				}
				inst, err := core.New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer inst.Close()
				router := inst.GetFeature(routing.RouterType()).(routing.Router)

				conns := append([]conn{
					{"foreign UDP", mobilecfg.TagTun, xnet.Network_UDP, foreign, 443, "", tc.udp},
					{"RU IPv6 address without a name", mobilecfg.TagTun, xnet.Network_TCP, russianV6, 443, "", ruV6Want},
					{"RU domain over RU IPv6", mobilecfg.TagTun, xnet.Network_TCP, russianV6, 443, "ya.ru", ruV6Want},
					{"RU domain over foreign IPv6", mobilecfg.TagTun, xnet.Network_TCP, "2606:4700:4700::1111", 443, "example.ru", ruV6Want},
				}, common...)
				for _, c := range conns {
					target := xnet.Destination{Network: c.network, Address: xnet.ParseAddress(c.ip), Port: xnet.Port(c.port)}
					out := &session.Outbound{Target: target}
					if c.domain != "" {
						out.RouteTarget = xnet.Destination{Network: c.network, Address: xnet.DomainAddress(c.domain), Port: xnet.Port(c.port)}
					}
					ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: c.inbound})
					ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{out})
					got := mobilecfg.TagProxy // the first outbound takes what no rule matches
					if route, err := router.PickRoute(routingsession.AsRoutingContext(ctx)); err == nil {
						got = route.GetOutboundTag()
					}
					if got != c.want {
						t.Errorf("%s goes to %q, want %q", c.what, got, c.want)
					}
				}
			})
		}
	}
}

func TestFormatErrorAndCheckNotRunning(t *testing.T) {
	Stop()
	if err := Check(""); err == nil {
		t.Fatal("Check succeeded when nothing runs")
	}
	v, err := mobilecfg.FromLink(fakeLink)
	if err != nil {
		t.Fatal(err)
	}
	masked := formatError(v, errors.New("VLESS: dial server.example:8443 sni www.example.org"))
	if strings.Contains(masked.Error(), "server.example") || strings.Contains(masked.Error(), "www.example.org") {
		t.Fatalf("unmasked VLESS error: %v", masked)
	}
	px, err := mobilecfg.Proxy("socks5", "", "192.0.2.10", 1080, "alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	pxErr := formatError(px, errors.New("VLESS: сервер отклонил соединение (192.0.2.10)"))
	if !strings.HasPrefix(pxErr.Error(), "Прокси: ") || strings.Contains(pxErr.Error(), "192.0.2.10") {
		t.Fatalf("unexpected proxy error format: %v", pxErr)
	}
	cancelErr := formatError(v, context.Canceled)
	if cancelErr.Error() != "Подключение отменено" {
		t.Fatalf("canceled error = %q, want %q", cancelErr.Error(), "Подключение отменено")
	}
}

func TestStopDoesNotBlockOnCheckAndIdempotent(t *testing.T) {
	// Повторные и конкурентные вызовы Stop/Check в остановленном состоянии не должны паниковать или зависать.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			Stop()
			if err := Check(""); err == nil {
				t.Errorf("Check succeeded while stopped")
			}
		}
	}()
	<-done
}

func TestSetPhysicalIPv6AndHelper(t *testing.T) {
	t.Cleanup(func() {
		physicalIPv6Set.Store(false)
		physicalIPv6.Store(false)
	})
	SetPhysicalIPv6(true)
	if !allowDirectIPv6() {
		t.Fatal("allowDirectIPv6() = false after SetPhysicalIPv6(true)")
	}
	SetPhysicalIPv6(false)
	if allowDirectIPv6() {
		t.Fatal("allowDirectIPv6() = true after SetPhysicalIPv6(false)")
	}

	for _, bad := range []string{
		"192.0.2.1", "::1", "fe80::1", "fc00::1", "fd6f:a5b9:7e11::1", "ff02::1", "fec0::1", "::",
	} {
		if isGlobalUnicastIPv6(net.ParseIP(bad)) {
			t.Errorf("isGlobalUnicastIPv6(%s) = true, want false", bad)
		}
	}
	for _, good := range []string{"2001:db8::1", "2a02:6b8::1", "2606:4700:4700::1111"} {
		if !isGlobalUnicastIPv6(net.ParseIP(good)) {
			t.Errorf("isGlobalUnicastIPv6(%s) = false, want true", good)
		}
	}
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
				target := xnet.Destination{Network: c.network, Address: xnet.ParseAddress(c.ip), Port: xnet.Port(c.port)}
				out := &session.Outbound{Target: target}
				if c.domain != "" {
					out.RouteTarget = xnet.Destination{Network: c.network, Address: xnet.DomainAddress(c.domain), Port: xnet.Port(c.port)}
				}
				ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: c.inbound})
				ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{out})
				got := mobilecfg.TagProxy
				if route, err := router.PickRoute(routingsession.AsRoutingContext(ctx)); err == nil {
					got = route.GetOutboundTag()
				}
				if got != c.want {
					t.Errorf("%s goes to %q, want %q", c.what, got, c.want)
				}
			}
		})
	}
}
