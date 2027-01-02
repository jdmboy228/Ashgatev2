package vless

import (
	"net/netip"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xoutbound "github.com/xtls/xray-core/features/outbound"
)

func TestRUGuardMobilePreferIPv4(t *testing.T) {
	// Browser DoH or Android Private DNS returned AAAA, while the VLESS exit
	// only has IPv4. Cover Polymarket, Cloudflare, CloudFront and Twitch.
	raw := []byte(`{
		"log":{"loglevel":"none"},
		"dns":{"queryStrategy":"UseIPv4","hosts":{
			"polymarket.com":"192.0.2.20",
			"www.polymarket.com":"192.0.2.21",
			"gamma-api.polymarket.com":"192.0.2.22",
			"clob.polymarket.com":"192.0.2.23",
			"dns.google":"192.0.2.24",
			"cloudflare-dns.com":"192.0.2.25",
			"example.com":"192.0.2.26",
			"usher.ttvnw.net":"192.0.2.10",
			"video.hls.ttvnw.net":"192.0.2.11",
			"static.twitchcdn.net":"192.0.2.14",
			"blocked.example.com":"192.0.2.12",
			"private.example.com":"10.0.0.1",
			"linklocal.example.com":"169.254.1.1",
			"ru-ip.example.com":"87.250.250.242",
			"v6only.example.com":"2001:db8::20",
			"direct.example":"192.0.2.27",
			"vk.com":"192.0.2.28",
			"yandex.ru":"192.0.2.29"
		}},
		"outbounds":[
			{"tag":"proxy","protocol":"blackhole","streamSettings":{"network":"xhttp"}},
			{"tag":"direct","protocol":"blackhole"},
			{"tag":"block","protocol":"blackhole"}
		],
		"routing":{"rules":[
			{"ip":["192.0.2.12"],"outboundTag":"block"},
			{"domain":["domain:example"],"outboundTag":"direct"},
			{"domain":["domain:ru","domain:vk.com"],"outboundTag":"direct"}
		]}
	}`)
	run, err := RunCompact(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer run.Close()
	guard := run.(*runInstance).ru
	if guard.preferV4 == nil {
		t.Fatal("compact XHTTP run did not install IPv4 preference")
	}

	type tc struct {
		host, proto, ip, want string
		port                  xnet.Port
	}
	cases := []tc{
		{"polymarket.com", "tls", "2606:4700:440d::6812:22cd", "192.0.2.20", 443},
		{"www.polymarket.com", "tls", "2606:4700:4408::ac40:9933", "192.0.2.21", 443},
		{"gamma-api.polymarket.com", "tls", "2600:9000:2918:c600:6:1a42:a600:93a1", "192.0.2.22", 443},
		{"clob.polymarket.com", "quic", "2606:4700:440d::6812:22cd", "192.0.2.23", 443},
		{"dns.google", "tls", "2001:4860:4860::8888", "192.0.2.24", 443},
		{"cloudflare-dns.com", "tls", "2606:4700::6810:f8f9", "192.0.2.25", 853},
		{"example.com", "tls", "2001:db8::10", "192.0.2.26", 443},
		{"usher.ttvnw.net", "tls", "2001:db8::10", "192.0.2.10", 443},
		{"static.twitchcdn.net", "tls", "2001:db8::10", "192.0.2.14", 443},
		{"video.hls.ttvnw.net", "quic", "2001:db8::10", "192.0.2.11", 443},
		{"polymarket.com", "tls", "192.0.2.99", "", 443},
		{"polymarket.com", "http", "2606:4700:440d::6812:22cd", "", 443},
		{"blocked.example.com", "tls", "2001:db8::10", "", 443},
		{"private.example.com", "tls", "2001:db8::10", "", 443},
		{"linklocal.example.com", "tls", "2001:db8::10", "", 443},
		{"ru-ip.example.com", "tls", "2001:db8::10", "", 443},
		{"v6only.example.com", "tls", "2001:db8::10", "", 443},
		{"direct.example", "tls", "2001:db8::10", "", 443},
		{"vk.com", "tls", "2001:db8::10", "", 443},
		{"yandex.ru", "tls", "2001:db8::10", "", 443},
		{"", "tls", "2606:4700:440d::6812:22cd", "", 443},
	}
	for _, c := range cases {
		target := xnet.TCPDestination(xnet.ParseAddress(c.ip), c.port)
		if c.proto == "quic" {
			target.Network = xnet.Network_UDP
		}
		ctx, ob := makeDispatchCtx("tun", target, c.host)
		ctx = session.ContextWithContent(ctx, &session.Content{Protocol: c.proto})
		proxy, direct, block := &stubOutbound{tag: tagProxy}, &stubOutbound{tag: tagDirect}, &stubOutbound{tag: tagBlock}
		dispatchWithRUGuard(ctx, nil, proxy, direct, block, guard)
		want := target
		if c.want != "" && netip.MustParseAddr(c.ip).Is6() {
			want.Address = xnet.ParseAddress(c.want)
		}
		if proxy.calls != 1 || direct.calls != 0 || block.calls != 0 || ob.Target != want || ob.OriginalTarget != target {
			t.Errorf("%s %s %s:%d: proxy=%d direct=%d block=%d got %v original %v, want proxy to %v",
				c.host, c.proto, c.ip, c.port, proxy.calls, direct.calls, block.calls, ob.Target, ob.OriginalTarget, want)
		}
	}

	// Link-local and unique-local destinations stay untouched even with a
	// sniffed foreign name: they are not global unicast proxy targets.
	for _, ip := range []string{"fe80::1", "fd00::10", "::1"} {
		target := xnet.TCPDestination(xnet.ParseAddress(ip), 443)
		ctx, ob := makeDispatchCtx("tun", target, "polymarket.com")
		ctx = session.ContextWithContent(ctx, &session.Content{Protocol: "tls"})
		proxy, direct, block := &stubOutbound{tag: tagProxy}, &stubOutbound{tag: tagDirect}, &stubOutbound{tag: tagBlock}
		dispatchWithRUGuard(ctx, nil, proxy, direct, block, guard)
		if ob.Target != target || ob.OriginalTarget != target {
			t.Errorf("%s: rewrote non-global destination to %v", ip, ob.Target)
		}
		if proxy.calls+direct.calls+block.calls != 1 {
			t.Errorf("%s: unexpected dispatch counts proxy=%d direct=%d block=%d", ip, proxy.calls, direct.calls, block.calls)
		}
	}

	// dns-in must never rewrite destinations.
	target := xnet.TCPDestination(xnet.ParseAddress("2606:4700:440d::6812:22cd"), 443)
	ctx, ob := makeDispatchCtx(tagDNSIn, target, "polymarket.com")
	ctx = session.ContextWithContent(ctx, &session.Content{Protocol: "tls"})
	proxy, direct, block := &stubOutbound{tag: tagProxy}, &stubOutbound{tag: tagDirect}, &stubOutbound{tag: tagBlock}
	dispatchWithRUGuard(ctx, nil, proxy, direct, block, guard)
	if proxy.calls != 1 || ob.Target != target {
		t.Errorf("dns-in: got %v proxy=%d, want original target", ob.Target, proxy.calls)
	}
}

func TestRUGuardMobilePreferIPv4RequiresXHTTP(t *testing.T) {
	raw := []byte(`{
		"log":{"loglevel":"none"},
		"dns":{"hosts":{"polymarket.com":"192.0.2.20"}},
		"outbounds":[
			{"tag":"proxy","protocol":"blackhole"},
			{"tag":"direct","protocol":"blackhole"},
			{"tag":"block","protocol":"blackhole"}
		]
	}`)
	run, err := RunCompact(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer run.Close()
	guard := run.(*runInstance).ru
	if guard.preferV4 != nil {
		t.Fatal("non-XHTTP compact run installed IPv4 preference")
	}
	target := xnet.TCPDestination(xnet.ParseAddress("2606:4700:440d::6812:22cd"), 443)
	ctx, ob := makeDispatchCtx("tun", target, "polymarket.com")
	ctx = session.ContextWithContent(ctx, &session.Content{Protocol: "tls"})
	proxy, direct, block := &stubOutbound{tag: tagProxy}, &stubOutbound{tag: tagDirect}, &stubOutbound{tag: tagBlock}
	dispatchWithRUGuard(ctx, nil, proxy, direct, block, guard)
	if proxy.calls != 1 || ob.Target != target {
		t.Fatalf("non-XHTTP rewrote %v", ob.Target)
	}
}

func TestRUGuardMobileHTTPSv4(t *testing.T) {
	// Static DNS answers and stub outbounds keep this test entirely offline.
	raw := []byte(`{
		"log":{"loglevel":"none"},
		"dns":{"queryStrategy":"UseIPv4","hosts":{
			"yandex.ru":"192.0.2.10", "mail.ru":"192.0.2.11",
			"blocked.ru":"192.0.2.12", "private.ru":"10.0.0.1",
			"v6.ru":"2001:db8::1", "other.example":"192.0.2.13", "plaintext.ru":"192.0.2.14"
		}},
		"outbounds":[
			{"tag":"proxy","protocol":"blackhole"},
			{"tag":"direct","protocol":"blackhole"},
			{"tag":"block","protocol":"blackhole"},
			{"tag":"ru-https-v4","protocol":"blackhole"}
		],
		"routing":{"rules":[
			{"ip":["192.0.2.12"],"outboundTag":"block"},
			{"domain":["domain:ru"],"ip":["::/0"],"outboundTag":"block"},
			{"domain":["domain:ru"],"outboundTag":"direct"}
		]}
	}`)
	run, err := RunCompact(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer run.Close()
	manager := run.(*runInstance).inst.GetFeature(xoutbound.ManagerType()).(xoutbound.Manager)
	installed, ok := manager.GetHandler(TagRUHTTPSv4).(*ruHTTPSv4)
	if !ok {
		t.Fatal("missing mobile HTTPS handler")
	}
	for host, want := range map[string]string{
		"yandex.ru": "192.0.2.10", "mail.ru": "192.0.2.11",
		"blocked.ru": "", "private.ru": "", "v6.ru": "", "other.example": "", "plaintext.ru": "", "": "",
	} {
		h := *installed
		direct, block := &stubOutbound{tag: tagDirect}, &stubOutbound{tag: tagBlock}
		h.direct, h.Handler = direct, block
		target := xnet.TCPDestination(xnet.ParseAddress("2001:db8::10"), 443)
		ctx, ob := makeDispatchCtx("tun", target, host)
		if host != "plaintext.ru" {
			ctx = session.ContextWithContent(ctx, &session.Content{Protocol: "tls"})
		}
		h.Dispatch(ctx, nil)
		if ob.OriginalTarget != target {
			t.Errorf("%q: original target changed", host)
		}
		if want == "" {
			if direct.calls != 0 || block.calls != 1 || ob.Target != target {
				t.Errorf("%q: unsafe fallback", host)
			}
		} else if direct.calls != 1 || block.calls != 0 || ob.Target.Address.String() != want || ob.Tag != tagDirect || ob.Target.Port != 443 {
			t.Errorf("%q: expected direct HTTPS to %s, got %v", host, want, ob.Target)
		}
	}
}
