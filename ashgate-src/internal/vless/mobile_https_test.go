package vless

import (
	"net/netip"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xoutbound "github.com/xtls/xray-core/features/outbound"
)

func TestRUGuardMobileTwitchIPv6(t *testing.T) {
	// Browser DoH returned AAAA, while the VLESS exit only has IPv4.
	raw := []byte(`{
		"log":{"loglevel":"none"},
		"dns":{"queryStrategy":"UseIPv4","hosts":{
			"usher.ttvnw.net":"192.0.2.10", "video.hls.ttvnw.net":"192.0.2.11",
			"static.twitchcdn.net":"192.0.2.14",
			"blocked.ttvnw.net":"192.0.2.12", "private.ttvnw.net":"10.0.0.1",
			"ru.ttvnw.net":"87.250.250.242", "evilttvnw.net":"192.0.2.13"
		}},
		"outbounds":[
			{"tag":"proxy","protocol":"blackhole","streamSettings":{"network":"xhttp"}},
			{"tag":"direct","protocol":"blackhole"},
			{"tag":"block","protocol":"blackhole"}
		],
		"routing":{"rules":[{"ip":["192.0.2.12"],"outboundTag":"block"}]}
	}`)
	run, err := RunCompact(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer run.Close()
	guard := run.(*runInstance).ru
	for _, tc := range []struct{ host, proto, want string }{
		{"usher.ttvnw.net", "tls", "192.0.2.10"},
		{"static.twitchcdn.net", "tls", "192.0.2.14"},
		{"video.hls.ttvnw.net", "quic", "192.0.2.11"},
		{"usher.ttvnw.net", "http", ""},
		{"evilttvnw.net", "tls", ""},
		{"blocked.ttvnw.net", "tls", ""},
		{"private.ttvnw.net", "tls", ""},
		{"ru.ttvnw.net", "tls", ""},
		{"", "tls", ""},
	} {
		for _, ip := range []string{"2001:db8::10", "192.0.2.99"} {
			target := xnet.TCPDestination(xnet.ParseAddress(ip), 443)
			if tc.proto == "quic" {
				target.Network = xnet.Network_UDP
			}
			ctx, ob := makeDispatchCtx("tun", target, tc.host)
			ctx = session.ContextWithContent(ctx, &session.Content{Protocol: tc.proto})
			proxy, direct, block := &stubOutbound{tag: tagProxy}, &stubOutbound{tag: tagDirect}, &stubOutbound{tag: tagBlock}
			dispatchWithRUGuard(ctx, nil, proxy, direct, block, guard)
			want := target
			if tc.want != "" && netip.MustParseAddr(ip).Is6() {
				want.Address = xnet.ParseAddress(tc.want)
			}
			if proxy.calls != 1 || direct.calls != 0 || block.calls != 0 || ob.Target != want || ob.OriginalTarget != target {
				t.Errorf("%s %s %s: got %v, want proxy to %v", tc.host, tc.proto, ip, ob.Target, want)
			}
		}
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
