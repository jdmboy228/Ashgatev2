package vless

import (
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xoutbound "github.com/xtls/xray-core/features/outbound"
)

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
