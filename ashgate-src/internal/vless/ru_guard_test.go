package vless

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	xraylog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"

	"ashgate/internal/logging"
)

type capturedEvent struct {
	level, component, event, message string
	fields                           map[string]any
}

func captureLogObserver(t *testing.T) *[]capturedEvent {
	t.Helper()
	var mu sync.Mutex
	var events []capturedEvent
	SetLogObserver(func(l, c, e, m string, f map[string]any) {
		mu.Lock()
		events = append(events, capturedEvent{l, c, e, m, f})
		mu.Unlock()
	})
	t.Cleanup(func() { SetLogObserver(nil) })
	return &events
}

type stubOutbound struct {
	tag   string
	calls int
}

func (s *stubOutbound) Start() error                                  { return nil }
func (s *stubOutbound) Close() error                                  { return nil }
func (s *stubOutbound) Tag() string                                   { return s.tag }
func (s *stubOutbound) SenderSettings() *serial.TypedMessage          { return nil }
func (s *stubOutbound) ProxySettings() *serial.TypedMessage           { return nil }
func (s *stubOutbound) Dispatch(_ context.Context, _ *transport.Link) { s.calls++ }

func makeDispatchCtx(inboundTag string, target xnet.Destination, routeDomain string) (context.Context, *session.Outbound) {
	ob := &session.Outbound{
		OriginalTarget: target,
		Target:         target,
	}
	if routeDomain != "" {
		ob.RouteTarget = xnet.Destination{
			Network: target.Network,
			Address: xnet.DomainAddress(routeDomain),
			Port:    target.Port,
		}
	}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: inboundTag})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
	return ctx, ob
}

func TestRUGuardParseConfig(t *testing.T) {
	rawAllow, _ := json.Marshal(map[string]any{
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"domain": []string{"domain:ru", "domain:wbbasket.net", "geosite:category-ru"}, "outboundTag": tagDirect},
			},
		},
	})
	doms, allowV6 := parseRUGuardConfig(rawAllow)
	if !allowV6 {
		t.Fatal("allowDirectIPv6 = false, want true")
	}
	if len(doms) != 2 || doms[0] != "ru" || doms[1] != "wbbasket.net" {
		t.Fatalf("directDomains = %v, want [ru wbbasket.net]", doms)
	}

	rawBlock, _ := json.Marshal(map[string]any{
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"domain": []string{"domain:ru"}, "ip": []string{"::/0"}, "outboundTag": tagBlock},
				map[string]any{"domain": []string{"domain:ru"}, "outboundTag": tagDirect},
			},
		},
	})
	_, allowV6 = parseRUGuardConfig(rawBlock)
	if allowV6 {
		t.Fatal("allowDirectIPv6 = true, want false when ::/0 block rule exists")
	}
}

func TestRUGuardObserveDNSAndConflict(t *testing.T) {
	events := captureLogObserver(t)
	ru := newRUGuard(nil)
	r := &runInstance{inst: &instance{}, tr: newRunTracker(), ru: ru}
	setActiveRun(r)
	t.Cleanup(func() { clearActiveRun(r) })

	// 1. Non-CIDR RU domain populates cache even without observer/rate limits.
	observeDNS(&xraylog.DNSLog{
		Server: "localhost",
		Domain: "wbbasket.net.",
		Result: []net.IP{net.ParseIP("185.53.177.10")},
		Status: xraylog.DNSQueried,
	})
	if !ru.cache.IsDirectRU(netip.MustParseAddr("185.53.177.10")) {
		t.Fatal("185.53.177.10 was not recorded as direct RU")
	}

	// 2. Local names, private IPs, static RU CIDRs, and Yandex DNS are NOT cached.
	observeDNS(&xraylog.DNSLog{
		Domain: "router.lan.",
		Result: []net.IP{net.ParseIP("185.53.177.11")},
	})
	observeDNS(&xraylog.DNSLog{
		Domain: "example.ru.",
		Result: []net.IP{net.ParseIP("192.168.1.10"), net.ParseIP("87.250.250.242"), net.ParseIP("77.88.8.8")},
	})
	for _, skip := range []string{"185.53.177.11", "192.168.1.10", "87.250.250.242", "77.88.8.8"} {
		if ru.cache.IsDirectRU(netip.MustParseAddr(skip)) {
			t.Fatalf("%s should not be in ResolvedIPCache", skip)
		}
	}

	// 3. Shared CDN conflict: non-RU domain resolves to same IP -> conflict logged (masked!), bypass disabled.
	observeDNS(&xraylog.DNSLog{
		Server: "DOH//1.1.1.1",
		Domain: "cdn.example.com.",
		Result: []net.IP{net.ParseIP("185.53.177.10")},
		Status: xraylog.DNSQueried,
	})
	if ru.cache.IsDirectRU(netip.MustParseAddr("185.53.177.10")) {
		t.Fatal("conflicted IP must return false from IsDirectRU")
	}

	var conflicts []capturedEvent
	for _, ev := range *events {
		if ev.event == logging.EventRoutingRUIPConflict {
			conflicts = append(conflicts, ev)
		}
	}
	if len(conflicts) != 1 {
		t.Fatalf("conflict events = %d, want 1 (%+v)", len(conflicts), *events)
	}
	ev := conflicts[0]
	if ev.level != "DEBUG" || ev.component != "routing" {
		t.Fatalf("conflict event = %+v, want DEBUG/routing", ev)
	}
	if ev.fields["ip"] != "185.53.*.*" || ev.fields["ru_domain"] != "w***.net" || ev.fields["non_ru_domain"] != "c***.example.com" {
		t.Fatalf("conflict fields not properly masked: %+v", ev.fields)
	}
}

func TestRUGuardObserveDNSWithoutLogObserver(t *testing.T) {
	SetLogObserver(nil)
	ru := newRUGuard(nil)
	r := &runInstance{inst: &instance{}, tr: newRunTracker(), ru: ru}
	setActiveRun(r)
	t.Cleanup(func() { clearActiveRun(r) })

	observeDNS(&xraylog.DNSLog{
		Domain: "wbbasket.net.",
		Result: []net.IP{net.ParseIP("185.53.177.33")},
	})
	if !ru.cache.IsDirectRU(netip.MustParseAddr("185.53.177.33")) {
		t.Fatal("ResolvedIPCache should still record DNS answers when LogObserver is nil")
	}
}

func TestRUGuardWrapOutboundRerouteAndObserver(t *testing.T) {
	events := captureLogObserver(t)
	ru := newRUGuard(nil)
	ru.cache.Note(netip.MustParseAddr("185.53.177.10"), "wbbasket.net", true, 5*time.Minute)
	ru.cache.Note(netip.MustParseAddr("2001:db8:1::10"), "wbbasket.net", true, 5*time.Minute)

	proxyH := &stubOutbound{tag: tagProxy}
	directH := &stubOutbound{tag: tagDirect}
	blockH := &stubOutbound{tag: tagBlock}
	wrapped := wrapProxyOutbound(proxyH, directH, blockH, ru)

	_, linkW := pipe.New()
	linkR, _ := pipe.New()
	link := &transport.Link{Reader: linkR, Writer: linkW}

	// 1. Cached RU IPv4 without sniffed domain -> rerouted to directH.
	ctx, ob := makeDispatchCtx("tun", xnet.TCPDestination(xnet.ParseAddress("185.53.177.10"), 443), "")
	wrapped.Dispatch(ctx, link)
	if directH.calls != 1 || proxyH.calls != 0 || ob.Tag != tagDirect {
		t.Fatalf("cached RU v4: direct=%d proxy=%d ob.Tag=%q", directH.calls, proxyH.calls, ob.Tag)
	}

	// 2. Cached RU IPv4 WITH sniffed non-RU domain -> stays on proxyH, no WARN.
	ctx, ob = makeDispatchCtx("tun", xnet.TCPDestination(xnet.ParseAddress("185.53.177.10"), 443), "example.com")
	wrapped.Dispatch(ctx, link)
	if proxyH.calls != 1 || directH.calls != 1 {
		t.Fatalf("sniffed non-RU domain on cached IP: proxy=%d direct=%d", proxyH.calls, directH.calls)
	}

	// 3. Cached RU IPv6 with allowDirectIPv6=true -> rerouted to directH.
	ctx, ob = makeDispatchCtx("tun", xnet.TCPDestination(xnet.ParseAddress("2001:db8:1::10"), 443), "")
	wrapped.Dispatch(ctx, link)
	if directH.calls != 2 || ob.Tag != tagDirect {
		t.Fatalf("cached RU v6 (allow=true): direct=%d ob.Tag=%q", directH.calls, ob.Tag)
	}

	// 4. Cached RU IPv6 with allowDirectIPv6=false -> rerouted to blockH.
	ru.allowDirectIPv6 = false
	ctx, ob = makeDispatchCtx("tun", xnet.TCPDestination(xnet.ParseAddress("2001:db8:1::10"), 443), "")
	wrapped.Dispatch(ctx, link)
	if blockH.calls != 1 || ob.Tag != tagBlock {
		t.Fatalf("cached RU v6 (allow=false): block=%d ob.Tag=%q", blockH.calls, ob.Tag)
	}

	// 5. dns-in inbound is never rerouted.
	ctx, _ = makeDispatchCtx(tagDNSIn, xnet.TCPDestination(xnet.ParseAddress("185.53.177.10"), 443), "")
	wrapped.Dispatch(ctx, link)
	if proxyH.calls != 2 {
		t.Fatalf("dns-in was rerouted: proxy=%d", proxyH.calls)
	}

	// 6. Port 53 and non-RU port 853 never emit ru_via_proxy.
	ctx, _ = makeDispatchCtx("tun", xnet.UDPDestination(xnet.ParseAddress("87.250.250.242"), 53), "")
	wrapped.Dispatch(ctx, link)
	ctx, _ = makeDispatchCtx("tun", xnet.TCPDestination(xnet.ParseAddress("1.1.1.1"), 853), "")
	wrapped.Dispatch(ctx, link)
	if len(*events) != 0 {
		t.Fatalf("unexpected events before RU proxy dispatch: %+v", *events)
	}

	// 7. RU domain or RU CIDR still reaching TagProxy emits masked WARN routing.ru_via_proxy.
	ctx, _ = makeDispatchCtx("tun", xnet.TCPDestination(xnet.ParseAddress("1.1.1.1"), 443), "bank.example.ru")
	wrapped.Dispatch(ctx, link)
	ctx, _ = makeDispatchCtx("tun", xnet.TCPDestination(xnet.ParseAddress("87.250.250.242"), 443), "")
	wrapped.Dispatch(ctx, link)

	var warns []capturedEvent
	for _, ev := range *events {
		if ev.event == logging.EventRoutingRUViaProxy {
			warns = append(warns, ev)
		}
	}
	if len(warns) != 2 {
		t.Fatalf("ru_via_proxy warns = %d, want 2 (%+v)", len(warns), *events)
	}
	if warns[0].level != "WARN" || warns[0].fields["reason"] != "ru_domain" || warns[0].fields["domain_if_known"] != "b***.example.ru" || warns[0].fields["dst"] != "1.1.*.*:443" {
		t.Fatalf("warn[0] = %+v", warns[0])
	}
	if warns[1].level != "WARN" || warns[1].fields["reason"] != "ru_ip" || warns[1].fields["dst"] != "87.250.*.*:443" {
		t.Fatalf("warn[1] = %+v", warns[1])
	}
	for _, w := range warns {
		raw := w.fields["dst"].(string)
		if strings.Contains(raw, "87.250.250.242") || strings.Contains(raw, "1.1.1.1") {
			t.Fatalf("raw IP leaked in warn: %+v", w)
		}
	}
}

func TestRUGuardRealXrayFastFailBlackhole(t *testing.T) {
	// Verify with a real Xray instance that routing direct RU IPv6 to blackhole
	// fails TCP connections immediately without waiting on freedom retries.
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"outbounds": []any{
			map[string]any{"tag": tagProxy, "protocol": "blackhole"},
			map[string]any{"tag": tagDirect, "protocol": "freedom"},
			map[string]any{"tag": tagBlock, "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []string{"tun"}, "domain": []string{"domain:ru"}, "ip": []string{"::/0"}, "outboundTag": tagBlock},
				map[string]any{"type": "field", "inboundTag": []string{"tun"}, "domain": []string{"domain:ru"}, "outboundTag": tagDirect},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Run(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ri := c.(*runInstance)
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialInstance(ctx, ri.inst, "tun", "2001:db8::1", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 16)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, readErr := conn.Read(buf)
	elapsed := time.Since(start)
	if readErr == nil {
		t.Fatal("expected blackhole to close connection immediately")
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("blackhole close took %v, expected < 250ms", elapsed)
	}
}

func TestLogHookInfoPreservesTunAndDNS(t *testing.T) {
	old := xhttpActiveCount.Swap(1)
	debug := debugLogEnabled.Load()
	t.Cleanup(func() { xhttpActiveCount.Store(old); SetDebugLogging(debug) })
	h := logHook{}
	SetDebugLogging(true)
	if h.Severity() != xraylog.Severity_Debug {
		t.Fatal("active XHTTP should capture debug")
	}
	SetDebugLogging(false)
	if h.Severity() != xraylog.Severity_Info {
		t.Fatal("INFO should suppress XHTTP debug")
	}
	events := captureLogObserver(t)
	r := &runInstance{inst: &instance{}, tr: newRunTracker(), ru: newRUGuard(nil)}
	setActiveRun(r)
	t.Cleanup(func() { clearActiveRun(r) })
	h.Handle(&xraylog.GeneralMessage{Severity: xraylog.Severity_Info, Content: "[tun] failed to read a packet"})
	h.Handle(&xraylog.AccessMessage{})
	h.Handle(&xraylog.DNSLog{Domain: "wbbasket.net.", Result: []net.IP{net.ParseIP("185.53.177.10")}})
	if !r.tunDead.Load() || !r.ru.cache.IsDirectRU(netip.MustParseAddr("185.53.177.10")) {
		t.Fatal("INFO suppressed a functional event")
	}
	if len(*events) != 0 {
		t.Fatalf("unexpected debug events %v", *events)
	}
}
