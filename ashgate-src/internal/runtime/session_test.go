package runtime

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"ashgate/internal/config"
	"ashgate/internal/engine"
	"ashgate/internal/packet"
	"ashgate/internal/rubypass"
	"ashgate/internal/rules"
	"ashgate/internal/vless"
)

type stubRes struct{ p rules.Process }

func (r stubRes) Lookup(uint8, packet.Addr) (rules.Process, bool) { return r.p, true }

type stubAlloc struct {
	mu   sync.Mutex
	next uint16
}

func (a *stubAlloc) Reserve(int) (uint16, func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.next == 0 {
		a.next = 25000
	}
	a.next++
	return a.next, func() {}, nil
}

// Failed fires with the first failure, not with a clean stop.
func TestFailedClosesOnFirstError(t *testing.T) {
	s := &Session{}
	ch := s.Failed()
	select {
	case <-ch:
		t.Fatal("closed before any failure")
	default:
	}
	s.setErr(errors.New("WinDivertRecv: broken"))
	s.setErr(errors.New("second"))
	select {
	case <-ch:
	default:
		t.Fatal("not closed after the failure")
	}
	if s.Err().Error() != "WinDivertRecv: broken" {
		t.Fatalf("err %v", s.Err())
	}
	late := &Session{}
	late.setErr(errors.New("x"))
	select {
	case <-late.Failed():
	default:
		t.Fatal("Failed after the failure is not closed")
	}
	var none *Session
	if none.Failed() != nil {
		t.Fatal("nil session")
	}
}

// Session.Apply pins the relay addresses bound at Start so changing cfg.Relay
// cannot desync the live capture filter/listeners from the engine snapshot, and
// serializes concurrent Apply calls.
func TestSessionApplyPinsRelayAndSerializes(t *testing.T) {
	base := &config.Config{
		Relay: config.Relay{TCP4: "127.0.0.1:34010", TCP6: "[::1]:34011"},
		Proxies: []config.Proxy{
			{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"},
		},
		Rules: []config.Rule{
			{Process: "curl.exe", Action: "proxy", Proxy: "socks"},
		},
	}
	eng, err := engine.New(base, engine.Options{
		Resolver: stubRes{p: rules.Process{PID: 10, Name: "curl.exe"}},
		Alloc:    &stubAlloc{},
		SkipSelf: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{eng: eng, relay: base.Relay}

	updated := &config.Config{
		Relay: config.Relay{TCP4: "127.0.0.1:39999", TCP6: "[::1]:39998"},
		Proxies: []config.Proxy{
			{Name: "socks", Type: "socks5", Address: "127.0.0.1:1081"},
		},
		Rules: []config.Rule{
			{Process: "curl.exe", Action: "proxy", Proxy: "socks"},
		},
	}
	if err := s.Apply(updated); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	pkt, err := packet.BuildTCP(packet.V4(10, 0, 0, 8, 41000), packet.V4(9, 9, 9, 9, 443), 0x02)
	if err != nil {
		t.Fatal(err)
	}
	res := eng.HandlePacket(pkt, engine.Meta{IfIdx: 1}, true)
	if res.Action != engine.ActionModified {
		t.Fatalf("action %v, want ActionModified", res.Action)
	}
	var h packet.Header
	if err := packet.Parse(pkt, &h); err != nil {
		t.Fatal(err)
	}
	if h.Dst.Port != 34010 {
		t.Fatalf("rewritten relay port = %d, want pinned 34010", h.Dst.Port)
	}

	// Concurrent Apply calls must serialize cleanly without races.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cfg := *updated
			if i%2 == 0 {
				cfg.Relay = config.Relay{TCP4: "127.0.0.1:41000", TCP6: "[::1]:41001"}
			}
			if err := s.Apply(&cfg); err != nil {
				t.Errorf("concurrent Apply %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestSessionSetOnKillSwitchTarget(t *testing.T) {
	var nilSess *Session
	nilSess.SetOnKillSwitchTarget(func(string) {})

	done := make(chan struct{})
	close(done)
	NewFakeSession(func() {}, done).SetOnKillSwitchTarget(func(string) {})

	base := &config.Config{
		Relay:   config.Relay{TCP4: "127.0.0.1:34010", TCP6: "[::1]:34011"},
		Proxies: []config.Proxy{{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"}},
		Rules: []config.Rule{
			{Process: "curl.exe", Action: "proxy", Proxy: "socks"},
		},
		KillSwitch: true,
	}
	eng, err := engine.New(base, engine.Options{
		Resolver: stubRes{p: rules.Process{PID: 10, Name: "curl.exe", Path: `C:\Windows\System32\curl.exe`}},
		Alloc:    &stubAlloc{},
		SkipSelf: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	s := &Session{eng: eng, relay: base.Relay}

	var got string
	s.SetOnKillSwitchTarget(func(path string) {
		got = path
	})
	pkt, err := packet.BuildTCP(packet.V4(10, 0, 0, 8, 41001), packet.V4(9, 9, 9, 9, 443), 0x02)
	if err != nil {
		t.Fatal(err)
	}
	eng.HandlePacket(pkt, engine.Meta{IfIdx: 1}, true)
	if got != `C:\Windows\System32\curl.exe` {
		t.Fatalf("callback path = %q, want curl.exe path", got)
	}
}

func TestRoutingForRUProtection(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }

	cfg := config.Default()
	cfg.DirectDomains = []string{"example.ru", "custom.org", "почта.рф"}
	cfg.RUBypassExclude = []string{"example.ru", "77.88.8.8", "5.255.255.0/24"}

	rt := RoutingFor(cfg)
	if !rt.RUProtection || !rt.ProtectPublished {
		t.Fatalf("default RU flags = (RUProtection=%v, ProtectPublished=%v), want true/true", rt.RUProtection, rt.ProtectPublished)
	}
	if !slices.Contains(rt.Direct, "vk.com") || !slices.Contains(rt.Direct, "custom.org") || !slices.Contains(rt.Direct, "xn--80a1acny.xn--p1ai") {
		t.Fatalf("Direct missing expected built-in or user domains: %v", rt.Direct)
	}
	if slices.Contains(rt.Direct, "example.ru") {
		t.Fatalf("Direct unexpectedly contains exact excluded domain example.ru: %v", rt.Direct)
	}
	if !slices.Equal(rt.ExcludeDomains, []string{"example.ru"}) {
		t.Fatalf("ExcludeDomains = %v, want [example.ru]", rt.ExcludeDomains)
	}
	if !slices.Equal(rt.ExcludeIPs, []string{"77.88.8.8/32", "5.255.255.0/24"}) {
		t.Fatalf("ExcludeIPs = %v, want [77.88.8.8/32 5.255.255.0/24]", rt.ExcludeIPs)
	}

	// RUProtectPublished explicitly false while RUProtection is on.
	cfg.RUProtectPublished = boolPtr(false)
	rtPubOff := RoutingFor(cfg)
	if !rtPubOff.RUProtection || rtPubOff.ProtectPublished {
		t.Fatalf("RUProtectPublished=false: got (RUProtection=%v, ProtectPublished=%v)", rtPubOff.RUProtection, rtPubOff.ProtectPublished)
	}

	// RUProtection disabled: built-in RU domains drop out of Direct, and ProtectPublished becomes false.
	cfg.RUProtection = boolPtr(false)
	cfg.RUProtectPublished = boolPtr(true)
	rtOff := RoutingFor(cfg)
	if rtOff.RUProtection || rtOff.ProtectPublished {
		t.Fatalf("RUProtection=false: got (RUProtection=%v, ProtectPublished=%v), want false/false", rtOff.RUProtection, rtOff.ProtectPublished)
	}
	if slices.Contains(rtOff.Direct, "vk.com") {
		t.Fatalf("Direct still contains built-in domain vk.com when RUProtection is disabled: %v", rtOff.Direct)
	}
	if !slices.Contains(rtOff.Direct, "custom.org") {
		t.Fatalf("Direct missing user domain custom.org when RUProtection is disabled: %v", rtOff.Direct)
	}
}

func TestSessionRUTrafficDeduplicationAndStats(t *testing.T) {
	base := &config.Config{
		Relay: config.Relay{TCP4: "127.0.0.1:34010", TCP6: "[::1]:34011"},
	}
	eng, err := engine.New(base, engine.Options{
		Resolver: stubRes{p: rules.Process{PID: 10, Name: "curl.exe"}},
		Alloc:    &stubAlloc{},
		SkipSelf: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	s := &Session{eng: eng, relay: base.Relay}
	ruIP := findSampleRUIP(t)

	// 1. ashgate direct event is skipped (engine/tcp.go counts Direct() flows).
	s.handleRUTraffic(vless.RUTrafficEvent{
		Proxy: "p1", Inbound: "ashgate", Dest: "1.2.3.4:443", Domain: "vk.com", ViaProxy: false, Reason: "ru_domain",
	})
	// 2. ashgate proxy leak to a RU IP is skipped (engine.decide already recorded it).
	s.handleRUTraffic(vless.RUTrafficEvent{
		Proxy: "p1", Inbound: "ashgate", Dest: ruIP + ":443", Domain: "vk.com", ViaProxy: true, Reason: "protection_disabled",
	})
	// 3. ashgate proxy leak to non-RU IP with no domain is skipped.
	s.handleRUTraffic(vless.RUTrafficEvent{
		Proxy: "p1", Inbound: "ashgate", Dest: "1.1.1.1:443", Domain: "", ViaProxy: true, Reason: "protection_disabled",
	})
	if st := s.RUStats(); st.ProtectedCount != 0 || st.ViaProxyTotal != 0 {
		t.Fatalf("unexpected RUStats after skipped ashgate events: %+v", st)
	}

	// 4. ashgate proxy leak for RU domain hosted on non-RU IP IS recorded.
	s.handleRUTraffic(vless.RUTrafficEvent{
		Proxy: "p1", Inbound: "ashgate", Dest: "1.1.1.1:443", Domain: "vk.com", ViaProxy: true, Reason: "protection_disabled",
	})
	// 5. published and published-http events are ALWAYS forwarded.
	s.handleRUTraffic(vless.RUTrafficEvent{
		Proxy: "p1", Inbound: "published", Dest: ruIP + ":443", Domain: "vk.com", ViaProxy: true, Reason: "published_unprotected",
	})
	s.handleRUTraffic(vless.RUTrafficEvent{
		Proxy: "p1", Inbound: "published-http", Dest: "1.1.1.1:443", Domain: "gosuslugi.ru", ViaProxy: false, Reason: "ru_domain",
	})

	st := s.RUStats()
	if st.ProtectedCount != 1 {
		t.Fatalf("ProtectedCount = %d, want 1", st.ProtectedCount)
	}
	if st.ViaProxyTotal != 2 {
		t.Fatalf("ViaProxyTotal = %d, want 2", st.ViaProxyTotal)
	}
	if st.ViaProxyByProc["ashgate"] != 1 || st.ViaProxyByProc["published"] != 1 {
		t.Fatalf("ViaProxyByProc = %v", st.ViaProxyByProc)
	}
}

func findSampleRUIP(t *testing.T) string {
	t.Helper()
	for _, cidr := range rubypass.V4CIDRs() {
		ip, _, ok := cutPrefixIP(cidr)
		if ok {
			return ip
		}
	}
	t.Fatal("no RU IPv4 CIDR available")
	return ""
}

func cutPrefixIP(cidr string) (string, string, bool) {
	for i := 0; i < len(cidr); i++ {
		if cidr[i] == '/' {
			return cidr[:i], cidr[i+1:], true
		}
	}
	return "", "", false
}

func TestSessionSSECountersPassThroughNilSafe(t *testing.T) {
	var nilSess *Session
	_ = nilSess.RuleTrafficSnapshot()
	_ = nilSess.TrafficStamp()
	if procs, evs, gen, gap := nilSess.DirectSince(0); procs != nil || evs != nil || gen != 0 || gap {
		t.Fatalf("nil DirectSince = (%v, %v, %d, %v)", procs, evs, gen, gap)
	}
	nilSess.SetOnDirectChange(func() {})
	nilSess.SetOnFlowChange(func() {})

	empty := &Session{}
	_ = empty.RuleTrafficSnapshot()
	_ = empty.TrafficStamp()
	if procs, evs, gen, gap := empty.DirectSince(0); procs != nil || evs != nil || gen != 0 || gap {
		t.Fatalf("empty DirectSince = (%v, %v, %d, %v)", procs, evs, gen, gap)
	}
	empty.SetOnDirectChange(func() {})
	empty.SetOnFlowChange(func() {})

	cfg := &config.Config{
		Relay: config.Relay{TCP4: "127.0.0.1:34010", TCP6: "[::1]:34011"},
		Proxies: []config.Proxy{
			{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"},
		},
		Rules: []config.Rule{
			{Process: "curl.exe", Action: "proxy", Proxy: "socks"},
		},
	}
	eng, err := engine.New(cfg, engine.Options{
		Resolver: stubRes{p: rules.Process{PID: 10, Name: "curl.exe"}},
		Alloc:    &stubAlloc{},
		SkipSelf: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	s := &Session{eng: eng}
	if s.TrafficStamp() != eng.TrafficStamp() {
		t.Fatal("TrafficStamp mismatch")
	}
	snap := s.RuleTrafficSnapshot()
	if snap.Active != 0 || len(snap.Rules) != 0 {
		t.Fatalf("unexpected initial snap: %+v", snap)
	}
	var directCalls, flowCalls int
	s.SetOnDirectChange(func() { directCalls++ })
	s.SetOnFlowChange(func() { flowCalls++ })
	eng.ClearDirectEvents()
	if directCalls != 1 {
		t.Fatalf("directCalls = %d, want 1", directCalls)
	}
	_, evs, gen, gap := s.DirectSince(0)
	if !gap || gen == 0 || len(evs) != 0 {
		t.Fatalf("DirectSince after clear = (evs=%d, gen=%d, gap=%v)", len(evs), gen, gap)
	}
	_ = flowCalls
}
