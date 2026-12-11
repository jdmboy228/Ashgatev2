package engine

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/packet"
	"ashgate/internal/rules"
)

func TestFlowCountsAndOnFlowChangeLifecycle(t *testing.T) {
	cfg := &config.Config{
		Proxies: []config.Proxy{
			{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"},
		},
		Rules: []config.Rule{
			{Process: "curl.exe", Action: "proxy", Proxy: "socks"},
		},
		DNS: config.DNS{Mode: "original"},
	}
	proc := rules.Process{Name: "curl.exe", Path: `C:\Apps\curl.exe`, PID: 101}
	e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, &memInj{})
	t.Cleanup(e.Close)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	e.now = func() time.Time { return now }

	var flowNotify atomic.Int64
	e.SetOnFlowChange(func() {
		// Calling FlowCounts and RuleTrafficSnapshot inside the callback
		// would deadlock if e.mu were held.
		_, _ = e.FlowCounts()
		_ = e.RuleTrafficSnapshot()
		flowNotify.Add(1)
	})

	tcpSrc1 := packet.V4(10, 0, 0, 2, 41001)
	tcpSrc2 := packet.V4(10, 0, 0, 2, 41002)
	tcpDst := packet.V4(1, 2, 3, 4, 443)
	for _, src := range []packet.Addr{tcpSrc1, tcpSrc2} {
		syn, err := packet.BuildTCP(src, tcpDst, 0x02)
		if err != nil {
			t.Fatal(err)
		}
		if res := e.HandlePacket(syn, Meta{}, true); res.Action != ActionModified {
			t.Fatalf("tcp syn action = %v", res.Action)
		}
	}

	udpSrc1 := packet.V4(10, 0, 0, 2, 42001)
	udpSrc2 := packet.V4(10, 0, 0, 2, 42002)
	udpDst := packet.V4(5, 6, 7, 8, 3478)
	for _, src := range []packet.Addr{udpSrc1, udpSrc2} {
		udp, err := packet.BuildUDP(src, udpDst, []byte("hi"))
		if err != nil {
			t.Fatal(err)
		}
		if res := e.HandlePacket(udp, Meta{}, true); res.Action != ActionUDP {
			t.Fatalf("udp action = %v", res.Action)
		}
	}

	if tcp, udp := e.FlowCounts(); tcp != 2 || udp != 2 || e.Active() != 4 {
		t.Fatalf("after opens: tcp=%d udp=%d active=%d", tcp, udp, e.Active())
	}
	if got := flowNotify.Load(); got != 4 {
		t.Fatalf("flowNotify after 4 opens = %d, want 4", got)
	}

	// Detach one UDP flow into draining: count stays 2 until retired.
	e.ForgetUDPPort(udpSrc1.Port)
	if tcp, udp := e.FlowCounts(); tcp != 2 || udp != 2 {
		t.Fatalf("after ForgetUDPPort: tcp=%d udp=%d, want 2, 2", tcp, udp)
	}

	// Close first TCP flow via finishTCP.
	e.mu.Lock()
	f1 := e.byClient[tcpKey{Src: tcpSrc1, Dst: tcpDst}]
	e.mu.Unlock()
	e.finishTCP(f1)
	if tcp, udp := e.FlowCounts(); tcp != 1 || udp != 2 || e.Active() != 3 {
		t.Fatalf("after finishTCP: tcp=%d udp=%d active=%d", tcp, udp, e.Active())
	}
	if got := flowNotify.Load(); got != 5 {
		t.Fatalf("flowNotify after finishTCP = %d, want 5", got)
	}

	// Sweeping past tcpCloseGrace (but under 30s unaccepted-handshake timeout)
	// drops the closed TCP mapping without double-decrementing tcpFlows.
	now = now.Add(tcpCloseGrace + time.Second)
	e.sweep(now)
	if tcp, udp := e.FlowCounts(); tcp != 1 || udp != 2 || e.Active() != 3 {
		t.Fatalf("after tcpCloseGrace sweep: tcp=%d udp=%d active=%d", tcp, udp, e.Active())
	}

	// Sweeping past udpIdle (>30s) retires both the draining and idle UDP flows
	// as well as the unaccepted TCP handshake.
	now = now.Add(udpIdle)
	e.sweep(now)
	if tcp, udp := e.FlowCounts(); tcp != 0 || udp != 0 || e.Active() != 0 {
		t.Fatalf("after udpIdle sweep: tcp=%d udp=%d active=%d", tcp, udp, e.Active())
	}

	// Open one TCP and one UDP flow and verify closeAll tears down both cleanly.
	syn3, err := packet.BuildTCP(packet.V4(10, 0, 0, 2, 41003), tcpDst, 0x02)
	if err != nil {
		t.Fatal(err)
	}
	if res := e.HandlePacket(syn3, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("tcp3 syn action = %v", res.Action)
	}
	udp3, err := packet.BuildUDP(packet.V4(10, 0, 0, 2, 42003), udpDst, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if res := e.HandlePacket(udp3, Meta{}, true); res.Action != ActionUDP {
		t.Fatalf("udp3 action = %v", res.Action)
	}
	if tcp, udp := e.FlowCounts(); tcp != 1 || udp != 1 || e.Active() != 2 {
		t.Fatalf("before closeAll: tcp=%d udp=%d active=%d", tcp, udp, e.Active())
	}
	beforeCloseAll := flowNotify.Load()
	e.closeAll()
	if tcp, udp := e.FlowCounts(); tcp != 0 || udp != 0 || e.Active() != 0 {
		t.Fatalf("after closeAll: tcp=%d udp=%d active=%d", tcp, udp, e.Active())
	}
	if got := flowNotify.Load(); got != beforeCloseAll+2 {
		t.Fatalf("flowNotify delta across closeAll = %d, want 2", got-beforeCloseAll)
	}
}

func TestTrafficStampDetectsChangesAndZeroAllocs(t *testing.T) {
	cfg := &config.Config{
		Proxies: []config.Proxy{
			{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"},
		},
		Rules: []config.Rule{
			{Process: "curl.exe", Action: "proxy", Proxy: "socks"},
		},
		DNS: config.DNS{Mode: "original"},
	}
	proc := rules.Process{Name: "curl.exe", Path: `C:\Apps\curl.exe`, PID: 202}
	e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, &memInj{})
	t.Cleanup(e.Close)

	s0 := e.TrafficStamp()
	if s1 := e.TrafficStamp(); s0 != s1 {
		t.Fatalf("idle stamp changed: %+v != %+v", s0, s1)
	}

	// Opening a UDP flow changes StatsLen, Active, UDPFlows, BytesUp.
	udp, err := packet.BuildUDP(packet.V4(10, 0, 0, 2, 43001), packet.V4(5, 6, 7, 8, 3478), []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if res := e.HandlePacket(udp, Meta{}, true); res.Action != ActionUDP {
		t.Fatalf("udp action = %v", res.Action)
	}
	s2 := e.TrafficStamp()
	if s2 == s0 || s2.StatsLen != 1 || s2.UDPFlows != 1 || s2.Active != 1 || s2.BytesUp == 0 {
		t.Fatalf("unexpected stamp after UDP open: %+v", s2)
	}

	// Idle again -> identical stamp.
	if s3 := e.TrafficStamp(); s3 != s2 {
		t.Fatalf("idle stamp after UDP changed: %+v != %+v", s2, s3)
	}

	// Rule failure bumps ErrGen.
	e.mu.Lock()
	st := e.statFor("curl.exe")
	e.mu.Unlock()
	st.fail("dial failed", time.Now())
	s4 := e.TrafficStamp()
	if s4.ErrGen <= s3ErrGen(s2) {
		t.Fatalf("ErrGen did not advance: before=%d after=%d", s2.ErrGen, s4.ErrGen)
	}

	allocs := testing.AllocsPerRun(100, func() {
		_ = e.TrafficStamp()
	})
	if allocs != 0 {
		t.Fatalf("TrafficStamp allocated %.2f times per call, want 0", allocs)
	}
}

func s3ErrGen(s TrafficStamp) uint64 { return s.ErrGen }

func TestRuleTrafficSnapshotConcurrentRace(t *testing.T) {
	cfg := &config.Config{
		Proxies: []config.Proxy{
			{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"},
		},
		Rules: []config.Rule{
			{Process: "app.exe", Action: "proxy", Proxy: "socks"},
		},
		DNS: config.DNS{Mode: "original"},
	}
	e, _ := newEngine(t, cfg, fixedRes{}, &fakeDial{}, &memInj{})
	t.Cleanup(e.Close)

	e.mu.Lock()
	rs := e.statFor("app.exe")
	e.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		for i := 0; i < maxSubProcs+20; i++ {
			p := rules.Process{
				Name: fmt.Sprintf("sub%d.exe", i),
				Path: fmt.Sprintf(`C:\App\sub%d.exe`, i),
				PID:  uint32(1000 + i),
			}
			kind := rules.MatchChild
			if i%2 == 0 {
				kind = rules.MatchExact
			}
			sub := rs.procFor(p, kind)
			if sub != nil {
				sub.flows.Add(1)
				sub.up.Add(100)
				sub.down.Add(200)
				sub.flows.Add(-1)
			}
			rs.up.Add(100)
			rs.down.Add(200)
			e.bytesUp.Add(100)
			e.bytesDown.Add(200)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			rs.fail(fmt.Sprintf("err-%d", i), time.Unix(int64(1700000000+i), 0))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = e.TrafficStamp()
			snap := e.RuleTrafficSnapshot()
			_ = snap.Rules
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = e.RuleStats()
		}
	}()
	wg.Wait()

	wantMap := e.RuleStats()
	gotSnap := e.RuleTrafficSnapshot()
	if len(gotSnap.Rules) != 1 || gotSnap.Rules[0].Key != "app.exe" {
		t.Fatalf("unexpected rules in snapshot: %+v", gotSnap.Rules)
	}
	want := wantMap["app.exe"]
	got := gotSnap.Rules[0]
	if got.Up != want.Up || got.Down != want.Down || got.Flows != want.Flows {
		t.Fatalf("counters mismatch: got=(%d,%d,%d) want=(%d,%d,%d)",
			got.Flows, got.Up, got.Down, want.Flows, want.Up, want.Down)
	}
	if got.Err != want.Err || !got.ErrAt.Equal(want.ErrAt) {
		t.Fatalf("err mismatch: got=(%q,%v) want=(%q,%v)", got.Err, got.ErrAt, want.Err, want.ErrAt)
	}
	if len(got.Procs) != len(want.Procs) {
		t.Fatalf("procs len mismatch: got=%d want=%d", len(got.Procs), len(want.Procs))
	}
}

func TestDirectSinceAndOnDirectChange(t *testing.T) {
	e, _ := newEngine(t, testConfig(), fixedRes{}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	// Empty tracker returns nil events, gen 0, no gap.
	if procs, evs, gen, gap := e.DirectSince(0); len(procs) != 0 || len(evs) != 0 || gen != 0 || gap {
		t.Fatalf("empty DirectSince(0) = (%v, %v, %d, %v)", procs, evs, gen, gap)
	}

	var notifyCount atomic.Int64
	var lastSeenGen atomic.Uint64
	e.SetOnDirectChange(func() {
		// Calling DirectSince inside the hook would deadlock if directTracker.mu were held.
		_, _, cur, _ := e.DirectSince(lastSeenGen.Load())
		lastSeenGen.Store(cur)
		notifyCount.Add(1)
	})

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	proc := rules.Process{Name: "other.exe", Path: `C:\Other\other.exe`, PID: 555}
	e.direct.record(proc, "TCP", "1.1.1.1:80", 64, base)
	e.direct.record(proc, "UDP", "2.2.2.2:443", 128, base.Add(time.Millisecond))

	if notifyCount.Load() != 2 {
		t.Fatalf("notifyCount = %d, want 2", notifyCount.Load())
	}

	procs, evs, gen, gap := e.DirectSince(0)
	if !gap || gen != 2 || len(procs) != 1 || len(evs) != 2 {
		t.Fatalf("DirectSince(0) = (procs=%d, evs=%d, gen=%d, gap=%v)", len(procs), len(evs), gen, gap)
	}
	if procs, evs, g, gp := e.DirectSince(gen); gp || g != 2 || len(procs) != 1 || len(evs) != 0 {
		t.Fatalf("DirectSince(cur) = (procs=%d, evs=%d, gen=%d, gap=%v)", len(procs), len(evs), g, gp)
	}

	// pruneKey bumps t.gen without pushing an event; DirectSince must not duplicate events.
	otherProc := rules.Process{Name: "temp.exe", Path: `C:\Other\temp.exe`, PID: 556}
	e.direct.record(otherProc, "TCP", "3.3.3.3:80", 64, base.Add(2*time.Millisecond))
	_, evs, genBeforePrune, gap := e.DirectSince(2)
	if gap || len(evs) != 1 || evs[0].Dest != "3.3.3.3:80" {
		t.Fatalf("DirectSince(2) = (%+v, %d, %v)", evs, genBeforePrune, gap)
	}
	e.direct.pruneKey(autoProcKey(otherProc))
	_, evs, genAfterPrune, gap := e.DirectSince(genBeforePrune)
	if gap || genAfterPrune <= genBeforePrune || len(evs) != 0 {
		t.Fatalf("DirectSince after pruneKey = (evs=%d, gen=%d, gap=%v)", len(evs), genAfterPrune, gap)
	}

	// Wraparound test: push exactly maxDirectEvents new events -> no gap, then 1 more -> gap=true.
	for i := 0; i < maxDirectEvents; i++ {
		e.direct.record(proc, "TCP", fmt.Sprintf("10.1.0.%d:%d", i/250, 1000+i), 64, base.Add(time.Duration(10+i)*time.Millisecond))
	}
	_, evs, genExact, gap := e.DirectSince(genAfterPrune)
	if gap || len(evs) != maxDirectEvents {
		t.Fatalf("exact cap delta: len=%d gap=%v, want len=%d gap=false", len(evs), gap, maxDirectEvents)
	}

	e.direct.record(proc, "TCP", "10.2.0.1:9999", 64, base.Add(time.Second))
	_, evs, genWrapped, gap := e.DirectSince(genAfterPrune)
	if !gap || len(evs) != maxDirectEvents || evs[len(evs)-1].Dest != "10.2.0.1:9999" {
		t.Fatalf("post-wrap DirectSince: len=%d gap=%v last=%q", len(evs), gap, evs[len(evs)-1].Dest)
	}
	_ = genExact

	// ClearDirectEvents notifies and creates a gap for older generations.
	e.ClearDirectEvents()
	_, evs, clearGen, gap := e.DirectSince(genWrapped)
	if !gap || clearGen <= genWrapped || len(evs) != 0 {
		t.Fatalf("after ClearDirectEvents: len=%d gen=%d gap=%v", len(evs), clearGen, gap)
	}
	e.direct.record(proc, "TCP", "1.1.1.1:80", 64, base.Add(2*time.Second))
	_, evs, curGen, gap := e.DirectSince(clearGen)
	if gap || curGen <= clearGen || len(evs) != 1 || evs[0].Dest != "1.1.1.1:80" {
		t.Fatalf("DirectSince(clearGen) after new event: len=%d gen=%d gap=%v", len(evs), curGen, gap)
	}
}
