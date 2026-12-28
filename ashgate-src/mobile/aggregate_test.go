package mobile

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ashgate/internal/logging"
	"ashgate/internal/mobilecfg"
)

// clearNoise empties the package aggregator before a test. The cleanup in
// resetLogger flushes it after the test.
func clearNoise(t *testing.T) {
	t.Helper()
	noise.stopAndFlush()
	noise.dataMu.Lock()
	noise.keys = make(map[string]*aggregateEntry)
	noise.order = nil
	noise.evicted = 0
	noise.dataMu.Unlock()
}

// summariesOf returns the records of event from a capture sink.
func summariesOf(events []capturedLog, event string) []capturedLog {
	var out []capturedLog
	for _, e := range events {
		if e.event == event {
			out = append(out, e)
		}
	}
	return out
}

// N DEBUG vless.xray.log records with the same message collapse into one
// summary whose count is N, emitted only when the window is flushed.
func TestAggregateXrayLogsCount(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	const n = 7
	for i := 0; i < n; i++ {
		emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "connection accepted", nil)
	}
	if got := sink.events(); len(got) != 0 {
		t.Fatalf("aggregated events leaked before flush: %d", len(got))
	}

	noise.stopAndFlush()

	events := sink.events()
	if len(events) != 1 {
		t.Fatalf("got %d records, want one summary: %+v", len(events), events)
	}
	rec := events[0]
	if rec.event != logging.EventVLESSXrayLog || rec.level != "DEBUG" || rec.component != "vless" {
		t.Fatalf("summary header = %+v", rec)
	}
	m := decodeCtx(t, rec.ctx)
	if m["count"] != float64(n) {
		t.Fatalf("count = %v, want %d", m["count"], n)
	}
	if m["window_ms"] != float64(aggregateWindow/time.Millisecond) {
		t.Fatalf("window_ms = %v, want %d", m["window_ms"], aggregateWindow/time.Millisecond)
	}
	if _, hasLegacyKey := m["key"]; hasLegacyKey {
		t.Fatalf("legacy field \"key\" emitted in summary: %v", m)
	}
	key, _ := m["agg_key"].(string)
	if key != "vless|connection accepted" {
		t.Fatalf("agg_key = %q, want component plus message prefix", key)
	}
	first, ok := m["first_ts"].(string)
	if !ok {
		t.Fatalf("first_ts missing: %v", m)
	}
	firstAt, err := time.Parse("2006-01-02T15:04:05.000Z", first)
	if err != nil {
		t.Fatalf("first_ts %q: %v", first, err)
	}
	last, _ := m["last_ts"].(string)
	lastAt, err := time.Parse("2006-01-02T15:04:05.000Z", last)
	if err != nil {
		t.Fatalf("last_ts %q: %v", last, err)
	}
	if lastAt.Before(firstAt) {
		t.Fatalf("last_ts %v before first_ts %v", lastAt, firstAt)
	}
}

// routing.decision groups by normalized detour, with a fallback key when the
// event carries none.
func TestAggregateRoutingDetourGrouping(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	emitLog("DEBUG", "routing", logging.EventRoutingDecision, "route decision", map[string]any{"detour": "Proxy"})
	emitLog("DEBUG", "routing", logging.EventRoutingDecision, "route decision", map[string]any{"detour": "proxy"})
	emitLog("DEBUG", "routing", logging.EventRoutingDecision, "route decision", map[string]any{"detour": "direct"})
	emitLog("DEBUG", "routing", logging.EventRoutingDecision, "route decision", nil)

	noise.stopAndFlush()

	summaries := summariesOf(sink.events(), logging.EventRoutingDecision)
	if len(summaries) != 3 {
		t.Fatalf("got %d summaries, want 3: %+v", len(summaries), summaries)
	}
	got := make(map[string]float64)
	for _, rec := range summaries {
		if rec.level != "DEBUG" || rec.component != "routing" {
			t.Fatalf("summary header = %+v", rec)
		}
		m := decodeCtx(t, rec.ctx)
		key, _ := m["agg_key"].(string)
		count, _ := m["count"].(float64)
		got[key] = count
	}
	want := map[string]float64{"proxy": 2, "direct": 1, "unknown": 1}
	for key, n := range want {
		if got[key] != n {
			t.Fatalf("key %q count = %v, want %v (all: %v)", key, got[key], n, got)
		}
	}
}

// A routing tag passes through the active profile's masker: it cannot leak a
// profile host into the summary key.
func TestAggregateSanitizesRoutingKey(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	p := mobilecfg.Profile{Kind: mobilecfg.KindSOCKS5, Name: "edge", Host: "203.0.113.10", Port: 1080, User: "login1", Pass: "secretpass"}
	mu.Lock()
	activeProfile = p
	mu.Unlock()

	emitLog("DEBUG", "routing", logging.EventRoutingDecision, "route decision", map[string]any{"detour": "203.0.113.10"})
	noise.stopAndFlush()

	summaries := summariesOf(sink.events(), logging.EventRoutingDecision)
	if len(summaries) != 1 {
		t.Fatalf("got %d summaries, want 1", len(summaries))
	}
	key, _ := decodeCtx(t, summaries[0].ctx)["agg_key"].(string)
	if key == "" || key == "unknown" {
		t.Fatalf("agg_key = %q, want a sanitized non-empty tag", key)
	}
	if strings.Contains(key, "203.0.113.10") {
		t.Fatalf("routing key leaked the profile host: %q", key)
	}
}

// WARN and ERROR of an aggregated event code, and DEBUG of any other code,
// pass immediately and are never counted or delayed.
func TestAggregatePassesWarnErrorAndOthersImmediately(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	emitLog("WARN", "vless", logging.EventVLESSXrayLog, "warned", nil)
	emitLog("ERROR", "routing", logging.EventRoutingDecision, "errored", nil)
	emitLog("WARN", "routing", logging.EventRoutingDecision, "warned", nil)
	emitLog("DEBUG", "routing", logging.EventRoutingRuleMatch, "not aggregated", nil)

	events := sink.events()
	if len(events) != 4 {
		t.Fatalf("got %d immediate records, want 4: %+v", len(events), events)
	}
	wantLevels := []string{"WARN", "ERROR", "WARN", "DEBUG"}
	for i, rec := range events {
		if rec.level != wantLevels[i] {
			t.Fatalf("record %d level = %s, want %s", i, rec.level, wantLevels[i])
		}
	}
	noise.stopAndFlush()
	if extra := sink.events(); len(extra) != 4 {
		t.Fatalf("flush added records for immediate events: %d -> %d", 4, len(extra))
	}
}

// Occurrences the vless rate limiter suppressed are part of the key's count.
func TestAggregateIncludesRateLimitSuppressed(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	for i := 0; i < 3; i++ {
		emitLog("DEBUG", "routing", logging.EventRoutingDecision, "route decision", map[string]any{
			"detour":     "proxy",
			"suppressed": 2,
		})
	}
	noise.stopAndFlush()

	summaries := summariesOf(sink.events(), logging.EventRoutingDecision)
	if len(summaries) != 1 {
		t.Fatalf("got %d summaries, want 1", len(summaries))
	}
	// 3 records, each carrying 1 real event plus 2 suppressed by the limiter.
	if got := decodeCtx(t, summaries[0].ctx)["count"]; got != float64(9) {
		t.Fatalf("count = %v, want 9", got)
	}
}

// The key map is capped at 128; the oldest key is evicted and its whole event
// count (not just the key) is reported in the "suppressed" field.
func TestAggregateEvictsOldestAtCap(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	const hotEvents = 5
	for i := 0; i < hotEvents; i++ {
		emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "hot key", nil)
	}
	for i := 0; i < aggregateMaxKeys; i++ {
		emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, fmt.Sprintf("message %d", i), nil)
	}

	noise.dataMu.Lock()
	keys, evicted := len(noise.keys), noise.evicted
	noise.dataMu.Unlock()
	if keys != aggregateMaxKeys {
		t.Fatalf("tracked keys = %d, want %d", keys, aggregateMaxKeys)
	}
	if evicted != hotEvents {
		t.Fatalf("suppressed events = %d, want %d", evicted, hotEvents)
	}

	noise.stopAndFlush()

	summaries := summariesOf(sink.events(), logging.EventVLESSXrayLog)
	if len(summaries) != aggregateMaxKeys {
		t.Fatalf("got %d summaries, want %d", len(summaries), aggregateMaxKeys)
	}
	suppressed, withSuppressed := 0, 0
	for _, rec := range summaries {
		m := decodeCtx(t, rec.ctx)
		if v, ok := m["suppressed"]; ok {
			withSuppressed++
			suppressed += int(v.(float64))
		}
	}
	if withSuppressed != 1 || suppressed != hotEvents {
		t.Fatalf("suppressed field: %d records, total %d, want one record with %d", withSuppressed, suppressed, hotEvents)
	}
}

// A summary keeps conn_id while all its events share one session, and omits it
// when events from different sessions collapse into the same key.
func TestAggregateSummaryConnID(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	SetConnID("conn-A")
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "same", nil)
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "same", nil)
	SetConnID("")
	noise.stopAndFlush()

	summaries := summariesOf(sink.events(), logging.EventVLESSXrayLog)
	if len(summaries) != 1 {
		t.Fatalf("got %d summaries, want 1", len(summaries))
	}
	if got := decodeCtx(t, summaries[0].ctx)["conn_id"]; got != "conn-A" {
		t.Fatalf("conn_id = %v, want conn-A", got)
	}

	sink.reset()
	clearNoise(t)
	SetConnID("conn-A")
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "mixed", nil)
	SetConnID("conn-B")
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "mixed", nil)
	SetConnID("")
	noise.stopAndFlush()

	summaries = summariesOf(sink.events(), logging.EventVLESSXrayLog)
	if len(summaries) != 1 {
		t.Fatalf("got %d mixed summaries, want 1", len(summaries))
	}
	if got := decodeCtx(t, summaries[0].ctx)["conn_id"]; got != "" {
		t.Fatalf("mixed conn_id = %v, want empty", got)
	}
}

// Stop flushes the buffer; a second Stop does not duplicate the summaries.
func TestAggregateFlushOnStopIsNotDuplicated(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")
	t.Cleanup(Stop)

	SetConnID("conn-agg")
	mu.Lock()
	running = fakeCore{}
	runningConnID = "conn-agg"
	mu.Unlock()

	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "first", nil)
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "first", nil)
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "first", nil)

	Stop()

	events := sink.events()
	summaries := summariesOf(events, logging.EventVLESSXrayLog)
	if len(summaries) != 1 {
		t.Fatalf("got %d summaries after Stop, want 1: %+v", len(summaries), events)
	}
	if got := decodeCtx(t, summaries[0].ctx)["count"]; got != float64(3) {
		t.Fatalf("count after Stop = %v, want 3", got)
	}

	sink.reset()
	Stop()
	if n := len(summariesOf(sink.events(), logging.EventVLESSXrayLog)); n != 0 {
		t.Fatalf("second Stop emitted %d duplicate summaries", n)
	}
}

// The timer is stopped by Stop and no goroutine survives.
func TestAggregateTimerStopsOnStop(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")
	t.Cleanup(Stop)

	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "buffered", nil)

	noise.dataMu.Lock()
	running := noise.timer != nil
	noise.dataMu.Unlock()
	if !running {
		t.Fatal("timer did not start for an aggregated event")
	}

	Stop()

	noise.dataMu.Lock()
	stopped := noise.timer == nil
	noise.dataMu.Unlock()
	if !stopped {
		t.Fatal("timer still running after Stop")
	}
	if n := len(summariesOf(sink.events(), logging.EventVLESSXrayLog)); n != 1 {
		t.Fatalf("summaries after Stop = %d, want 1", n)
	}
}

// A Stop for an old generation must not pause a newer session's aggregation.
func TestAggregateOldStopKeepsNewSession(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	noise.beginSession(2)
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "old", nil)

	// A newer Start completes before the old Stop lands.
	noise.beginSession(3)
	if noise.endSession(2) {
		t.Fatal("endSession(2) acted after session 3 began")
	}
	noise.dataMu.Lock()
	on, active, gen := !noise.paused, noise.sessionActive, noise.sessionGen
	noise.dataMu.Unlock()
	if !on || !active || gen != 3 {
		t.Fatalf("new session state: on=%v active=%v gen=%d, want true/true/3", on, active, gen)
	}

	sink.reset()
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "new", nil)
	if !noise.endSession(3) {
		t.Fatal("endSession(3) did not stop the current session")
	}
	// Both keys were still buffered: the old Stop never flushed them.
	if n := len(summariesOf(sink.events(), logging.EventVLESSXrayLog)); n != 2 {
		t.Fatalf("summaries = %d, want 2 (old + new)", n)
	}
}

// A record that raced with pause must pass through immediately instead of
// being inserted after the flush with no timer ("stranded").
func TestAggregateRecordDuringPausePassesThrough(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	noise.beginSession(1)
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "buffered", nil)
	if !noise.endSession(1) {
		t.Fatal("endSession(1) did not stop the session")
	}

	// Simulate a record that read the enabled fast path just before pause and
	// reaches record after the flush: the paused re-check under dataMu must
	// reject it, so it is emitted immediately.
	noise.enabled.Store(true)
	sink.reset()
	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "late", nil)
	noise.enabled.Store(false)

	events := sink.events()
	if len(events) != 1 || events[0].event != logging.EventVLESSXrayLog {
		t.Fatalf("late event was not delivered immediately: %+v", events)
	}
	noise.dataMu.Lock()
	keys := len(noise.keys)
	noise.dataMu.Unlock()
	if keys != 0 {
		t.Fatalf("%d stranded entries after pause", keys)
	}
}

// Emits racing with endSession are never lost: each is either in the flushed
// summary or delivered immediately after the pause.
func TestAggregateNoLossDuringSessionEnd(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	noise.beginSession(1)
	const n = 100
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			emitLog("DEBUG", "routing", logging.EventRoutingDecision, "route decision", map[string]any{"detour": "proxy"})
		}
	}()
	time.Sleep(time.Millisecond)
	if !noise.endSession(1) {
		t.Fatal("endSession(1) did not stop the session")
	}
	wg.Wait()

	total := int64(0)
	for _, rec := range summariesOf(sink.events(), logging.EventRoutingDecision) {
		m := decodeCtx(t, rec.ctx)
		if v, ok := m["count"].(float64); ok {
			total += int64(v)
		} else {
			total++
		}
	}
	if total != n {
		t.Fatalf("accounted events = %d, want %d", total, n)
	}
	noise.dataMu.Lock()
	keys := len(noise.keys)
	noise.dataMu.Unlock()
	if keys != 0 {
		t.Fatalf("%d stranded entries after the race", keys)
	}
}

// Xray log lines differing only by volatile session IDs or ephemeral local TCP
// source ports collapse into a single summary with count > 1 and emit "agg_key"
// (never "key").
func TestAggregateXrayCollapsesVolatileSessionAndSourcePort(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	msgs := []string{
		"[Info] [1234567890] transport/internet/tcp: dialing 10.111.222.1:44896->203.0.*.*:443",
		"[Info] [987654321] transport/internet/tcp: dialing 10.111.222.1:51234->203.0.*.*:443",
		"[Info] [265***438] transport/internet/tcp: dialing 10.111.222.1:60001->203.0.*.*:443",
	}
	for _, msg := range msgs {
		emitLog("DEBUG", "network", logging.EventVLESSXrayLog, msg, nil)
	}
	noise.stopAndFlush()

	summaries := summariesOf(sink.events(), logging.EventVLESSXrayLog)
	if len(summaries) != 1 {
		t.Fatalf("got %d summaries, want 1 collapsed summary: %+v", len(summaries), summaries)
	}
	m := decodeCtx(t, summaries[0].ctx)
	if got := m["count"]; got != float64(len(msgs)) {
		t.Fatalf("count = %v, want %d", got, len(msgs))
	}
	if _, hasLegacyKey := m["key"]; hasLegacyKey {
		t.Fatalf("legacy field \"key\" emitted in summary: %v", m)
	}
	aggKey, _ := m["agg_key"].(string)
	if aggKey == "" {
		t.Fatalf("agg_key missing in summary: %v", m)
	}
	if strings.Contains(aggKey, "1234567890") || strings.Contains(aggKey, "44896") {
		t.Fatalf("agg_key %q still contains volatile session ID or source port", aggKey)
	}
	if !strings.Contains(aggKey, "10.111.222.1:*->") {
		t.Fatalf("agg_key = %q, want ephemeral source port normalized to 10.111.222.1:*->", aggKey)
	}
}

func TestAggregateTimerOnlyWhilePending(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")
	synctest.Test(t, func(t *testing.T) {
		a := newAggregator(time.Second, 1)
		a.install()
		record := func(msg string) {
			if !a.record("DEBUG", "vless", logging.EventVLESSXrayLog, msg, nil, "") {
				t.Fatal("event was not buffered")
			}
		}
		record("first")
		time.Sleep(time.Second / 2)
		record("second") // eviction must not extend the window
		time.Sleep(time.Second / 2)
		synctest.Wait()
		if a.timer != nil || len(a.keys) != 0 || len(sink.events()) != 1 {
			t.Fatal("elapsed window did not flush and disarm")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if a.timer != nil || len(sink.events()) != 1 {
			t.Fatal("idle buffer rearmed or emitted another summary")
		}
		record("third")
		if a.timer == nil {
			t.Fatal("new window did not arm")
		}
		a.stopAndFlush()
		if a.timer != nil || len(sink.events()) != 2 {
			t.Fatal("explicit flush did not drain and disarm")
		}
	})
}
