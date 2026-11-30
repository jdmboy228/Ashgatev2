package mobile

import (
	"fmt"
	"testing"
	"time"

	"ashgate/internal/logging"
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
	key, _ := m["key"].(string)
	if key != "vless|connection accepted" {
		t.Fatalf("key = %q, want component plus message prefix", key)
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
		key, _ := m["key"].(string)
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

// The key map is capped at 128; the oldest key is evicted and its loss is
// reported in the "suppressed" field of the next summary window.
func TestAggregateEvictsOldestAtCap(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	const total = aggregateMaxKeys + 1
	for i := 0; i < total; i++ {
		emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, fmt.Sprintf("message %d", i), nil)
	}

	noise.dataMu.Lock()
	keys, evicted := len(noise.keys), noise.evicted
	noise.dataMu.Unlock()
	if keys != aggregateMaxKeys {
		t.Fatalf("tracked keys = %d, want %d", keys, aggregateMaxKeys)
	}
	if evicted != 1 {
		t.Fatalf("evicted = %d, want 1", evicted)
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
	if withSuppressed != 1 || suppressed != 1 {
		t.Fatalf("suppressed field: %d records, total %d, want one record with 1", withSuppressed, suppressed)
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

// The ticker is stopped by Stop and no goroutine survives.
func TestAggregateTickerStopsOnStop(t *testing.T) {
	resetLogger(t)
	clearNoise(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")
	t.Cleanup(Stop)

	emitLog("DEBUG", "vless", logging.EventVLESSXrayLog, "buffered", nil)

	noise.runMu.Lock()
	running := noise.stop != nil
	noise.runMu.Unlock()
	if !running {
		t.Fatal("ticker did not start for an aggregated event")
	}

	Stop()

	noise.runMu.Lock()
	stopped := noise.stop == nil && noise.done == nil
	noise.runMu.Unlock()
	if !stopped {
		t.Fatal("ticker still running after Stop")
	}
	if n := len(summariesOf(sink.events(), logging.EventVLESSXrayLog)); n != 1 {
		t.Fatalf("summaries after Stop = %d, want 1", n)
	}
}
