package logging

import (
	"path/filepath"
	"testing"
	"time"
)

// perfAnomalies returns the perf.anomaly records of one kind after a flush.
func perfAnomalies(t *testing.T, l *Logger, kind string) []map[string]any {
	t.Helper()
	flush(t, l)
	lines := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))
	var out []map[string]any
	for _, m := range findByEvent(lines, EventPerfAnomaly) {
		if m["anomaly"] == kind {
			out = append(out, m)
		}
	}
	return out
}

func TestPerfSamplerGoroutineLimitScalesWithConnections(t *testing.T) {
	l := newTestLogger(t, Options{})

	// A baseline below the live goroutine count fires on its own.
	low := NewPerfSampler(l, time.Hour, fakeMetrics{tcp: 1, udp: 1})
	low.Limit.Goroutines = 1
	low.Limit.GoroutinePerConn = 0
	low.Sample()

	// The same baseline plus a per-connection allowance covers the live
	// goroutines, so the count must not fire.
	high := NewPerfSampler(l, time.Hour, fakeMetrics{tcp: 1000, udp: 0})
	high.Limit.Goroutines = 1
	high.Limit.GoroutinePerConn = 1000
	high.Sample()

	got := perfAnomalies(t, l, "goroutines")
	if len(got) != 1 {
		t.Fatalf("goroutines anomalies = %d, want 1: %v", len(got), got)
	}
	if v := num(t, got[0], "goroutines_limit"); v != 1 {
		t.Errorf("goroutines_limit = %v, want 1", v)
	}
	if v := num(t, got[0], "active_conns"); v != 2 {
		t.Errorf("active_conns = %v, want 2", v)
	}
}

// TestPerfSamplerGoroutineJumpAllowsConnectionGrowth pins the fix: goroutines
// that arrive with new connections are not a jump. The same goroutine count
// after the connection count settles still is.
func TestPerfSamplerGoroutineJumpAllowsConnectionGrowth(t *testing.T) {
	l := newTestLogger(t, Options{})
	m := &varMetrics{}
	counts := []int{100, 260, 400}
	idx := 0
	p := NewPerfSampler(l, time.Hour, m)
	p.numGoroutine = func() int {
		n := counts[idx]
		if idx < len(counts)-1 {
			idx++
		}
		return n
	}
	p.Limit.Goroutines = 1000
	p.Limit.GoroutinePerConn = 10
	p.Limit.GoroutineJump = 50

	p.Sample() // 100 goroutines, 0 connections
	m.tcp = 20 // 20 new connections justify up to 200 extra goroutines
	p.Sample() // 260: jump 160 < 50+200, not an anomaly
	p.Sample() // 400 with connections unchanged: jump 140 > 50

	got := perfAnomalies(t, l, "goroutine_jump")
	if len(got) != 1 {
		t.Fatalf("goroutine_jump anomalies = %d, want 1: %v", len(got), got)
	}
	if v := num(t, got[0], "conns_before"); v != 20 {
		t.Errorf("conns_before = %v, want 20", v)
	}
	if v := num(t, got[0], "active_conns"); v != 20 {
		t.Errorf("active_conns = %v, want 20", v)
	}
	if v := num(t, got[0], "goroutines_before"); v != 260 {
		t.Errorf("goroutines_before = %v, want 260", v)
	}
}

// varMetrics is fakeMetrics with mutable counters, for tests that sample more
// than once with changing load.
type varMetrics struct {
	tcp, udp int64
}

func (m *varMetrics) ActiveTCP() int64     { return m.tcp }
func (m *varMetrics) ActiveUDP() int64     { return m.udp }
func (m *varMetrics) UDPQueueDrops() int64 { return 0 }
func (m *varMetrics) LogQueueLen() int64   { return 0 }
func (m *varMetrics) LogDropped() int64    { return 0 }

func TestPerfSamplerGoroutineWarnThrottle(t *testing.T) {
	l := newTestLogger(t, Options{})
	clock := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	p := NewPerfSampler(l, time.Hour, nil)
	p.Limit.Goroutines = 1
	p.Limit.GoroutinePerConn = 0
	p.Limit.GoroutineJump = 0
	p.now = func() time.Time { return clock }

	p.Sample() // first episode warns at once
	clock = clock.Add(5 * time.Minute)
	p.Sample()                         // still inside WarnEvery
	clock = clock.Add(6 * time.Minute) // 11 minutes since the warning
	p.Sample()                         // the same episode may warn again

	// The condition stops firing, so the episode ends.
	p.Limit.Goroutines = 1 << 20
	clock = clock.Add(time.Minute)
	p.Sample()

	// A new episode warns immediately, not after another WarnEvery.
	p.Limit.Goroutines = 1
	clock = clock.Add(time.Minute)
	p.Sample()

	if got := len(perfAnomalies(t, l, "goroutines")); got != 3 {
		t.Fatalf("goroutines anomalies = %d, want 3", got)
	}
}

func TestPerfSamplerHandles(t *testing.T) {
	t.Run("reported", func(t *testing.T) {
		l := newTestLogger(t, Options{})
		p := NewPerfSampler(l, time.Hour, nil)
		p.handleCount = func() (int64, bool) { return 42, true }
		p.Sample()
		flush(t, l)

		snap := findOne(t, readJSONL(t, filepath.Join(l.LogDir(), mainLogName)), EventPerfSnapshot)
		if got := num(t, snap, "handles"); got != 42 {
			t.Fatalf("handles = %v, want 42", got)
		}
	})

	t.Run("unavailable", func(t *testing.T) {
		l := newTestLogger(t, Options{})
		p := NewPerfSampler(l, time.Hour, nil)
		p.handleCount = func() (int64, bool) { return 0, false }
		p.Sample()
		flush(t, l)

		snap := findOne(t, readJSONL(t, filepath.Join(l.LogDir(), mainLogName)), EventPerfSnapshot)
		if v, ok := snap["handles"]; ok {
			t.Fatalf("handles written when unavailable: %v", v)
		}
	})
}
