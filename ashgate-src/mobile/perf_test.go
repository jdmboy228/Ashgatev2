package mobile

import (
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	"ashgate/internal/logging"
	"ashgate/internal/mobilecfg"
)

// A direct sample carries the runtime counters and the mobile field set at DEBUG level.
func TestEmitPerfSnapshot(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	emitPerfSnapshot()

	events := sink.events()
	if len(events) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(events), events)
	}
	rec := events[0]
	if rec.level != "DEBUG" || rec.component != "perf" || rec.event != logging.EventPerfSnapshot {
		t.Fatalf("rec = %+v, want DEBUG perf perf.snapshot", rec)
	}
	m := decodeCtx(t, rec.ctx)
	for _, key := range []string{"goroutines", "heap_alloc_bytes", "heap_sys_bytes", "total_alloc_bytes", "num_gc"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("%s missing from snapshot: %v", key, m)
		}
	}
	if _, ok := m["anomaly"]; ok {
		t.Fatalf("normal snapshot must not carry anomaly: %v", m)
	}
	if g, _ := m["goroutines"].(float64); g < 1 {
		t.Fatalf("goroutines = %v, want >= 1", m["goroutines"])
	}
	if h, _ := m["heap_alloc_bytes"].(float64); h <= 0 {
		t.Fatalf("heap_alloc_bytes = %v, want > 0", m["heap_alloc_bytes"])
	}
	for _, banned := range []string{"active_conn", "active_tcp", "active_udp"} {
		if _, ok := m[banned]; ok {
			t.Fatalf("%s must not be emitted on Android: %v", banned, m)
		}
	}
}

// Normal snapshots stay suppressed at INFO/ERROR, and ReadMemStats is skipped
// when no sink is attached or log level is above WARN.
func TestEmitPerfSnapshotLevelsAndSkip(t *testing.T) {
	resetLogger(t)
	oldReader, oldMetrics := readPerfStats, readPerfMetrics
	t.Cleanup(func() { readPerfStats, readPerfMetrics = oldReader, oldMetrics })

	reads, probes := 0, 0
	currentStats := perfStats{goroutines: 25, heapAlloc: 8 << 20, heapSys: 16 << 20, totalAlloc: 32 << 20, numGC: 3}
	readPerfMetrics = func() perfStats { probes++; return currentStats }
	readPerfStats = func() perfStats {
		reads++
		return currentStats
	}

	// No sink: never reads stats.
	SetLogger(nil)
	SetLogLevel("DEBUG")
	emitPerfSnapshot()
	if reads != 0 || probes != 0 {
		t.Fatalf("reads/probes with nil sink = %d/%d, want 0/0", reads, probes)
	}

	sink := &captureSink{}
	SetLogger(sink)

	// ERROR level: never reads stats (neither DEBUG nor WARN can pass).
	SetLogLevel("ERROR")
	emitPerfSnapshot()
	if reads != 0 || probes != 0 {
		t.Fatalf("reads/probes at ERROR = %d/%d, want 0/0", reads, probes)
	}

	// INFO level with normal stats: nothing emitted.
	SetLogLevel("INFO")
	emitPerfSnapshot()
	if got := len(sink.events()); got != 0 {
		t.Fatalf("INFO emitted %d normal snapshots, want 0: %+v", got, sink.events())
	}

	// Just below anomaly thresholds: still DEBUG, suppressed at INFO, emitted at DEBUG.
	currentStats = perfStats{
		goroutines: perfAnomalyGoroutines - 1,
		heapAlloc:  perfAnomalyHeapAllocBytes - 1,
		heapSys:    256 << 20,
		totalAlloc: 512 << 20,
		numGC:      10,
	}
	emitPerfSnapshot()
	if got := len(sink.events()); got != 0 {
		t.Fatalf("below-threshold at INFO emitted %d records, want 0", got)
	}
	SetLogLevel("WARN")
	emitPerfSnapshot()
	if reads != 0 || probes != 3 || len(sink.events()) != 0 {
		t.Fatalf("normal INFO/WARN reads/probes = %d/%d, want 0/3 and no events", reads, probes)
	}
	SetLogLevel("DEBUG")
	emitPerfSnapshot()
	if reads != 1 || probes != 3 {
		t.Fatalf("after DEBUG reads/probes = %d/%d, want 1/3", reads, probes)
	}
	events := sink.events()
	if len(events) != 1 || events[0].level != "DEBUG" {
		t.Fatalf("below-threshold at DEBUG = %+v, want 1 DEBUG record", events)
	}
	if m := decodeCtx(t, events[0].ctx); m["anomaly"] != nil {
		t.Fatalf("below-threshold snapshot carried anomaly: %v", m)
	}
}

// Resource anomalies elevate perf.snapshot to WARN with an anomaly marker so
// they remain visible even at default INFO/WARN log levels.
func TestEmitPerfSnapshotAnomalies(t *testing.T) {
	resetLogger(t)
	oldReader, oldMetrics := readPerfStats, readPerfMetrics
	t.Cleanup(func() { readPerfStats, readPerfMetrics = oldReader, oldMetrics })

	cases := []struct {
		name  string
		level string
		stats perfStats
	}{
		{
			name:  "goroutines_threshold_at_info",
			level: "INFO",
			stats: perfStats{goroutines: perfAnomalyGoroutines, heapAlloc: 4 << 20, heapSys: 8 << 20, totalAlloc: 16 << 20, numGC: 1},
		},
		{
			name:  "heap_threshold_at_warn",
			level: "WARN",
			stats: perfStats{goroutines: 20, heapAlloc: perfAnomalyHeapAllocBytes, heapSys: 160 << 20, totalAlloc: 320 << 20, numGC: 12},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &captureSink{}
			SetLogger(sink)
			SetLogLevel(tc.level)
			readPerfMetrics = func() perfStats { return perfStats{goroutines: tc.stats.goroutines, heapAlloc: tc.stats.heapAlloc} }
			readPerfStats = func() perfStats { return tc.stats }

			emitPerfSnapshot()

			events := sink.events()
			if len(events) != 1 {
				t.Fatalf("got %d records, want 1: %+v", len(events), events)
			}
			rec := events[0]
			if rec.level != "WARN" || rec.component != "perf" || rec.event != logging.EventPerfSnapshot {
				t.Fatalf("rec = %+v, want WARN perf perf.snapshot", rec)
			}
			m := decodeCtx(t, rec.ctx)
			if m["heap_sys_bytes"] != float64(tc.stats.heapSys) {
				t.Fatalf("missing full anomaly stats: %v", m)
			}
			if m["anomaly"] != "high_resources" {
				t.Fatalf("anomaly = %v, want high_resources (%v)", m["anomaly"], m)
			}
		})
	}
}

// The sampler starts one goroutine, a second start is a no-op, and after
// stopSampler no further snapshot is taken.
func TestPerfSamplerStopsCleanly(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	p := newPerfSampler(5 * time.Millisecond)
	p.start()
	p.start() // a repeated Start must not add a second sampler
	deadline := time.Now().Add(2 * time.Second)
	for countEvents(sink.events(), logging.EventPerfSnapshot) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := countEvents(sink.events(), logging.EventPerfSnapshot); n == 0 {
		t.Fatal("sampler wrote no perf.snapshot")
	}

	p.stopSampler()
	afterStop := countEvents(sink.events(), logging.EventPerfSnapshot)
	time.Sleep(30 * time.Millisecond)
	if got := countEvents(sink.events(), logging.EventPerfSnapshot); got != afterStop {
		t.Fatalf("snapshots after stop: %d -> %d", afterStop, got)
	}
	p.stopSampler() // idempotent
	p.stopSampler()
}

// Repeated Start/Stop cycles do not accumulate sampler goroutines.
func TestPerfSamplerNoGoroutineLeak(t *testing.T) {
	resetLogger(t)
	SetLogger(&captureSink{})
	SetLogLevel("ERROR") // keep snapshots out of the sink; only the loop runs

	baseline := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		p := newPerfSampler(time.Hour)
		p.start()
		p.start()
		p.stopSampler()
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baseline && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseline {
		t.Fatalf("goroutines after 20 cycles = %d, baseline %d", got, baseline)
	}
}

// A detach for an old generation must leave the newer session's sampler alone.
func TestPerfOldDetachKeepsNewSampler(t *testing.T) {
	p := newPerfSampler(time.Hour)
	p.startFor(2)
	p.runMu.Lock()
	running, gen := p.stop != nil, p.gen
	p.runMu.Unlock()
	if !running || gen != 2 {
		t.Fatalf("sampler state: running=%v gen=%d, want true/2", running, gen)
	}

	// A newer Start replaces the sampler (in production its first step stops
	// the previous one, then the successful start tags the new generation).
	p.stopSampler()
	p.startFor(3)
	if p.detachFor(2) {
		t.Fatal("detachFor(2) stopped the gen-3 sampler")
	}
	p.runMu.Lock()
	running, gen = p.stop != nil, p.gen
	p.runMu.Unlock()
	if !running || gen != 3 {
		t.Fatalf("after old detach: running=%v gen=%d, want true/3", running, gen)
	}

	p.stopSampler()
	p.runMu.Lock()
	running = p.stop != nil
	p.runMu.Unlock()
	if running {
		t.Fatal("sampler still running after stopSampler")
	}
}

// Concurrent stops serialize: every caller returns only after the loop has
// exited, and no snapshot lands after the last of them returns.
func TestPerfConcurrentStopsWaitForSampler(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	p := newPerfSampler(time.Millisecond)
	p.start()
	time.Sleep(5 * time.Millisecond) // let a few samples run

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.stopSampler()
		}()
	}
	wg.Wait()

	if n := countEvents(sink.events(), logging.EventPerfSnapshot); n == 0 {
		t.Fatal("sampler wrote no perf.snapshot before stopping")
	}
	afterStop := countEvents(sink.events(), logging.EventPerfSnapshot)
	time.Sleep(30 * time.Millisecond)
	if got := countEvents(sink.events(), logging.EventPerfSnapshot); got != afterStop {
		t.Fatalf("snapshot after concurrent stops: %d -> %d", afterStop, got)
	}
	p.runMu.Lock()
	running := p.stop != nil
	p.runMu.Unlock()
	if running {
		t.Fatal("sampler still running after concurrent stops")
	}
}

// Start runs a sampler and Stop stops it, repeated; a failed Start leaves no
// sampler behind.
func TestSessionStartsAndStopsPerfSampler(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")
	t.Cleanup(Stop)

	oldStart, oldVerify := startCore, verifyCore
	t.Cleanup(func() {
		startCore = oldStart
		verifyCore = oldVerify
	})
	startCore = func([]byte) (io.Closer, error) { return fakeCore{}, nil }
	verifyCore = func(io.Closer) error { return nil }

	p, err := mobilecfg.Proxy("socks5", "test", "203.0.113.10", 1080, "", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}

	samplerRunning := func() bool {
		perf.runMu.Lock()
		defer perf.runMu.Unlock()
		return perf.stop != nil
	}

	for i := 0; i < 3; i++ {
		if err := Start(string(raw), 0, "", "user_connect", 1); err != nil {
			t.Fatalf("Start %d: %v", i, err)
		}
		if !samplerRunning() {
			t.Fatalf("sampler not started after Start %d", i)
		}
		Stop()
		if samplerRunning() {
			t.Fatalf("sampler still running after Stop %d", i)
		}
	}

	verifyCore = func(io.Closer) error { return errors.New("verify failed") }
	if err := Start(string(raw), 0, "", "user_connect", 1); err == nil {
		t.Fatal("Start succeeded, want a verification failure")
	}
	if samplerRunning() {
		t.Fatal("failed Start left a sampler running")
	}
}

// Non-interactive mode uses the longer idle interval; switching back to
// interactive resumes the shorter active interval immediately.
func TestPerfSamplerInteractiveAdaptiveInterval(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("DEBUG")

	p := newPerfSamplerWithIdle(8*time.Millisecond, 5*time.Second)
	t.Cleanup(p.stopSampler)

	// Start in idle/non-interactive mode: no sample should fire within 40ms.
	p.setInteractive(false)
	if got := p.currentInterval(); got != 5*time.Second {
		t.Fatalf("idle currentInterval = %v, want 5s", got)
	}
	p.start()
	time.Sleep(40 * time.Millisecond)
	if n := countEvents(sink.events(), logging.EventPerfSnapshot); n != 0 {
		t.Fatalf("idle sampler emitted %d snapshots in 40ms, want 0", n)
	}

	// Switch to interactive: since >8ms elapsed since start, a snapshot fires
	// promptly and subsequent snapshots follow the active 8ms cadence.
	p.setInteractive(true)
	if got := p.currentInterval(); got != 8*time.Millisecond {
		t.Fatalf("active currentInterval = %v, want 8ms", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for countEvents(sink.events(), logging.EventPerfSnapshot) < 2 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if n := countEvents(sink.events(), logging.EventPerfSnapshot); n < 2 {
		t.Fatalf("interactive sampler emitted %d snapshots, want >= 2", n)
	}

	// Switch back to idle: stop any in-flight sample by observing count after a
	// short settle and verifying no new samples arrive over 40ms.
	p.setInteractive(false)
	time.Sleep(15 * time.Millisecond)
	settled := countEvents(sink.events(), logging.EventPerfSnapshot)
	time.Sleep(40 * time.Millisecond)
	if got := countEvents(sink.events(), logging.EventPerfSnapshot); got != settled {
		t.Fatalf("sampler kept firing in idle mode: %d -> %d", settled, got)
	}
}

// Package-level SetInteractive defaults to true and updates the global sampler's
// effective interval between 5m (active) and 15m (idle).
func TestSetInteractiveGlobalSampler(t *testing.T) {
	t.Cleanup(func() { SetInteractive(true) })

	if got := perf.currentInterval(); got != defaultPerfInterval {
		t.Fatalf("default global interval = %v, want %v", got, defaultPerfInterval)
	}
	SetInteractive(false)
	if got := perf.currentInterval(); got != idlePerfInterval {
		t.Fatalf("idle global interval = %v, want %v", got, idlePerfInterval)
	}
	SetInteractive(true)
	if got := perf.currentInterval(); got != defaultPerfInterval {
		t.Fatalf("restored global interval = %v, want %v", got, defaultPerfInterval)
	}
}

func TestPerfMetricsAndHeapThreshold(t *testing.T) {
	if perfAnomalyHeapAllocBytes != 72<<20 {
		t.Fatalf("heap threshold = %d, want 72 MiB", perfAnomalyHeapAllocBytes)
	}
	if sample := defaultReadPerfMetrics(); sample.goroutines < 1 || sample.heapAlloc == 0 {
		t.Fatalf("invalid runtime metrics: %+v", sample)
	}
}
