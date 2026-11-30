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

// A direct sample carries the runtime counters and the mobile field set.
func TestEmitPerfSnapshot(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("INFO")

	emitPerfSnapshot()

	events := sink.events()
	if len(events) != 1 {
		t.Fatalf("got %d records, want 1: %+v", len(events), events)
	}
	rec := events[0]
	if rec.level != "INFO" || rec.component != "perf" || rec.event != logging.EventPerfSnapshot {
		t.Fatalf("rec = %+v, want INFO perf perf.snapshot", rec)
	}
	m := decodeCtx(t, rec.ctx)
	for _, key := range []string{"goroutines", "heap_alloc_bytes", "heap_sys_bytes", "total_alloc_bytes", "num_gc"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("%s missing from snapshot: %v", key, m)
		}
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

// The sampler starts one goroutine, a second start is a no-op, and after
// stopSampler no further snapshot is taken.
func TestPerfSamplerStopsCleanly(t *testing.T) {
	resetLogger(t)
	sink := &captureSink{}
	SetLogger(sink)
	SetLogLevel("INFO")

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
	SetLogLevel("INFO")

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
