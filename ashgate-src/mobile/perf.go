package mobile

import (
	"runtime"
	"sync"
	"time"

	"ashgate/internal/logging"
)

const defaultPerfInterval = 60 * time.Second

// perfSampler owns the per-session resource snapshot goroutine. It is a
// mobile-only implementation: it deliberately does not reuse
// internal/logging.PerfSampler, whose MetricsProvider has desktop counters
// (active_tcp/active_udp) that have no meaning on Android and whose sampler is
// owned by the desktop logger.
type perfSampler struct {
	interval time.Duration

	// runMu serializes the transition between the two channel pairs, so a
	// start either sees a running loop or starts a fresh one, never two.
	runMu sync.Mutex
	stop  chan struct{}
	done  chan struct{}
}

func newPerfSampler(interval time.Duration) *perfSampler {
	if interval <= 0 {
		interval = defaultPerfInterval
	}
	return &perfSampler{interval: interval}
}

// perf is the process-wide sampler driven by Start and Stop.
var perf = newPerfSampler(defaultPerfInterval)

// start launches the sampler if it is not already running. A second Start
// while a session is active is a no-op, so repeated Start calls never create a
// second goroutine.
func (p *perfSampler) start() {
	if p == nil {
		return
	}
	p.runMu.Lock()
	if p.stop != nil {
		p.runMu.Unlock()
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	p.stop = stop
	p.done = done
	p.runMu.Unlock()
	go p.loop(stop, done)
}

func (p *perfSampler) loop(stop, done chan struct{}) {
	defer close(done)
	defer func() { _ = recover() }()
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			emitPerfSnapshot()
		}
	}
}

// stopSampler stops the ticker and waits for the goroutine, so no snapshot is
// taken after Stop returns. The wait happens outside runMu so a concurrent
// Start can hand the sampler over without deadlocking. Safe to call repeatedly
// and from a stopped state.
func (p *perfSampler) stopSampler() {
	if p == nil {
		return
	}
	p.runMu.Lock()
	stop, done := p.stop, p.done
	p.stop, p.done = nil, nil
	p.runMu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
}

// emitPerfSnapshot writes one INFO perf.snapshot with the runtime counters the
// Go core can see on Android. The desktop fields active_tcp/active_udp are
// omitted on purpose: there is no in-process connection table here.
func emitPerfSnapshot() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	emitLog("INFO", "perf", logging.EventPerfSnapshot, "resource snapshot", map[string]any{
		"goroutines":        runtime.NumGoroutine(),
		"heap_alloc_bytes":  ms.HeapAlloc,
		"heap_sys_bytes":    ms.HeapSys,
		"total_alloc_bytes": ms.TotalAlloc,
		"num_gc":            uint64(ms.NumGC),
	})
}
