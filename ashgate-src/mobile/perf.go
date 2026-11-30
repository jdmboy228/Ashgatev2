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

	// stopMu serializes every stop/detach and is held while waiting for the
	// loop. A second concurrent Stop therefore waits for an in-flight sample
	// instead of returning while it completes.
	stopMu sync.Mutex

	// runMu guards the channel pair and the generation the loop belongs to.
	runMu sync.Mutex
	gen   uint64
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

// start launches the sampler with generation 0. Tests use it directly; the
// app uses startFor with the session generation.
func (p *perfSampler) start() { p.startFor(0) }

// startFor launches the sampler for the session of generation gen. A second
// start while one runs is a no-op, so repeated Start calls never create a
// second goroutine.
func (p *perfSampler) startFor(gen uint64) {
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
	p.gen = gen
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

// detachFor stops the sampler if it belongs to generation gen and waits for
// its in-flight sample. It returns false, without touching anything, when the
// sampler was already replaced by a newer session: an old Stop must not kill a
// new session's sampler.
func (p *perfSampler) detachFor(gen uint64) bool {
	if p == nil {
		return false
	}
	p.stopMu.Lock()
	defer p.stopMu.Unlock()
	p.runMu.Lock()
	if p.stop == nil || p.gen != gen {
		p.runMu.Unlock()
		return false
	}
	stop, done := p.stop, p.done
	p.stop, p.done = nil, nil
	p.runMu.Unlock()
	close(stop)
	<-done
	return true
}

// stopSampler stops whichever sampler runs and waits for its goroutine, so no
// snapshot is taken after Stop returns. Concurrent callers serialize on stopMu;
// each one returns only after the loop has exited. Safe to call repeatedly and
// from a stopped state.
func (p *perfSampler) stopSampler() {
	if p == nil {
		return
	}
	p.stopMu.Lock()
	defer p.stopMu.Unlock()
	p.runMu.Lock()
	stop, done := p.stop, p.done
	p.stop, p.done = nil, nil
	p.runMu.Unlock()
	if stop != nil {
		close(stop)
	}
	if done != nil {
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
