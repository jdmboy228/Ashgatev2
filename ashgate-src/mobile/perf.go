package mobile

import (
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/logging"
)

const (
	defaultPerfInterval = 5 * time.Minute
	idlePerfInterval    = 15 * time.Minute

	perfAnomalyGoroutines     = 500
	perfAnomalyHeapAllocBytes = mobileMemoryLimitBytes * 9 / 10 // 72 MiB
)

type perfStats struct {
	goroutines int
	heapAlloc  uint64
	heapSys    uint64
	totalAlloc uint64
	numGC      uint64
}

func (s perfStats) anomalous() bool {
	return s.goroutines >= perfAnomalyGoroutines || s.heapAlloc >= perfAnomalyHeapAllocBytes
}

var readPerfStats = defaultReadPerfStats
var readPerfMetrics = defaultReadPerfMetrics

// Screen suppressed snapshots without the stop-the-world ReadMemStats call.
func defaultReadPerfMetrics() perfStats {
	samples := []metrics.Sample{
		{Name: "/sched/goroutines:goroutines"},
		{Name: "/memory/classes/heap/objects:bytes"},
	}
	metrics.Read(samples)
	return perfStats{
		goroutines: int(samples[0].Value.Uint64()),
		heapAlloc:  samples[1].Value.Uint64(),
	}
}

func defaultReadPerfStats() perfStats {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return perfStats{
		goroutines: runtime.NumGoroutine(),
		heapAlloc:  ms.HeapAlloc,
		heapSys:    ms.HeapSys,
		totalAlloc: ms.TotalAlloc,
		numGC:      uint64(ms.NumGC),
	}
}

// SetInteractive tells the performance sampler whether the device/app is
// interactive. When false, sampling backs off from 5m to 15m to avoid waking
// the logging pipeline while the screen is off or the app is backgrounded.
// Defaults to true.
func SetInteractive(interactive bool) {
	perf.setInteractive(interactive)
}

// perfSampler owns the per-session resource snapshot goroutine. It is a
// mobile-only implementation: it deliberately does not reuse
// internal/logging.PerfSampler, whose MetricsProvider has desktop counters
// (active_tcp/active_udp) that have no meaning on Android and whose sampler is
// owned by the desktop logger.
type perfSampler struct {
	interval     time.Duration
	idleInterval time.Duration
	interactive  atomic.Bool

	// stopMu serializes every stop/detach and is held while waiting for the
	// loop. A second concurrent Stop therefore waits for an in-flight sample
	// instead of returning while it completes.
	stopMu sync.Mutex

	// runMu guards the channel trio and the generation the loop belongs to.
	runMu sync.Mutex
	gen   uint64
	stop  chan struct{}
	done  chan struct{}
	wake  chan struct{}
}

func newPerfSampler(interval time.Duration) *perfSampler {
	return newPerfSamplerWithIdle(interval, 0)
}

func newPerfSamplerWithIdle(interval, idleInterval time.Duration) *perfSampler {
	if interval <= 0 {
		interval = defaultPerfInterval
	}
	if idleInterval <= 0 {
		if interval == defaultPerfInterval {
			idleInterval = idlePerfInterval
		} else {
			idleInterval = interval * 3
		}
	}
	s := &perfSampler{
		interval:     interval,
		idleInterval: idleInterval,
	}
	s.interactive.Store(true)
	return s
}

func (p *perfSampler) currentInterval() time.Duration {
	if p == nil {
		return defaultPerfInterval
	}
	if p.interactive.Load() {
		return p.interval
	}
	return p.idleInterval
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
	wake := make(chan struct{}, 1)
	p.gen = gen
	p.stop = stop
	p.done = done
	p.wake = wake
	p.runMu.Unlock()
	go p.loop(stop, done, wake)
}

func (p *perfSampler) setInteractive(interactive bool) {
	if p == nil {
		return
	}
	if p.interactive.Swap(interactive) == interactive {
		return
	}
	p.runMu.Lock()
	wake := p.wake
	p.runMu.Unlock()
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (p *perfSampler) loop(stop, done, wake chan struct{}) {
	defer close(done)
	defer func() { _ = recover() }()
	lastSample := time.Now()
	timer := time.NewTimer(p.currentInterval())
	defer timer.Stop()
	for {
		select {
		case <-stop:
			return
		case <-wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			select {
			case <-stop:
				return
			default:
			}
			remaining := p.currentInterval() - time.Since(lastSample)
			if remaining <= 0 {
				emitPerfSnapshot()
				lastSample = time.Now()
				remaining = p.currentInterval()
			}
			timer.Reset(remaining)
		case <-timer.C:
			select {
			case <-stop:
				return
			default:
			}
			emitPerfSnapshot()
			lastSample = time.Now()
			timer.Reset(p.currentInterval())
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
	p.stop, p.done, p.wake = nil, nil, nil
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
	p.stop, p.done, p.wake = nil, nil, nil
	p.runMu.Unlock()
	if stop != nil {
		close(stop)
	}
	if done != nil {
		<-done
	}
}

// emitPerfSnapshot writes one perf.snapshot with the runtime counters the Go
// core can see on Android. Normal snapshots are emitted at DEBUG so they stay
// out of default INFO logs, while resource anomalies (goroutines >= 500 or
// heap_alloc_bytes >= 72 MiB) are emitted at WARN with anomaly="high_resources".
// The desktop fields active_tcp/active_udp are omitted on purpose: there is no
// in-process connection table here.
func emitPerfSnapshot() {
	if loadSink() == nil || logLevel.Load() > levelWarn {
		return
	}
	var stats perfStats
	if logLevel.Load() > levelDebug {
		sample := readPerfMetrics()
		if !sample.anomalous() {
			return
		}
		stats = readPerfStats()
		// Retain the triggering counters even if a GC completed between reads.
		stats.goroutines, stats.heapAlloc = sample.goroutines, sample.heapAlloc
	} else {
		stats = readPerfStats()
	}
	level := "DEBUG"
	fields := map[string]any{
		"goroutines":        stats.goroutines,
		"heap_alloc_bytes":  stats.heapAlloc,
		"heap_sys_bytes":    stats.heapSys,
		"total_alloc_bytes": stats.totalAlloc,
		"num_gc":            stats.numGC,
	}
	if stats.anomalous() {
		level = "WARN"
		fields["anomaly"] = "high_resources"
	}
	emitLog(level, "perf", logging.EventPerfSnapshot, "resource snapshot", fields)
}
