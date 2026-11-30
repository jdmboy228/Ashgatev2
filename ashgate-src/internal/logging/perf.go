package logging

import (
	"context"
	"log/slog"
	"runtime"
	"sync"
	"time"
)

const (
	defaultPerfInterval     = 60 * time.Second
	defaultGoroutineLimit   = 120
	defaultGoroutinePerConn = 10
	defaultGoroutineJump    = 200
	defaultHeapAllocLimit   = 512 << 20
	defaultPerfWarnEvery    = 10 * time.Minute
)

// MetricsProvider supplies application counters the runtime does not know.
// All methods may be called from the sampler goroutine.
type MetricsProvider interface {
	ActiveTCP() int64
	ActiveUDP() int64
	UDPQueueDrops() int64
	LogQueueLen() int64
	LogDropped() int64
}

// PerfThresholds controls when a snapshot also becomes a WARN perf.anomaly.
type PerfThresholds struct {
	// Goroutines is the allowance of an idle process. Every open tunnel
	// connection adds GoroutinePerConn, because each connection owns a small
	// fixed set of goroutines.
	Goroutines       int
	GoroutinePerConn int
	GoroutineJump    int
	HeapAllocBytes   uint64
}

// PerfSampler periodically writes a perf.snapshot record with runtime and
// application counters and warns about anomalies.
type PerfSampler struct {
	logger   *Logger
	interval time.Duration
	metrics  MetricsProvider
	Limit    PerfThresholds

	// WarnEvery limits one goroutine WARN episode to one record per interval.
	// Zero disables the suppression.
	WarnEvery time.Duration

	// now, handleCount and numGoroutine are seams for tests; the application
	// leaves them as NewPerfSampler set them.
	now          func() time.Time
	handleCount  func() (int64, bool)
	numGoroutine func() int

	mu             sync.Mutex
	prevGoroutines int
	prevConns      int64
	prevLogDrops   int64
	goroutineWarns map[string]time.Time
	started        bool
	stop           chan struct{}
	wg             sync.WaitGroup
}

// NewPerfSampler returns a stopped sampler. A zero interval selects 60s.
func NewPerfSampler(l *Logger, interval time.Duration, metrics MetricsProvider) *PerfSampler {
	if interval <= 0 {
		interval = defaultPerfInterval
	}
	return &PerfSampler{
		logger:    l,
		interval:  interval,
		metrics:   metrics,
		WarnEvery: defaultPerfWarnEvery,
		Limit: PerfThresholds{
			Goroutines:       defaultGoroutineLimit,
			GoroutinePerConn: defaultGoroutinePerConn,
			GoroutineJump:    defaultGoroutineJump,
			HeapAllocBytes:   defaultHeapAllocLimit,
		},
		now:          time.Now,
		handleCount:  processHandles,
		numGoroutine: runtime.NumGoroutine,
	}
}

// Start samples once immediately and then every interval until Stop.
func (p *PerfSampler) Start() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return
	}
	p.started = true
	p.stop = make(chan struct{})
	stop := p.stop
	p.mu.Unlock()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer Recover(context.Background(), "logging.perf")
		p.Sample()
		ticker := time.NewTicker(p.interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				p.Sample()
			}
		}
	}()
}

// Stop stops the sampler and waits for the goroutine.
func (p *PerfSampler) Stop() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return
	}
	p.started = false
	stop := p.stop
	p.stop = nil
	p.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	p.wg.Wait()
}

// Sample writes one snapshot and evaluates the anomaly thresholds.
func (p *PerfSampler) Sample() {
	if p == nil || p.logger == nil {
		return
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	goroutines := p.numGoroutines()

	var tcp, udp int64
	if p.metrics != nil {
		tcp = p.metrics.ActiveTCP()
		udp = p.metrics.ActiveUDP()
	}
	conns := tcp + udp

	p.mu.Lock()
	prevGoroutines := p.prevGoroutines
	prevConns := p.prevConns
	prevLogDrops := p.prevLogDrops
	p.prevGoroutines = goroutines
	p.prevConns = conns
	p.mu.Unlock()

	attrs := []slog.Attr{
		slog.Int("goroutines", goroutines),
		slog.Uint64("heap_alloc_bytes", ms.HeapAlloc),
		slog.Uint64("heap_sys_bytes", ms.HeapSys),
		slog.Uint64("total_alloc_bytes", ms.TotalAlloc),
		slog.Uint64("num_gc", uint64(ms.NumGC)),
	}
	if p.metrics != nil {
		udpDrops := p.metrics.UDPQueueDrops()
		queueLen := p.metrics.LogQueueLen()
		logDrops := p.metrics.LogDropped()
		attrs = append(attrs,
			slog.Int64("active_tcp", tcp),
			slog.Int64("active_udp", udp),
			slog.Int64("udp_queue_drops", udpDrops),
			slog.Int64("log_queue_len", queueLen),
			slog.Int64("log_dropped", logDrops),
		)
		p.mu.Lock()
		p.prevLogDrops = logDrops
		p.mu.Unlock()
		if logDrops > prevLogDrops {
			p.anomaly("log_drops", slog.Int64("log_dropped", logDrops),
				slog.Int64("log_dropped_delta", logDrops-prevLogDrops))
		}
	}
	if handles, ok := p.processHandleCount(); ok {
		attrs = append(attrs, slog.Int64("handles", handles))
	}
	p.logger.emit(context.Background(), slog.LevelInfo, "perf", EventPerfSnapshot, "resource snapshot", attrs, 3)

	// Opening N connections adds about GoroutinePerConn*N goroutines by
	// itself, so the jump threshold grows by that much in the same interval.
	// Only the growth of connections matters; a fall adds no allowance.
	deltaConns := conns - prevConns
	if deltaConns < 0 {
		deltaConns = 0
	}
	jumpAllowance := int64(p.Limit.GoroutinePerConn) * deltaConns
	jumpLimit := int64(p.Limit.GoroutineJump) + jumpAllowance
	limit := p.goroutineLimit(conns)
	conditions := []struct {
		kind  string
		fired bool
		attrs []slog.Attr
	}{
		{
			kind:  "goroutines",
			fired: limit > 0 && goroutines > limit,
			attrs: []slog.Attr{
				slog.Int("goroutines", goroutines),
				slog.Int("goroutines_limit", limit),
				slog.Int64("active_conns", conns),
			},
		},
		{
			kind:  "goroutine_jump",
			fired: p.Limit.GoroutineJump > 0 && prevGoroutines > 0 && int64(goroutines-prevGoroutines) > jumpLimit,
			attrs: []slog.Attr{
				slog.Int("goroutines", goroutines),
				slog.Int("goroutines_before", prevGoroutines),
				slog.Int64("active_conns", conns),
				slog.Int64("conns_before", prevConns),
			},
		},
	}
	for _, c := range conditions {
		if !c.fired {
			// The episode is over; the next one warns immediately.
			p.resetEpisode(c.kind)
			continue
		}
		if p.allowWarn(c.kind) {
			p.anomaly(c.kind, c.attrs...)
		}
	}
	if p.Limit.HeapAllocBytes > 0 && ms.HeapAlloc > p.Limit.HeapAllocBytes {
		p.anomaly("heap_alloc", slog.Uint64("heap_alloc_bytes", ms.HeapAlloc),
			slog.Uint64("heap_alloc_limit", p.Limit.HeapAllocBytes))
	}
}

// goroutineLimit is the goroutine count above which Sample warns: the idle
// baseline plus a per-connection allowance. Zero means no limit.
func (p *PerfSampler) goroutineLimit(conns int64) int {
	if p.Limit.Goroutines <= 0 && p.Limit.GoroutinePerConn <= 0 {
		return 0
	}
	limit := p.Limit.Goroutines
	if p.Limit.GoroutinePerConn > 0 && conns > 0 {
		limit += p.Limit.GoroutinePerConn * int(conns)
	}
	return limit
}

// allowWarn reports whether the current episode of kind may log a WARN now,
// starting a new episode clock when it may.
func (p *PerfSampler) allowWarn(kind string) bool {
	if p.WarnEvery <= 0 {
		return true
	}
	now := p.nowTime()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.goroutineWarns == nil {
		p.goroutineWarns = make(map[string]time.Time)
	}
	if last, ok := p.goroutineWarns[kind]; ok && now.Sub(last) < p.WarnEvery {
		return false
	}
	p.goroutineWarns[kind] = now
	return true
}

// resetEpisode forgets the WARN clock of kind once the condition stops firing.
func (p *PerfSampler) resetEpisode(kind string) {
	if p.WarnEvery <= 0 {
		return
	}
	p.mu.Lock()
	delete(p.goroutineWarns, kind)
	p.mu.Unlock()
}

func (p *PerfSampler) nowTime() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *PerfSampler) numGoroutines() int {
	if p.numGoroutine != nil {
		return p.numGoroutine()
	}
	return runtime.NumGoroutine()
}

func (p *PerfSampler) processHandleCount() (int64, bool) {
	if p.handleCount == nil {
		return 0, false
	}
	return p.handleCount()
}

func (p *PerfSampler) anomaly(kind string, attrs ...slog.Attr) {
	if p == nil || p.logger == nil {
		return
	}
	all := make([]slog.Attr, 0, len(attrs)+1)
	all = append(all, slog.String("anomaly", kind))
	all = append(all, attrs...)
	p.logger.emit(context.Background(), slog.LevelWarn, "perf", EventPerfAnomaly, "resource usage anomaly", all, 3)
}
