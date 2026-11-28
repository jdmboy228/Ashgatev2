package logging

import (
	"context"
	"log/slog"
	"runtime"
	"sync"
	"time"
)

const (
	defaultPerfInterval   = 60 * time.Second
	defaultGoroutineLimit = 500
	defaultGoroutineJump  = 200
	defaultHeapAllocLimit = 512 << 20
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
	Goroutines     int
	GoroutineJump  int
	HeapAllocBytes uint64
}

// PerfSampler periodically writes a perf.snapshot record with runtime and
// application counters and warns about anomalies.
type PerfSampler struct {
	logger   *Logger
	interval time.Duration
	metrics  MetricsProvider
	Limit    PerfThresholds

	mu             sync.Mutex
	prevGoroutines int
	prevLogDrops   int64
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
		logger:   l,
		interval: interval,
		metrics:  metrics,
		Limit: PerfThresholds{
			Goroutines:     defaultGoroutineLimit,
			GoroutineJump:  defaultGoroutineJump,
			HeapAllocBytes: defaultHeapAllocLimit,
		},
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
	goroutines := runtime.NumGoroutine()

	p.mu.Lock()
	prevGoroutines := p.prevGoroutines
	prevLogDrops := p.prevLogDrops
	p.prevGoroutines = goroutines
	p.mu.Unlock()

	attrs := []slog.Attr{
		slog.Int("goroutines", goroutines),
		slog.Uint64("heap_alloc_bytes", ms.HeapAlloc),
		slog.Uint64("heap_sys_bytes", ms.HeapSys),
		slog.Uint64("total_alloc_bytes", ms.TotalAlloc),
		slog.Uint64("num_gc", uint64(ms.NumGC)),
	}
	if p.metrics != nil {
		tcp := p.metrics.ActiveTCP()
		udp := p.metrics.ActiveUDP()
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
	p.logger.emit(context.Background(), slog.LevelInfo, "perf", EventPerfSnapshot, "resource snapshot", attrs, 3)

	if p.Limit.Goroutines > 0 && goroutines > p.Limit.Goroutines {
		p.anomaly("goroutines", slog.Int("goroutines", goroutines),
			slog.Int("goroutines_limit", p.Limit.Goroutines))
	}
	if p.Limit.GoroutineJump > 0 && prevGoroutines > 0 && goroutines-prevGoroutines > p.Limit.GoroutineJump {
		p.anomaly("goroutine_jump", slog.Int("goroutines", goroutines),
			slog.Int("goroutines_before", prevGoroutines))
	}
	if p.Limit.HeapAllocBytes > 0 && ms.HeapAlloc > p.Limit.HeapAllocBytes {
		p.anomaly("heap_alloc", slog.Uint64("heap_alloc_bytes", ms.HeapAlloc),
			slog.Uint64("heap_alloc_limit", p.Limit.HeapAllocBytes))
	}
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
