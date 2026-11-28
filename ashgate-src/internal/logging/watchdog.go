package logging

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// Watchdog reports operations that run far longer than expected and
// heartbeats that stop arriving. Timers are per operation; there is no polling
// loop, so an idle watchdog costs nothing.
type Watchdog struct {
	l *Logger

	mu     sync.Mutex
	closed bool
	seq    uint64
	ops    map[uint64]*watchOp
	hearts map[string]*heartbeat
}

type watchOp struct {
	id        uint64
	ctx       context.Context
	component string
	name      string
	start     time.Time
	threshold time.Duration
	active    bool
	slow      *time.Timer
	stalled   *time.Timer
}

type heartbeat struct {
	name     string
	interval time.Duration
	last     atomic.Int64 // UnixNano
	stopped  bool
	timer    *time.Timer
}

// NewWatchdog returns a watchdog that writes through l. Close it to release
// the timers.
func NewWatchdog(l *Logger) *Watchdog {
	return &Watchdog{
		l:      l,
		ops:    make(map[uint64]*watchOp),
		hearts: make(map[string]*heartbeat),
	}
}

// Track watches one operation. If stop is not called within threshold, a WARN
// watchdog.op.slow is written; if the operation is still running at three
// times the threshold, an ERROR watchdog.goroutine.stalled is written with the
// goroutine count and a stack snapshot. The returned stop function is
// idempotent and cheap.
func (w *Watchdog) Track(ctx context.Context, component, name string, threshold time.Duration) (stop func()) {
	noop := func() {}
	if w == nil {
		return noop
	}
	if threshold <= 0 {
		threshold = time.Second
	}
	ctx = ensureCtx(ctx)

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return noop
	}
	w.seq++
	id := w.seq
	op := &watchOp{
		id:        id,
		ctx:       ctx,
		component: component,
		name:      name,
		start:     time.Now(),
		threshold: threshold,
		active:    true,
	}
	w.ops[id] = op
	op.slow = time.AfterFunc(threshold, func() { w.checkSlow(op) })
	op.stalled = time.AfterFunc(3*threshold, func() { w.checkStalled(op) })
	w.mu.Unlock()

	var once sync.Once
	return func() { once.Do(func() { w.stopOp(op) }) }
}

func (w *Watchdog) stopOp(op *watchOp) {
	w.mu.Lock()
	if current, ok := w.ops[op.id]; ok && current == op {
		op.active = false
		delete(w.ops, op.id)
	}
	w.mu.Unlock()
	if op.slow != nil {
		op.slow.Stop()
	}
	if op.stalled != nil {
		op.stalled.Stop()
	}
}

func (w *Watchdog) checkSlow(op *watchOp) {
	w.mu.Lock()
	active := !w.closed && op.active
	w.mu.Unlock()
	if !active || w.l == nil {
		return
	}
	attrs := []slog.Attr{
		slog.String("operation", op.name),
		slog.Int64("elapsed_ms", time.Since(op.start).Milliseconds()),
		slog.Int64("threshold_ms", op.threshold.Milliseconds()),
	}
	if id := OpIDFrom(op.ctx); id != "" {
		attrs = append(attrs, slog.String("op_id", id))
	}
	w.l.emit(op.ctx, slog.LevelWarn, op.component, EventWatchdogOpSlow,
		fmt.Sprintf("operation %q is slower than %s", op.name, op.threshold), attrs, 3)
}

func (w *Watchdog) checkStalled(op *watchOp) {
	w.mu.Lock()
	active := !w.closed && op.active
	w.mu.Unlock()
	if !active || w.l == nil {
		return
	}
	attrs := []slog.Attr{
		slog.String("operation", op.name),
		slog.Int64("elapsed_ms", time.Since(op.start).Milliseconds()),
		slog.Int64("threshold_ms", op.threshold.Milliseconds()),
		slog.Int("goroutines", runtime.NumGoroutine()),
		slog.String("stack", string(debug.Stack())),
	}
	if id := OpIDFrom(op.ctx); id != "" {
		attrs = append(attrs, slog.String("op_id", id))
	}
	w.l.emit(op.ctx, slog.LevelError, op.component, EventWatchdogGoroutineStalled,
		fmt.Sprintf("goroutine %q still running after %s", op.name, 3*op.threshold), attrs, 3)
}

// RegisterHeartbeat registers a periodic liveness signal. Call Beat(name) at
// least every interval; if no beat arrives within two intervals a WARN
// watchdog.goroutine.stalled is written. The returned function stops the
// monitor.
func (w *Watchdog) RegisterHeartbeat(name string, interval time.Duration) (stop func()) {
	noop := func() {}
	if w == nil {
		return noop
	}
	if interval <= 0 {
		interval = time.Second
	}
	h := &heartbeat{name: name, interval: interval}
	h.last.Store(time.Now().UnixNano())
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return noop
	}
	w.hearts[name] = h
	w.mu.Unlock()
	w.armHeartbeat(h)
	var once sync.Once
	return func() {
		once.Do(func() {
			w.mu.Lock()
			if current, ok := w.hearts[name]; ok && current == h {
				h.stopped = true
				delete(w.hearts, name)
			}
			timer := h.timer
			w.mu.Unlock()
			if timer != nil {
				timer.Stop()
			}
		})
	}
}

// Beat records a heartbeat for name.
func (w *Watchdog) Beat(name string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	h := w.hearts[name]
	w.mu.Unlock()
	if h != nil {
		h.last.Store(time.Now().UnixNano())
	}
}

func (w *Watchdog) armHeartbeat(h *heartbeat) {
	w.mu.Lock()
	if w.closed || h.stopped {
		w.mu.Unlock()
		return
	}
	h.timer = time.AfterFunc(2*h.interval, func() { w.checkHeartbeat(h) })
	w.mu.Unlock()
}

func (w *Watchdog) checkHeartbeat(h *heartbeat) {
	w.mu.Lock()
	stopped := w.closed || h.stopped
	w.mu.Unlock()
	if stopped {
		return
	}
	elapsed := time.Since(time.Unix(0, h.last.Load()))
	if elapsed >= 2*h.interval {
		if w.l != nil {
			w.l.emit(context.Background(), slog.LevelWarn, "watchdog", EventWatchdogGoroutineStalled,
				fmt.Sprintf("heartbeat %q missed for %s", h.name, elapsed.Round(time.Millisecond)),
				[]slog.Attr{
					slog.String("heartbeat", h.name),
					slog.Int64("interval_ms", h.interval.Milliseconds()),
					slog.Int64("elapsed_ms", elapsed.Milliseconds()),
				}, 3)
		}
		h.last.Store(time.Now().UnixNano())
	}
	w.armHeartbeat(h)
}

// Close stops every timer. Track and RegisterHeartbeat become no-ops.
func (w *Watchdog) Close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	var timers []*time.Timer
	for _, op := range w.ops {
		op.active = false
		if op.slow != nil {
			timers = append(timers, op.slow)
		}
		if op.stalled != nil {
			timers = append(timers, op.stalled)
		}
	}
	for _, h := range w.hearts {
		h.stopped = true
		if h.timer != nil {
			timers = append(timers, h.timer)
		}
	}
	w.ops = make(map[uint64]*watchOp)
	w.hearts = make(map[string]*heartbeat)
	w.mu.Unlock()
	for _, timer := range timers {
		timer.Stop()
	}
}
