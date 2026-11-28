package logging

import (
	"context"
	"sync"
	"time"
)

const (
	defaultRateWindow  = 30 * time.Second
	defaultRateMaxKeys = 4096
)

type rateEntry struct {
	count     int64
	firstSeen time.Time
	lastSeen  time.Time
}

// RateLimiter suppresses repeated hot-path events (routing decisions, DNS
// lookups) and reports how many were hidden. The first occurrence of a key is
// always emitted; later calls within Window are counted and suppressed.
//
// A RateLimiter is safe for concurrent use. FlushSummaries turns the counters
// into routing.decision.summary-style records and bounds memory by evicting
// idle keys.
type RateLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxKeys int
	keys    map[string]*rateEntry
}

// NewRateLimiter returns a limiter with the given window and key bound. Zero
// values select 30 seconds and 4096 keys.
func NewRateLimiter(window time.Duration, maxKeys int) *RateLimiter {
	if window <= 0 {
		window = defaultRateWindow
	}
	if maxKeys <= 0 {
		maxKeys = defaultRateMaxKeys
	}
	return &RateLimiter{
		window:  window,
		maxKeys: maxKeys,
		keys:    make(map[string]*rateEntry),
	}
}

// Allow records one occurrence of key. It returns emit=true for the first
// occurrence in each window, otherwise emit=false and the number of
// occurrences suppressed so far.
func (r *RateLimiter) Allow(key string) (emit bool, suppressed int64) {
	if r == nil {
		return true, 0
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.keys[key]
	if ok && now.Sub(e.firstSeen) < r.window {
		e.count++
		e.lastSeen = now
		return false, e.count
	}
	if !ok && len(r.keys) >= r.maxKeys {
		r.evictLocked(now)
	}
	if ok {
		// A new window began; keep the slot, restart the counters.
		e.count = 0
		e.firstSeen = now
		e.lastSeen = now
		return true, 0
	}
	r.keys[key] = &rateEntry{firstSeen: now, lastSeen: now}
	return true, 0
}

// Record is Allow without the suppressed count.
func (r *RateLimiter) Record(key string) bool {
	emit, _ := r.Allow(key)
	return emit
}

// FlushSummaries calls emitFn for every key with suppressed occurrences and
// resets those keys to zero. Idle keys older than two windows are removed.
func (r *RateLimiter) FlushSummaries(emitFn func(key string, count int64, firstSeen, lastSeen time.Time)) {
	if r == nil {
		return
	}
	type summary struct {
		key       string
		count     int64
		firstSeen time.Time
		lastSeen  time.Time
	}
	var out []summary
	now := time.Now()
	r.mu.Lock()
	for key, e := range r.keys {
		if e.count > 0 {
			out = append(out, summary{key, e.count, e.firstSeen, e.lastSeen})
			e.count = 0
			e.firstSeen = now
		} else if now.Sub(e.lastSeen) > 2*r.window {
			delete(r.keys, key)
		}
	}
	if len(r.keys) > r.maxKeys {
		r.evictLocked(now)
	}
	r.mu.Unlock()
	if emitFn == nil {
		return
	}
	for _, s := range out {
		emitFn(s.key, s.count, s.firstSeen, s.lastSeen)
	}
}

// Start runs FlushSummaries every interval until the returned stop function is
// called.
func (r *RateLimiter) Start(interval time.Duration, emitFn func(key string, count int64, firstSeen, lastSeen time.Time)) (stop func()) {
	if r == nil {
		return func() {}
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	done := make(chan struct{})
	var once sync.Once
	go func() {
		defer Recover(context.Background(), "logging.ratelimit")
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				r.FlushSummaries(emitFn)
			}
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}

// evictLocked drops the least recently seen entries until the map has room for
// one more key. The caller holds r.mu.
func (r *RateLimiter) evictLocked(now time.Time) {
	if len(r.keys) < r.maxKeys {
		return
	}
	// First remove entries idle for a whole window.
	for key, e := range r.keys {
		if now.Sub(e.lastSeen) >= r.window {
			delete(r.keys, key)
		}
	}
	for len(r.keys) >= r.maxKeys {
		var oldestKey string
		var oldest time.Time
		first := true
		for key, e := range r.keys {
			if first || e.lastSeen.Before(oldest) {
				first = false
				oldestKey = key
				oldest = e.lastSeen
			}
		}
		if first {
			return
		}
		delete(r.keys, oldestKey)
	}
}

// Len returns the number of tracked keys. Exposed for diagnostics and tests.
func (r *RateLimiter) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.keys)
}
