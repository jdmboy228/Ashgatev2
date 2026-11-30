package mobile

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/logging"
)

// Aggregated noise is limited to two DEBUG-only event codes. WARN and ERROR
// always pass through immediately: a delayed diagnostic is worse than a noisy
// one, so aggregation never touches them.
const (
	aggregateWindow      = 30 * time.Second
	aggregateMaxKeys     = 128
	aggregatePrefixRunes = 64
)

// isAggregatedEvent reports whether event may be collapsed into a per-window
// summary. Only DEBUG records are aggregated; see aggregator.record.
func isAggregatedEvent(event string) bool {
	switch event {
	case logging.EventVLESSXrayLog, logging.EventRoutingDecision:
		return true
	}
	return false
}

// aggregateKey builds the grouping key for one DEBUG event. routing.decision
// groups by its normalized detour (or outbound); vless.xray.log groups by
// component plus a whitespace-normalized message prefix. The key is what a
// reader sees in the summary record's "key" field.
func aggregateKey(component, event, message string, fields map[string]any) string {
	switch event {
	case logging.EventRoutingDecision:
		for _, name := range []string{"detour", "outbound"} {
			if v, ok := fields[name].(string); ok {
				if key := normalizeToken(v); key != "" {
					return key
				}
			}
		}
		return "unknown"
	case logging.EventVLESSXrayLog:
		return normalizeToken(component) + "|" + messagePrefix(message)
	}
	return ""
}

// normalizeToken trims, lowercases and collapses internal whitespace so that
// spellings differing only in case or spacing share one bucket.
func normalizeToken(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// messagePrefix collapses runs of whitespace and keeps at most
// aggregatePrefixRunes runes. It keeps the message readable while bounding the
// key's size and cardinality.
func messagePrefix(s string) string {
	joined := strings.Join(strings.Fields(s), " ")
	r := []rune(joined)
	if len(r) > aggregatePrefixRunes {
		return string(r[:aggregatePrefixRunes])
	}
	return joined
}

const aggregateTSLayout = "2006-01-02T15:04:05.000Z"

func formatAggregateTS(t time.Time) string {
	return t.UTC().Format(aggregateTSLayout)
}

// aggregateEntry is one key's counters inside the current window.
type aggregateEntry struct {
	key       string
	component string
	event     string
	message   string
	count     int64
	first     time.Time
	last      time.Time
}

// aggregator collapses DEBUG vless.xray.log and routing.decision records into
// one summary per key per window. The 30-second ticker starts with the first
// buffered event and is stopped (and the buffer flushed) by Stop, so an idle
// process keeps no goroutine.
type aggregator struct {
	window  time.Duration
	maxKeys int

	dataMu  sync.Mutex
	keys    map[string]*aggregateEntry
	order   []string // insertion order, oldest first, for eviction
	evicted int64    // keys dropped by the size cap since the last flush

	// enabled is the fast-path gate for record; on is the authoritative copy
	// guarded by runMu, so a pause is serialized with ticker creation.
	// installed records whether a sink is present: resume only re-enables
	// aggregation after pause (Stop) while a sink is still installed, and can
	// never resurrect it after SetLogger(nil).
	enabled   atomic.Bool
	runMu     sync.Mutex
	on        bool
	installed bool
	stop      chan struct{}
	done      chan struct{}
}

// install turns aggregation on and marks it allowed; SetLogger(sink) calls it.
func (a *aggregator) install() {
	a.runMu.Lock()
	a.installed = true
	a.on = true
	a.enabled.Store(true)
	a.runMu.Unlock()
}

// uninstall turns aggregation off for the last time; SetLogger(nil) calls it.
// A later Start cannot re-enable it without a new sink.
func (a *aggregator) uninstall() {
	a.runMu.Lock()
	a.installed = false
	a.on = false
	a.enabled.Store(false)
	a.runMu.Unlock()
}

// resume turns aggregation back on after a Stop, but only while a sink is
// installed.
func (a *aggregator) resume() {
	a.runMu.Lock()
	if a.installed {
		a.on = true
		a.enabled.Store(true)
	}
	a.runMu.Unlock()
}

// pause turns aggregation off before flushing at Stop. After it returns no new
// ticker can be started by a late event.
func (a *aggregator) pause() {
	a.runMu.Lock()
	a.on = false
	a.enabled.Store(false)
	a.runMu.Unlock()
}

func newAggregator(window time.Duration, maxKeys int) *aggregator {
	if window <= 0 {
		window = aggregateWindow
	}
	if maxKeys <= 0 {
		maxKeys = aggregateMaxKeys
	}
	return &aggregator{window: window, maxKeys: maxKeys, keys: make(map[string]*aggregateEntry)}
}

// noise is the process-wide aggregator used by emitLogWithConn.
var noise = newAggregator(aggregateWindow, aggregateMaxKeys)

// record accepts one event for aggregation. It returns false without touching
// the buffer unless the event is a DEBUG record of an aggregated code, so
// callers can fall through to immediate emission unchanged.
func (a *aggregator) record(level, component, event, message string, fields map[string]any) bool {
	if a == nil || !a.enabled.Load() || normalizeLevel(level) != "DEBUG" || !isAggregatedEvent(event) {
		return false
	}
	key := aggregateKey(component, event, message, fields)
	if key == "" {
		return false
	}
	now := time.Now()
	a.dataMu.Lock()
	e, ok := a.keys[key]
	if !ok {
		if len(a.keys) >= a.maxKeys {
			a.evictOldestLocked()
		}
		e = &aggregateEntry{
			key:       key,
			component: normalizeToken(component),
			event:     event,
			message:   message,
			first:     now,
		}
		a.keys[key] = e
		a.order = append(a.order, key)
	}
	e.count++
	e.last = now
	a.dataMu.Unlock()
	a.ensureTicker()
	return true
}

// evictOldestLocked removes the least recently inserted key and counts it.
// The caller holds dataMu.
func (a *aggregator) evictOldestLocked() {
	for len(a.order) > 0 {
		key := a.order[0]
		a.order = a.order[1:]
		if _, ok := a.keys[key]; ok {
			delete(a.keys, key)
			a.evicted++
			return
		}
	}
}

func (a *aggregator) ensureTicker() {
	a.runMu.Lock()
	if !a.on || a.stop != nil {
		a.runMu.Unlock()
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	a.stop = stop
	a.done = done
	a.runMu.Unlock()
	go a.loop(stop, done)
}

func (a *aggregator) loop(stop, done chan struct{}) {
	defer close(done)
	defer func() { _ = recover() }()
	ticker := time.NewTicker(a.window)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			a.flush()
		}
	}
}

// stopAndFlush stops the ticker (waiting for an in-flight flush) and writes the
// summaries of everything buffered. It is idempotent: a second call flushes an
// empty buffer and emits nothing. The wait happens outside runMu so a concurrent
// emitLog that starts a new ticker is never blocked behind it.
func (a *aggregator) stopAndFlush() {
	if a == nil {
		return
	}
	a.runMu.Lock()
	stop, done := a.stop, a.done
	a.stop, a.done = nil, nil
	a.runMu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
	a.flush()
}

// flush swaps the buffer out under the lock and emits one summary per key.
// Records are delivered outside the lock, so a slow or panicking sink never
// stalls the network goroutine.
func (a *aggregator) flush() {
	if a == nil {
		return
	}
	a.dataMu.Lock()
	if len(a.keys) == 0 && a.evicted == 0 {
		a.dataMu.Unlock()
		return
	}
	entries := make([]aggregateEntry, 0, len(a.keys))
	for _, e := range a.keys {
		entries = append(entries, *e)
	}
	evicted := a.evicted
	a.evicted = 0
	a.keys = make(map[string]*aggregateEntry)
	a.order = nil
	a.dataMu.Unlock()

	if len(entries) == 0 {
		// Only evictions happened (no live key left to carry the count).
		// Keep the count for the next window instead of inventing a record.
		a.dataMu.Lock()
		a.evicted += evicted
		a.dataMu.Unlock()
		return
	}

	// Oldest first makes the output deterministic and lets the first record
	// carry the eviction count for the whole window.
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].first.Equal(entries[j].first) {
			return entries[i].first.Before(entries[j].first)
		}
		return entries[i].key < entries[j].key
	})
	windowMS := a.window.Milliseconds()
	for i := range entries {
		e := &entries[i]
		fields := map[string]any{
			"count":     e.count,
			"first_ts":  formatAggregateTS(e.first),
			"last_ts":   formatAggregateTS(e.last),
			"window_ms": windowMS,
		}
		if i == 0 && evicted > 0 {
			fields["suppressed"] = evicted
		}
		emitAggregatedRecord(e.component, e.event, e.message, e.key, fields)
	}
}

// emitAggregatedRecord delivers one DEBUG summary. It bypasses aggregation so
// a summary can never be re-buffered, and it still respects the sink and the
// configured level: raising the level above DEBUG discards pending summaries.
//
// key is a schema field of the summary, not a credential, so it is added after
// SanitizeValue (whose sensitive-name list would otherwise turn it into
// [REDACTED]). Its value is built from an already-masked message or an
// outbound tag and passes SanitizeText one last time.
func emitAggregatedRecord(component, event, message, key string, fields map[string]any) {
	sink := loadSink()
	if sink == nil || levelRank("DEBUG") < logLevel.Load() {
		return
	}
	all := make(map[string]any, len(fields)+1)
	for k, v := range fields {
		all[k] = v
	}
	all["conn_id"] = ""
	sanitized := sanitizeFields(all)
	sanitized["key"] = logging.SanitizeText(key)
	ctx := "{}"
	if raw, err := json.Marshal(sanitized); err == nil {
		ctx = string(raw)
	}
	safeOnLog(sink, "DEBUG", component, event, message, ctx)
}
