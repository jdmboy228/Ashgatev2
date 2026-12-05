package mobile

import (
	"encoding/json"
	"regexp"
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

var (
	// reXraySessionID matches volatile Xray session IDs like [1234567890] or
	// masked forms like [265***438] so repeated Xray messages share one bucket.
	reXraySessionID = regexp.MustCompile(`\[[0-9][0-9*]+\]`)
	// reEphemeralSrcPort matches ephemeral local TCP source ports in Xray
	// dial/connection logs (e.g. 10.111.222.1:44896->) so repeated flows
	// collapse into one aggregation key.
	reEphemeralSrcPort = regexp.MustCompile(`:[0-9]{1,5}->`)
)

// aggregateKey builds the grouping key for one DEBUG event. routing.decision
// groups by its normalized detour (or outbound); vless.xray.log groups by
// component plus a normalized, whitespace-collapsed message prefix (with
// volatile Xray session IDs and ephemeral local source ports stripped). The
// key is what a reader sees in the summary record's "agg_key" field.
//
// The routing tag passes through the active profile's masker: an outbound tag
// is normally one of mobilecfg's fixed tags, but it must never be able to carry
// a profile host or credential into the key.
func aggregateKey(component, event, message string, fields map[string]any) string {
	switch event {
	case logging.EventRoutingDecision:
		for _, name := range []string{"detour", "outbound"} {
			if v, ok := fields[name].(string); ok {
				if key := normalizeToken(sanitizeWithActiveProfile(v)); key != "" {
					return key
				}
			}
		}
		return "unknown"
	case logging.EventVLESSXrayLog:
		return normalizeToken(component) + "|" + messagePrefix(normalizeXrayAggregateMessage(message))
	}
	return ""
}

// normalizeXrayAggregateMessage strips volatile Xray session IDs and ephemeral
// local source ports before messagePrefix truncation so identical events from
// different connections share one aggregation key.
func normalizeXrayAggregateMessage(s string) string {
	s = reXraySessionID.ReplaceAllString(s, "")
	s = reEphemeralSrcPort.ReplaceAllString(s, ":*->")
	return s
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

// suppressedEvents reads the "suppressed" counter the vless rate limiter puts
// on a record it let through: those occurrences never reached mobile, but they
// belong to the same key and must be counted in the summary.
func suppressedEvents(fields map[string]any) int64 {
	switch v := fields["suppressed"].(type) {
	case int:
		return int64(v)
	case int32:
		return int64(v)
	case int64:
		return v
	case uint:
		return int64(v)
	case uint32:
		return int64(v)
	case uint64:
		return int64(v)
	case float64:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

// aggregateEntry is one key's counters inside the current window.
type aggregateEntry struct {
	key       string
	component string
	event     string
	message   string
	connID    string
	// mixed is set when events of this key carry different conn_ids; the
	// summary then omits conn_id instead of attributing it to one session.
	mixed bool
	count int64
	first time.Time
	last  time.Time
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
	evicted int64    // suppressed EVENTS from keys dropped by the size cap
	// paused is guarded by dataMu. record re-checks it under dataMu, so an
	// event can never be inserted after a flush has already passed it.
	paused bool

	// enabled is the fast-path gate for record; on, installed, sessionGen and
	// sessionActive are the authoritative copies guarded by runMu, so lifecycle
	// transitions are serialized with ticker creation.
	enabled       atomic.Bool
	runMu         sync.Mutex
	on            bool
	installed     bool
	sessionActive bool
	sessionGen    uint64
	stop          chan struct{}
	done          chan struct{}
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

// install turns aggregation on when a sink is installed.
func (a *aggregator) install() {
	a.runMu.Lock()
	a.installed = true
	a.sessionActive = false
	a.sessionGen = 0
	a.on = true
	a.enabled.Store(true)
	a.runMu.Unlock()
	a.dataMu.Lock()
	a.paused = false
	a.dataMu.Unlock()
}

// uninstall turns aggregation off for the last time (SetLogger(nil)). A later
// Start cannot re-enable it without a new sink.
func (a *aggregator) uninstall() {
	a.runMu.Lock()
	a.installed = false
	a.sessionActive = false
	a.sessionGen = 0
	a.on = false
	a.enabled.Store(false)
	a.runMu.Unlock()
	a.dataMu.Lock()
	a.paused = true
	a.dataMu.Unlock()
}

// beginSession re-arms aggregation for the session of generation gen. It is
// called by a successful Start.
func (a *aggregator) beginSession(gen uint64) {
	a.runMu.Lock()
	if !a.installed {
		a.runMu.Unlock()
		return
	}
	a.sessionActive = true
	a.sessionGen = gen
	a.on = true
	a.enabled.Store(true)
	a.runMu.Unlock()
	a.dataMu.Lock()
	a.paused = false
	a.dataMu.Unlock()
}

// endSession stops the ticker and flushes the buffer, but only for the session
// that this Stop is ending. If a newer session is already active, it leaves it
// alone: an old Stop must not disable a new session's aggregation. Returns
// whether it stopped anything.
func (a *aggregator) endSession(gen uint64) bool {
	a.runMu.Lock()
	if !a.installed {
		a.runMu.Unlock()
		return false
	}
	if a.sessionActive && a.sessionGen != gen {
		// A newer Start has already taken over.
		a.runMu.Unlock()
		return false
	}
	a.sessionActive = false
	a.on = false
	a.enabled.Store(false)
	stop, done := a.stop, a.done
	a.stop, a.done = nil, nil
	a.runMu.Unlock()

	// Pause under dataMu before flushing: a record that has not yet inserted
	// will see paused and pass through immediately instead of being stranded
	// after this flush.
	a.dataMu.Lock()
	a.paused = true
	a.dataMu.Unlock()

	if stop != nil {
		close(stop)
		<-done
	}
	a.flush()
	return true
}

// record accepts one event for aggregation. It returns false without touching
// the buffer unless the event is a DEBUG record of an aggregated code, so
// callers can fall through to immediate emission unchanged.
func (a *aggregator) record(level, component, event, message string, fields map[string]any, connID string) bool {
	if a == nil || normalizeLevel(level) != "DEBUG" || !isAggregatedEvent(event) {
		return false
	}
	if !a.enabled.Load() {
		return false
	}
	key := aggregateKey(component, event, message, fields)
	if key == "" {
		return false
	}
	// The event itself plus whatever the vless rate limiter suppressed just
	// before it.
	delta := int64(1) + suppressedEvents(fields)
	now := time.Now()

	a.dataMu.Lock()
	if a.paused {
		// endSession/Stop owns the buffer now; pass through immediately.
		a.dataMu.Unlock()
		return false
	}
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
			connID:    connID,
			first:     now,
		}
		a.keys[key] = e
		a.order = append(a.order, key)
	} else if e.connID != connID {
		e.mixed = true
	}
	e.count += delta
	e.last = now
	a.dataMu.Unlock()
	a.ensureTicker()
	return true
}

// evictOldestLocked removes the least recently inserted key. Its event count
// (including occurrences the rate limiter had suppressed) is carried into the
// summary, so no noise is lost from the accounting. The caller holds dataMu.
func (a *aggregator) evictOldestLocked() {
	for len(a.order) > 0 {
		key := a.order[0]
		a.order = a.order[1:]
		if e, ok := a.keys[key]; ok {
			delete(a.keys, key)
			a.evicted += e.count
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
// summaries of everything buffered, regardless of session generation. It is
// used at shutdown (SetLogger(nil)) and by tests. The wait happens outside
// runMu so a concurrent emitLog that starts a new ticker is never blocked.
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
	// window_ms is the configured aggregation window, not the first->last
	// span; first_ts/last_ts carry the actual observed span for a key.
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
		summaryConn := ""
		if !e.mixed {
			summaryConn = e.connID
		}
		emitAggregatedRecord(e.component, e.event, e.message, e.key, summaryConn, fields)
	}
}

// emitAggregatedRecord delivers one DEBUG summary. It bypasses aggregation so
// a summary can never be re-buffered, and it still respects the sink and the
// configured level: raising the level above DEBUG discards pending summaries.
//
// agg_key is a schema field of the summary, not a credential (named agg_key
// rather than key so downstream sanitizers such as Kotlin's LogSanitizer do
// not treat it as a secret key name and redact it). Its value is built from an
// already-masked message or a sanitized outbound tag and passes SanitizeText
// one last time.
func emitAggregatedRecord(component, event, message, key, connID string, fields map[string]any) {
	sink := loadSink()
	if sink == nil || levelRank("DEBUG") < logLevel.Load() {
		return
	}
	all := make(map[string]any, len(fields)+1)
	for k, v := range fields {
		all[k] = v
	}
	all["conn_id"] = connID
	sanitized := sanitizeFields(all)
	sanitized["agg_key"] = logging.SanitizeText(key)
	ctx := "{}"
	if raw, err := json.Marshal(sanitized); err == nil {
		ctx = string(raw)
	}
	safeOnLog(sink, "DEBUG", component, event, message, ctx)
}
