package gui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/engine"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
)

const (
	defaultSubBufCap     = 64
	defaultLogCoalesce   = 10 * time.Millisecond
	defaultStateCoalesce = 15 * time.Millisecond
	defaultTrafficEvery  = 500 * time.Millisecond
	defaultNonRulesEvery = 500 * time.Millisecond
)

// sseSession is the subset of *runtime.Session needed by eventHub.
// *runtime.Session satisfies it directly; tests may supply an engine-backed
// double via controller.sseSessOverride.
type sseSession interface {
	Running() bool
	TrafficStamp() engine.TrafficStamp
	RuleTrafficSnapshot() engine.RuleTrafficSnap
	GlobalTraffic(bool, []engine.GlobalProcess) engine.GlobalTraffic
	RUStats() engine.RUStats
	SystemDNSHealth() engine.SystemDNSHealth
	DirectSince(sinceGen uint64) ([]engine.DirectProc, []logbuf.Event, uint64, bool)
	SetOnDirectChange(fn func())
	SetOnFlowChange(fn func())
	RuleStats() map[string]engine.RuleStat
	AutoMatches() []engine.AutoMatch
}

type sseFrame struct {
	event string
	id    uint64
	data  []byte
}

type sseSub struct {
	id           string
	view         string
	unmatched    bool
	globalProcs  bool
	globalReady  bool
	logGen       uint64
	ch           chan sseFrame
	needResync   atomic.Bool
	resyncNotify chan struct{}
	closed       chan struct{}
	closeOnce    sync.Once
}

func newSSESub(id, view string, unmatched bool, bufCap int) *sseSub {
	if bufCap < 1 {
		bufCap = defaultSubBufCap
	}
	return &sseSub{
		id:           id,
		view:         view,
		unmatched:    unmatched,
		ch:           make(chan sseFrame, bufCap),
		resyncNotify: make(chan struct{}, 1),
		closed:       make(chan struct{}),
	}
}

func (s *sseSub) close() {
	s.closeOnce.Do(func() { close(s.closed) })
}

func (s *sseSub) markResync() {
	s.needResync.Store(true)
	select {
	case s.resyncNotify <- struct{}{}:
	default:
	}
}

// send enqueues a frame without blocking. If the subscriber's channel is full,
// it switches the subscriber to resync mode so stale frames are dropped and a
// full snapshot is sent once the reader catches up.
func (s *sseSub) send(f sseFrame) {
	if s.needResync.Load() {
		return
	}
	select {
	case s.ch <- f:
	default:
		s.markResync()
	}
}

type initPayload struct {
	SubID  string         `json:"subId"`
	State  stateView      `json:"state"`
	Direct *directPayload `json:"direct,omitempty"`
}

type resyncPayload struct {
	SubID string    `json:"subId"`
	State stateView `json:"state"`
}

type logPayload struct {
	Generation uint64      `json:"generation"`
	Clear      bool        `json:"clear"`
	Append     []eventView `json:"append"`
}

type directPayload struct {
	Generation uint64              `json:"generation"`
	Clear      bool                `json:"clear"`
	Procs      []engine.DirectProc `json:"procs"`
	Append     []eventView         `json:"append"`
}

type alivePayload struct {
	Alive       map[string]bool             `json:"alive"`
	RuleMembers map[string][]ruleMemberView `json:"ruleMembers"`
	RuleHints   map[string]ruleHintView     `json:"ruleHints"`
}

type ruleProcTrafficDelta struct {
	Flows    int64 `json:"flows"`
	Up       int64 `json:"up"`
	Down     int64 `json:"down"`
	UpRate   int64 `json:"upRate"`
	DownRate int64 `json:"downRate"`
}

type ruleTrafficDelta struct {
	Flows    int64                           `json:"flows"`
	Up       int64                           `json:"up"`
	Down     int64                           `json:"down"`
	UpRate   int64                           `json:"upRate"`
	DownRate int64                           `json:"downRate"`
	Error    string                          `json:"error,omitempty"`
	Procs    map[string]ruleProcTrafficDelta `json:"procs,omitempty"`
}

type ruleTrafficEvent struct {
	Global    *globalDelta                `json:"global,omitempty"`
	TS        int64                       `json:"ts"`
	Active    int64                       `json:"active"`
	TCPFlows  int                         `json:"tcpFlows"`
	UDPFlows  int                         `json:"udpFlows"`
	BytesUp   int64                       `json:"bytesUp"`
	BytesDown int64                       `json:"bytesDown"`
	Rules     map[string]ruleTrafficDelta `json:"rules"`
}

type trafficEvent struct {
	Active    int64          `json:"active"`
	TCPFlows  int            `json:"tcpFlows"`
	UDPFlows  int            `json:"udpFlows"`
	BytesUp   int64          `json:"bytesUp"`
	BytesDown int64          `json:"bytesDown"`
	RUStats   engine.RUStats `json:"ruStats"`
}

type eventHub struct {
	ctrl *controller

	mu        sync.Mutex
	subs      map[string]*sseSub
	nextSubID atomic.Uint64
	nextEvtID atomic.Uint64
	closed    bool

	subBufCap     int
	aliveEvery    time.Duration
	trafficEvery  time.Duration
	nonRulesEvery time.Duration

	done     chan struct{}
	doneOnce sync.Once
	wg       sync.WaitGroup

	logWake     chan struct{}
	directWake  chan struct{}
	stateWake   chan struct{}
	aliveWake   chan struct{}
	aliveEval   chan struct{}
	trafficWake chan struct{}

	logSeqMu       sync.Mutex
	lastLogGen     uint64
	logCleared     atomic.Bool
	directSeqMu    sync.Mutex
	lastDirectSess sseSession
	lastDirectGen  uint64
}

func newEventHub(ctrl *controller) *eventHub {
	h := &eventHub{
		ctrl:          ctrl,
		subs:          map[string]*sseSub{},
		subBufCap:     defaultSubBufCap,
		aliveEvery:    aliveEvery,
		trafficEvery:  defaultTrafficEvery,
		nonRulesEvery: defaultNonRulesEvery,
		done:          make(chan struct{}),
		logWake:       make(chan struct{}, 1),
		directWake:    make(chan struct{}, 1),
		stateWake:     make(chan struct{}, 1),
		aliveWake:     make(chan struct{}, 1),
		aliveEval:     make(chan struct{}, 1),
		trafficWake:   make(chan struct{}, 1),
	}
	if ctrl != nil && ctrl.logs != nil {
		h.lastLogGen = ctrl.logs.Generation()
	}
	h.wg.Add(5)
	go h.logLoop()
	go h.directLoop()
	go h.stateLoop()
	go h.aliveLoop()
	go h.trafficLoop()
	return h
}

func (h *eventHub) getSubBufCap() int {
	h.mu.Lock()
	n := h.subBufCap
	h.mu.Unlock()
	if n < 1 {
		return defaultSubBufCap
	}
	return n
}

func (h *eventHub) setSubBufCap(n int) {
	h.mu.Lock()
	h.subBufCap = n
	h.mu.Unlock()
}

func (h *eventHub) getIntervals() (alive, traffic, nonRules time.Duration) {
	h.mu.Lock()
	alive = h.aliveEvery
	traffic = h.trafficEvery
	nonRules = h.nonRulesEvery
	h.mu.Unlock()
	if alive <= 0 {
		alive = aliveEvery
	}
	if traffic <= 0 {
		traffic = defaultTrafficEvery
	}
	if nonRules <= 0 {
		nonRules = defaultNonRulesEvery
	}
	return alive, traffic, nonRules
}

func (h *eventHub) setIntervals(alive, traffic, nonRules time.Duration) {
	h.mu.Lock()
	if alive > 0 {
		h.aliveEvery = alive
	}
	if traffic > 0 {
		h.trafficEvery = traffic
	}
	if nonRules > 0 {
		h.nonRulesEvery = nonRules
	}
	h.mu.Unlock()
	h.wakeVisibility()
}

func (h *eventHub) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.closed = true
	for _, sub := range h.subs {
		sub.close()
	}
	clear(h.subs)
	h.mu.Unlock()
	h.doneOnce.Do(func() { close(h.done) })
	h.wg.Wait()
}

func wakeNonBlocking(ch chan struct{}) {
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (h *eventHub) onLogChange(cleared bool) {
	if h == nil {
		return
	}
	if cleared {
		h.logCleared.Store(true)
	}
	wakeNonBlocking(h.logWake)
}

func (h *eventHub) wakeDirect()     { wakeNonBlocking(h.directWake) }
func (h *eventHub) wakeState()      { wakeNonBlocking(h.stateWake) }
func (h *eventHub) wakeAlive()      { wakeNonBlocking(h.aliveWake) }
func (h *eventHub) wakeAliveEval()  { wakeNonBlocking(h.aliveEval) }
func (h *eventHub) wakeTraffic()    { wakeNonBlocking(h.trafficWake) }
func (h *eventHub) wakeVisibility() { h.wakeAlive(); h.wakeTraffic() }

func (h *eventHub) hasSubscribers() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	n := len(h.subs)
	h.mu.Unlock()
	return n > 0
}

func (h *eventHub) hasRulesSubscriber() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sub := range h.subs {
		if sub.view == "rules" {
			return true
		}
	}
	return false
}

func (h *eventHub) hasNonRulesSubscriber() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sub := range h.subs {
		if sub.view != "rules" && sub.view != "hidden" {
			return true
		}
	}
	return false
}

func (h *eventHub) hasDirectSubscriber() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sub := range h.subs {
		if sub.view == "log" && sub.unmatched {
			return true
		}
	}
	return false
}

func (h *eventHub) nextSeq() uint64 {
	return h.nextEvtID.Add(1)
}

func marshalSSEData(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}

func (h *eventHub) broadcast(event string, v any, filter func(*sseSub) bool) {
	raw, err := marshalSSEData(v)
	if err != nil {
		return
	}
	h.broadcastRaw(event, raw, filter)
}

func (h *eventHub) broadcastRaw(event string, raw []byte, filter func(*sseSub) bool) {
	if h == nil {
		return
	}
	frame := sseFrame{
		event: event,
		id:    h.nextSeq(),
		data:  raw,
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	for _, sub := range h.subs {
		if filter != nil && !filter(sub) {
			continue
		}
		sub.send(frame)
	}
}

func (h *eventHub) unsubscribe(id string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	sub, ok := h.subs[id]
	if ok {
		delete(h.subs, id)
	}
	h.mu.Unlock()
	if ok {
		sub.close()
		h.wakeVisibility()
	}
}

func (h *eventHub) runningSession() (sseSession, bool) {
	if h == nil || h.ctrl == nil {
		return nil, false
	}
	sess := h.ctrl.activeSSESession()
	return sess, sess != nil && sess.Running()
}

func nonNilDirectProcs(procs []engine.DirectProc) []engine.DirectProc {
	if procs == nil {
		return []engine.DirectProc{}
	}
	return procs
}

func (h *eventHub) directSnapshotPayload() directPayload {
	h.directSeqMu.Lock()
	defer h.directSeqMu.Unlock()
	sess, running := h.runningSession()
	if !running {
		h.lastDirectSess = nil
		h.lastDirectGen = 0
		return directPayload{
			Generation: 0,
			Clear:      true,
			Procs:      []engine.DirectProc{},
			Append:     []eventView{},
		}
	}
	procs, evs, curGen, _ := sess.DirectSince(0)
	h.lastDirectSess = sess
	h.lastDirectGen = curGen
	return directPayload{
		Generation: curGen,
		Clear:      true,
		Procs:      nonNilDirectProcs(procs),
		Append:     eventsToViews(evs),
	}
}

func normalizeSSEView(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "rules"
	}
	return v
}

func (c *controller) serveEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Query().Has("token") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	if c.hub == nil {
		http.Error(w, "events unavailable", http.StatusServiceUnavailable)
		return
	}
	// Clear any server-wide WriteTimeout so long-lived SSE connections stay
	// open while idle.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	view := normalizeSSEView(r.URL.Query().Get("view"))
	unmatchedQ := r.URL.Query().Get("unmatched")
	unmatched := unmatchedQ == "1" || strings.EqualFold(unmatchedQ, "true")

	if view == "settings" {
		c.askAuto()
	}

	subID := fmt.Sprintf("s-%d", c.hub.nextSubID.Add(1))
	sub := newSSESub(subID, view, unmatched, c.hub.getSubBufCap())
	sub.globalProcs = view == "rules" && r.URL.Query().Get("globalProcs") == "1"

	// Serialize initial snapshot against logLoop so no log events are missed or
	// duplicated between init and subsequent log frames.
	c.hub.logSeqMu.Lock()
	snap := c.snapshotFor(0, view == "rules")
	if c.logs != nil && snap.Generation > c.hub.lastLogGen {
		evs, curGen, gap := c.logs.Since(c.hub.lastLogGen)
		prevGen := c.hub.lastLogGen
		c.hub.lastLogGen = curGen
		if curGen != prevGen {
			clearFlag := gap
			if prevGen == 0 && !c.hub.logCleared.Load() && uint64(len(evs)) == curGen {
				clearFlag = false
			}
			c.hub.logCleared.Store(false)
			c.hub.broadcast("log", logPayload{
				Generation: curGen,
				Clear:      clearFlag,
				Append:     eventsToViews(evs),
			}, func(s *sseSub) bool {
				if s.view != "log" {
					return false
				}
				s.logGen = curGen
				return true
			})
		}
	}
	c.hub.mu.Lock()
	closed := c.hub.closed
	if !closed {
		sub.logGen = snap.Generation
		c.hub.subs[subID] = sub
	}
	c.hub.mu.Unlock()
	c.hub.logSeqMu.Unlock()

	if closed {
		return
	}
	defer c.hub.unsubscribe(subID)

	var direct *directPayload
	if view == "log" && unmatched {
		dp := c.hub.directSnapshotPayload()
		direct = &dp
	}

	initRaw, err := marshalSSEData(initPayload{
		SubID:  subID,
		State:  snap,
		Direct: direct,
	})
	if err != nil {
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if err := writeSSEFrame(w, flusher, sseFrame{
		event: "init",
		id:    c.hub.nextSeq(),
		data:  initRaw,
	}); err != nil {
		return
	}

	if view == "rules" && !c.isHidden() {
		c.hub.wakeVisibility()
	} else if view != "hidden" && !c.isHidden() {
		c.hub.wakeTraffic()
	}

	sendResync := func() error {
		// Drain stale buffered frames and any extra resync wakeups.
		for {
			select {
			case <-sub.ch:
			default:
				goto drainedCh
			}
		}
	drainedCh:
		for {
			select {
			case <-sub.resyncNotify:
			default:
				goto drainedNotify
			}
		}
	drainedNotify:
		c.hub.mu.Lock()
		curView := sub.view
		c.hub.mu.Unlock()
		resyncSnap := c.snapshotFor(0, curView == "rules")
		c.hub.mu.Lock()
		sub.logGen = resyncSnap.Generation
		sub.globalReady = false
		c.hub.mu.Unlock()
		raw, err := marshalSSEData(resyncPayload{
			SubID: sub.id,
			State: resyncSnap,
		})
		if err != nil {
			return err
		}
		return writeSSEFrame(w, flusher, sseFrame{
			event: "resync",
			id:    c.hub.nextSeq(),
			data:  raw,
		})
	}

	ctxDone := r.Context().Done()
	for {
		if sub.needResync.Swap(false) {
			if err := sendResync(); err != nil {
				return
			}
			continue
		}
		select {
		case <-ctxDone:
			return
		case <-c.hub.done:
			return
		case <-sub.closed:
			return
		case <-sub.resyncNotify:
			if sub.needResync.Swap(false) {
				if err := sendResync(); err != nil {
					return
				}
			}
		case frame := <-sub.ch:
			if sub.needResync.Swap(false) {
				if err := sendResync(); err != nil {
					return
				}
				continue
			}
			if err := writeSSEFrame(w, flusher, frame); err != nil {
				return
			}
		}
	}
}

func writeSSEFrame(w http.ResponseWriter, flusher http.Flusher, f sseFrame) error {
	if _, err := fmt.Fprintf(w, "event: %s\nid: %d\ndata: %s\n\n", f.event, f.id, f.data); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

func (c *controller) handleEventsView(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ID          string `json:"id"`
		View        string `json:"view"`
		Unmatched   bool   `json:"unmatched"`
		GlobalProcs bool   `json:"globalProcs"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, err)
		return
	}
	if c.hub == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscriber not found"})
		return
	}
	view := normalizeSSEView(body.View)
	switch view {
	case "rules", "proxies", "log", "settings", "hidden":
	default:
		writeErr(w, errors.New("неизвестная вкладка"))
		return
	}

	var prevLogGen uint64
	c.hub.mu.Lock()
	sub, ok := c.hub.subs[body.ID]
	if ok {
		details := view == "rules" && body.GlobalProcs
		if sub.view != view || sub.globalProcs != details {
			sub.globalReady = false
		}
		sub.globalProcs = details
		sub.view = view
		sub.unmatched = body.Unmatched
		prevLogGen = sub.logGen
	}
	c.hub.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscriber not found"})
		return
	}

	if view == "settings" {
		c.askAuto()
	}
	if view == "rules" && !c.isHidden() {
		if payload, ready := c.hub.buildAlivePayload(); ready {
			if raw, err := marshalSSEData(payload); err == nil {
				sub.send(sseFrame{
					event: "alive",
					id:    c.hub.nextSeq(),
					data:  raw,
				})
			}
		}
	}
	if view == "log" && c.logs != nil {
		c.hub.logSeqMu.Lock()
		evs, curGen, gap := c.logs.Since(prevLogGen)
		if curGen != prevLogGen {
			clearFlag := gap
			if prevLogGen == 0 && uint64(len(evs)) == curGen {
				clearFlag = false
			}
			c.hub.mu.Lock()
			sub.logGen = curGen
			c.hub.mu.Unlock()
			if raw, err := marshalSSEData(logPayload{
				Generation: curGen,
				Clear:      clearFlag,
				Append:     eventsToViews(evs),
			}); err == nil {
				sub.send(sseFrame{
					event: "log",
					id:    c.hub.nextSeq(),
					data:  raw,
				})
			}
		}
		c.hub.logSeqMu.Unlock()
	}
	if view == "log" && body.Unmatched {
		dp := c.hub.directSnapshotPayload()
		if raw, err := marshalSSEData(dp); err == nil {
			sub.send(sseFrame{
				event: "direct",
				id:    c.hub.nextSeq(),
				data:  raw,
			})
		}
	}
	c.hub.wakeVisibility()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func stopHubTimer(timer *time.Timer) {
	if timer == nil {
		return
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

func (h *eventHub) logLoop() {
	defer h.wg.Done()
	defer logging.Recover(h.ctrl.baseCtx(), "gui.sse-log")

	var lastDispatch time.Time
	var timer *time.Timer
	defer func() { stopHubTimer(timer) }()

	for {
		select {
		case <-h.done:
			return
		case <-h.logWake:
		}
		if !lastDispatch.IsZero() {
			if wait := defaultLogCoalesce - time.Since(lastDispatch); wait > 0 {
				if timer == nil {
					timer = time.NewTimer(wait)
				} else {
					stopHubTimer(timer)
					timer.Reset(wait)
				}
				select {
				case <-h.done:
					return
				case <-timer.C:
				}
				select {
				case <-h.logWake:
				default:
				}
			}
		}
		h.dispatchLogs()
		lastDispatch = time.Now()
	}
}

func (h *eventHub) dispatchLogs() {
	logs := h.ctrl.logs
	if logs == nil {
		return
	}
	if !h.hasSubscribers() {
		h.logSeqMu.Lock()
		h.lastLogGen = logs.Generation()
		h.logCleared.Store(false)
		h.logSeqMu.Unlock()
		return
	}
	h.logSeqMu.Lock()
	evs, curGen, gap := logs.Since(h.lastLogGen)
	prevGen := h.lastLogGen
	h.lastLogGen = curGen
	cleared := h.logCleared.Swap(false)
	h.logSeqMu.Unlock()

	if curGen == prevGen {
		return
	}
	clearFlag := gap || cleared
	if prevGen == 0 && !cleared && uint64(len(evs)) == curGen {
		clearFlag = false
	}
	h.broadcast("log", logPayload{
		Generation: curGen,
		Clear:      clearFlag,
		Append:     eventsToViews(evs),
	}, func(s *sseSub) bool {
		if s.view != "log" {
			return false
		}
		s.logGen = curGen
		return true
	})
}

func (h *eventHub) directLoop() {
	defer h.wg.Done()
	defer logging.Recover(h.ctrl.baseCtx(), "gui.sse-direct")

	var lastDispatch time.Time
	var timer *time.Timer
	defer func() { stopHubTimer(timer) }()

	for {
		select {
		case <-h.done:
			return
		case <-h.directWake:
		}
		if !lastDispatch.IsZero() {
			if wait := defaultLogCoalesce - time.Since(lastDispatch); wait > 0 {
				if timer == nil {
					timer = time.NewTimer(wait)
				} else {
					stopHubTimer(timer)
					timer.Reset(wait)
				}
				select {
				case <-h.done:
					return
				case <-timer.C:
				}
				select {
				case <-h.directWake:
				default:
				}
			}
		}
		h.dispatchDirect()
		lastDispatch = time.Now()
	}
}

func (h *eventHub) dispatchDirect() {
	if !h.hasDirectSubscriber() {
		return
	}
	h.directSeqMu.Lock()
	sess, running := h.runningSession()
	if !running {
		if h.lastDirectSess != nil {
			h.lastDirectSess = nil
			h.lastDirectGen = 0
		}
		h.directSeqMu.Unlock()
		return
	}
	if h.lastDirectSess != sess {
		h.lastDirectSess = sess
		h.lastDirectGen = 0
	}
	prevGen := h.lastDirectGen
	procs, evs, curGen, gap := sess.DirectSince(prevGen)
	h.lastDirectGen = curGen
	h.directSeqMu.Unlock()

	if curGen == prevGen {
		return
	}
	clearFlag := gap
	if prevGen == 0 && len(evs) > 0 && uint64(len(evs)) == curGen {
		clearFlag = false
	}
	h.broadcast("direct", directPayload{
		Generation: curGen,
		Clear:      clearFlag,
		Procs:      nonNilDirectProcs(procs),
		Append:     eventsToViews(evs),
	}, func(sub *sseSub) bool {
		return sub.view == "log" && sub.unmatched
	})
}

func (h *eventHub) stateLoop() {
	defer h.wg.Done()
	defer logging.Recover(h.ctrl.baseCtx(), "gui.sse-state")

	var lastDispatch time.Time
	var timer *time.Timer
	defer func() { stopHubTimer(timer) }()

	for {
		select {
		case <-h.done:
			return
		case <-h.stateWake:
		}
		if !lastDispatch.IsZero() {
			if wait := defaultStateCoalesce - time.Since(lastDispatch); wait > 0 {
				if timer == nil {
					timer = time.NewTimer(wait)
				} else {
					stopHubTimer(timer)
					timer.Reset(wait)
				}
				select {
				case <-h.done:
					return
				case <-timer.C:
				}
				select {
				case <-h.stateWake:
				default:
				}
			}
		}
		if h.hasSubscribers() {
			snap := h.ctrl.snapshotFor(gen(h.ctrl.logs), false)
			snap.Events = nil
			snap.EventsSame = true
			h.broadcast("state", snap, nil)
		}
		lastDispatch = time.Now()
	}
}

func (h *eventHub) aliveLoop() {
	defer h.wg.Done()
	defer logging.Recover(h.ctrl.baseCtx(), "gui.sse-alive")

	var timer *time.Timer
	defer func() { stopHubTimer(timer) }()

	var lastJSON []byte
	for {
		select {
		case <-h.done:
			return
		default:
		}
		if !h.hasRulesSubscriber() || h.ctrl.isHidden() {
			stopHubTimer(timer)
			lastJSON = nil
			select {
			case <-h.done:
				return
			case <-h.aliveWake:
				continue
			case <-h.aliveEval:
				continue
			}
		}

		h.ctrl.refreshAlive()
		h.ctrl.refreshHints()
		lastJSON = h.evalAliveAndBroadcast(lastJSON)

		every, _, _ := h.getIntervals()
		if timer == nil {
			timer = time.NewTimer(every)
		} else {
			stopHubTimer(timer)
			timer.Reset(every)
		}
		select {
		case <-h.done:
			return
		case <-h.aliveWake:
			continue
		case <-h.aliveEval:
			lastJSON = h.evalAliveAndBroadcast(lastJSON)
			continue
		case <-timer.C:
		}
	}
}

// aliveStructuralJSON encodes the non-counter structure of alivePayload so
// aliveLoop only broadcasts when process liveness, member list/hierarchy, or
// hints actually change — not on every 600 ms tick while rule_traffic owns
// live byte/flow counters.
func aliveStructuralJSON(p alivePayload) ([]byte, error) {
	stripped := alivePayload{
		Alive:     p.Alive,
		RuleHints: p.RuleHints,
	}
	if len(p.RuleMembers) > 0 {
		stripped.RuleMembers = make(map[string][]ruleMemberView, len(p.RuleMembers))
		for k, list := range p.RuleMembers {
			cp := make([]ruleMemberView, len(list))
			for i, m := range list {
				m.Flows = 0
				m.Up = 0
				m.Down = 0
				cp[i] = m
			}
			stripped.RuleMembers[k] = cp
		}
	}
	return marshalSSEData(stripped)
}

func (h *eventHub) evalAliveAndBroadcast(lastJSON []byte) []byte {
	payload, ready := h.buildAlivePayload()
	if !ready {
		return lastJSON
	}
	sig, err := aliveStructuralJSON(payload)
	if err != nil {
		return lastJSON
	}
	if bytes.Equal(sig, lastJSON) {
		return lastJSON
	}
	raw, err := marshalSSEData(payload)
	if err != nil {
		return lastJSON
	}
	h.broadcastRaw("alive", raw, func(sub *sseSub) bool {
		return sub.view == "rules"
	})
	return sig
}

func (h *eventHub) buildAlivePayload() (alivePayload, bool) {
	c := h.ctrl
	c.mu.Lock()
	if c.alive == nil {
		c.mu.Unlock()
		return alivePayload{}, false
	}
	cc := c.ensureCfgCacheLocked()
	alive := make(map[string]bool, len(c.alive))
	for k, v := range c.alive {
		alive[k] = v
	}
	liveMembers := c.liveMembers
	hintsSrc := c.hintsCache
	c.mu.Unlock()

	sess := c.activeSSESession()
	running := sess != nil && sess.Running()
	var stats map[string]engine.RuleStat
	var autoMatches []engine.AutoMatch
	if sess != nil {
		stats = sess.RuleStats()
		if running {
			autoMatches = sess.AutoMatches()
		}
	}
	members := buildRuleMembersCompiled(cc.ruleCompanions, stats, liveMembers, autoMatches)
	if members == nil {
		members = map[string][]ruleMemberView{}
	}
	hints := map[string]ruleHintView{}
	if running && len(hintsSrc) > 0 {
		hints = make(map[string]ruleHintView, len(hintsSrc))
		for k, v := range hintsSrc {
			hints[k] = v
		}
	}
	return alivePayload{
		Alive:       alive,
		RuleMembers: members,
		RuleHints:   hints,
	}, true
}

type procRateState struct {
	rateUp, rateDown int64
	upRate, downRate int64
	sentFlows        int64
	sentUp           int64
	sentDown         int64
	sentUpRate       int64
	sentDownRate     int64
}

type ruleRateState struct {
	rateUp, rateDown int64
	upRate, downRate int64
	sentFlows        int64
	sentUp           int64
	sentDown         int64
	sentUpRate       int64
	sentDownRate     int64
	sentErr          string
	procs            map[string]*procRateState
}

type ruleTrafficTracker struct {
	sess        sseSession
	hasBaseline bool
	rateAt      time.Time
	lastStamp   engine.TrafficStamp

	sentActive int64
	sentTCP    int
	sentUDP    int
	sentUp     int64
	sentDown   int64

	rules map[string]*ruleRateState
}

func (t *ruleTrafficTracker) reset(sess sseSession) {
	t.sess = sess
	t.hasBaseline = false
	t.rateAt = time.Time{}
	t.lastStamp = engine.TrafficStamp{}
	t.sentActive = 0
	t.sentTCP = 0
	t.sentUDP = 0
	t.sentUp = 0
	t.sentDown = 0
	t.rules = nil
}

func (t *ruleTrafficTracker) hasNonZeroRates() bool {
	for _, r := range t.rules {
		if r.upRate > 0 || r.downRate > 0 {
			return true
		}
		for _, p := range r.procs {
			if p.upRate > 0 || p.downRate > 0 {
				return true
			}
		}
	}
	return false
}

// sample matches rulestats.go's exact visible behavior over SSE push:
// cumulative bytes and flow counts update on every tick (default 500 ms, same
// as the 0.9.26 Apps tab poll), while upRate/downRate are recomputed once per
// rateEvery (1 s) via perSec(delta, dt) without smoothing or decay steps.
func (t *ruleTrafficTracker) sample(sess sseSession, now time.Time, tickEvery time.Duration) (ruleTrafficEvent, bool) {
	if t.sess != sess {
		t.reset(sess)
	}
	rateWindow := rateEvery
	if tickEvery > 0 && tickEvery < defaultTrafficEvery {
		rateWindow = 2 * tickEvery
	}

	stamp := sess.TrafficStamp()
	if t.hasBaseline && stamp == t.lastStamp {
		if !t.hasNonZeroRates() || now.Sub(t.rateAt) < rateWindow {
			return ruleTrafficEvent{}, false
		}
	}

	snap := sess.RuleTrafficSnapshot()
	if t.rules == nil {
		t.rules = map[string]*ruleRateState{}
	}

	dt := now.Sub(t.rateAt)
	recalcRates := t.rateAt.IsZero() || dt >= rateWindow
	havePrevRates := !t.rateAt.IsZero() && dt > 0 && dt <= 5*rateWindow

	var seenRules map[string]struct{}
	if recalcRates && len(t.rules) > 0 {
		seenRules = make(map[string]struct{}, len(snap.Rules))
	}

	var changedRules map[string]ruleTrafficDelta
	for _, r := range snap.Rules {
		if seenRules != nil {
			seenRules[r.Key] = struct{}{}
		}
		st := t.rules[r.Key]
		if st == nil {
			st = &ruleRateState{procs: map[string]*procRateState{}}
			t.rules[r.Key] = st
		}
		if recalcRates {
			if havePrevRates {
				st.upRate = perSec(r.Up-st.rateUp, dt)
				st.downRate = perSec(r.Down-st.rateDown, dt)
			} else {
				st.upRate = 0
				st.downRate = 0
			}
			st.rateUp = r.Up
			st.rateDown = r.Down
		}

		errStr := ""
		if r.Err != "" && now.Sub(r.ErrAt) < errShown {
			errStr = r.Err
		}

		var seenProcs map[string]struct{}
		if recalcRates && len(st.procs) > 0 {
			seenProcs = make(map[string]struct{}, len(r.Procs))
		}
		var changedProcs map[string]ruleProcTrafficDelta
		for _, p := range r.Procs {
			if p.Key == "" {
				continue
			}
			if seenProcs != nil {
				seenProcs[p.Key] = struct{}{}
			}
			ps := st.procs[p.Key]
			if ps == nil {
				ps = &procRateState{}
				st.procs[p.Key] = ps
			}
			if recalcRates {
				if havePrevRates {
					ps.upRate = perSec(p.Up-ps.rateUp, dt)
					ps.downRate = perSec(p.Down-ps.rateDown, dt)
				} else {
					ps.upRate = 0
					ps.downRate = 0
				}
				ps.rateUp = p.Up
				ps.rateDown = p.Down
			}

			if p.Flows != ps.sentFlows || p.Up != ps.sentUp || p.Down != ps.sentDown ||
				ps.upRate != ps.sentUpRate || ps.downRate != ps.sentDownRate {
				if changedProcs == nil {
					changedProcs = map[string]ruleProcTrafficDelta{}
				}
				changedProcs[p.Key] = ruleProcTrafficDelta{
					Flows:    p.Flows,
					Up:       p.Up,
					Down:     p.Down,
					UpRate:   ps.upRate,
					DownRate: ps.downRate,
				}
				ps.sentFlows = p.Flows
				ps.sentUp = p.Up
				ps.sentDown = p.Down
				ps.sentUpRate = ps.upRate
				ps.sentDownRate = ps.downRate
			}
		}
		if seenProcs != nil {
			for k, ps := range st.procs {
				if _, ok := seenProcs[k]; !ok {
					ps.upRate = 0
					ps.downRate = 0
				}
			}
		}

		if r.Flows != st.sentFlows || r.Up != st.sentUp || r.Down != st.sentDown ||
			st.upRate != st.sentUpRate || st.downRate != st.sentDownRate ||
			errStr != st.sentErr || len(changedProcs) > 0 {
			if changedRules == nil {
				changedRules = map[string]ruleTrafficDelta{}
			}
			changedRules[r.Key] = ruleTrafficDelta{
				Flows:    r.Flows,
				Up:       r.Up,
				Down:     r.Down,
				UpRate:   st.upRate,
				DownRate: st.downRate,
				Error:    errStr,
				Procs:    changedProcs,
			}
			st.sentFlows = r.Flows
			st.sentUp = r.Up
			st.sentDown = r.Down
			st.sentUpRate = st.upRate
			st.sentDownRate = st.downRate
			st.sentErr = errStr
		}
	}
	if seenRules != nil {
		for k, st := range t.rules {
			if _, ok := seenRules[k]; !ok {
				st.upRate = 0
				st.downRate = 0
				for _, ps := range st.procs {
					ps.upRate = 0
					ps.downRate = 0
				}
			}
		}
	}

	if recalcRates {
		t.rateAt = now
	}
	t.hasBaseline = true
	t.lastStamp = stamp

	globalsChanged := snap.Active != t.sentActive ||
		snap.TCPFlows != t.sentTCP ||
		snap.UDPFlows != t.sentUDP ||
		snap.BytesUp != t.sentUp ||
		snap.BytesDown != t.sentDown

	if len(changedRules) == 0 && !globalsChanged {
		return ruleTrafficEvent{}, false
	}
	if changedRules == nil {
		changedRules = map[string]ruleTrafficDelta{}
	}
	t.sentActive = snap.Active
	t.sentTCP = snap.TCPFlows
	t.sentUDP = snap.UDPFlows
	t.sentUp = snap.BytesUp
	t.sentDown = snap.BytesDown

	return ruleTrafficEvent{
		TS:        now.UnixMilli(),
		Active:    snap.Active,
		TCPFlows:  snap.TCPFlows,
		UDPFlows:  snap.UDPFlows,
		BytesUp:   snap.BytesUp,
		BytesDown: snap.BytesDown,
		Rules:     changedRules,
	}, true
}

func (h *eventHub) trafficLoop() {
	defer h.wg.Done()
	defer logging.Recover(h.ctrl.baseCtx(), "gui.sse-traffic")

	var timer *time.Timer
	defer func() { stopHubTimer(timer) }()

	var ruleTracker ruleTrafficTracker
	var global globalTracker
	var lastRulesAt time.Time
	var lastNonRulesJSON []byte
	var lastNonRulesAt time.Time
	var lastHealthAt time.Time
	var lastSysDNS engine.SystemDNSHealth
	var haveSysDNS bool
	var lastRulesRUJSON []byte

	for {
		select {
		case <-h.done:
			return
		default:
		}
		_, rulesEvery, nonRulesEvery := h.getIntervals()

		hasRulesSub := h.hasRulesSubscriber()
		hasNonRulesSub := h.hasNonRulesSubscriber()
		if !hasRulesSub {
			global = globalTracker{}
		}
		if !hasRulesSub && !hasNonRulesSub {
			stopHubTimer(timer)
			select {
			case <-h.done:
				return
			case <-h.trafficWake:
				continue
			}
		}

		sess, running := h.runningSession()
		hidden := h.ctrl.isHidden()
		hasRules := !hidden && running && hasRulesSub
		hasNonRules := !hidden && running && hasNonRulesSub

		if !hasRules && !hasNonRules {
			stopHubTimer(timer)
			if !running {
				ruleTracker.reset(nil)
				global = globalTracker{}
				lastRulesAt = time.Time{}
				lastNonRulesJSON = nil
				lastNonRulesAt = time.Time{}
				lastHealthAt = time.Time{}
				haveSysDNS = false
				lastRulesRUJSON = nil
			}
			select {
			case <-h.done:
				return
			case <-h.trafficWake:
				continue
			}
		}

		now := time.Now()
		if hasRules && (lastRulesAt.IsZero() || now.Sub(lastRulesAt) >= rulesEvery) {
			lastRulesAt = now
			ev, changed := ruleTracker.sample(sess, now, rulesEvery)
			h.sendRuleTraffic(&global, sess, now, ev, changed)
		}
		if hasNonRules && (lastNonRulesAt.IsZero() || now.Sub(lastNonRulesAt) >= nonRulesEvery) {
			lastNonRulesAt = now
			lastNonRulesJSON = h.sampleNonRulesAndBroadcast(sess, lastNonRulesJSON)
		}
		if lastHealthAt.IsZero() || now.Sub(lastHealthAt) >= nonRulesEvery {
			lastHealthAt = now
			sysDNS := sess.SystemDNSHealth()
			if !haveSysDNS {
				lastSysDNS, haveSysDNS = sysDNS, true
			} else if sysDNS != lastSysDNS {
				lastSysDNS = sysDNS
				h.ctrl.notifyState()
			}
			if hasRules {
				h.ctrl.mu.Lock()
				ruFallback := h.ctrl.ruFallback.snapshot()
				h.ctrl.mu.Unlock()
				ruStats := mergeRUStats(sess.RUStats(), ruFallback)
				if ruRaw, err := marshalSSEData(ruStats); err == nil {
					if lastRulesRUJSON == nil {
						lastRulesRUJSON = ruRaw
					} else if !bytes.Equal(ruRaw, lastRulesRUJSON) {
						lastRulesRUJSON = ruRaw
						stamp := sess.TrafficStamp()
						h.broadcast("traffic", trafficEvent{
							Active:    stamp.Active,
							TCPFlows:  stamp.TCPFlows,
							UDPFlows:  stamp.UDPFlows,
							BytesUp:   stamp.BytesUp,
							BytesDown: stamp.BytesDown,
							RUStats:   ruStats,
						}, func(sub *sseSub) bool {
							return sub.view == "rules"
						})
					}
				}
			}
		}

		interval := nonRulesEvery
		if hasRules && !hasNonRules {
			interval = rulesEvery
		} else if hasRules && rulesEvery < interval {
			interval = rulesEvery
		}
		if timer == nil {
			timer = time.NewTimer(interval)
		} else {
			stopHubTimer(timer)
			timer.Reset(interval)
		}
		select {
		case <-h.done:
			return
		case <-h.trafficWake:
			continue
		case <-timer.C:
		}
	}
}

func (h *eventHub) sampleNonRulesAndBroadcast(sess sseSession, lastJSON []byte) []byte {
	stamp := sess.TrafficStamp()
	h.ctrl.mu.Lock()
	ruFallback := h.ctrl.ruFallback.snapshot()
	h.ctrl.mu.Unlock()
	ruStats := mergeRUStats(sess.RUStats(), ruFallback)
	ev := trafficEvent{
		Active:    stamp.Active,
		TCPFlows:  stamp.TCPFlows,
		UDPFlows:  stamp.UDPFlows,
		BytesUp:   stamp.BytesUp,
		BytesDown: stamp.BytesDown,
		RUStats:   ruStats,
	}
	raw, err := marshalSSEData(ev)
	if err != nil {
		return lastJSON
	}
	if bytes.Equal(raw, lastJSON) {
		return lastJSON
	}
	h.broadcastRaw("traffic", raw, func(sub *sseSub) bool {
		return sub.view != "rules" && sub.view != "hidden"
	})
	return raw
}
