package gui

import (
	"time"

	"ashgate/internal/engine"
)

type globalProcessDelta struct {
	ruleProcTrafficDelta
	App    string `json:"app"`
	System bool   `json:"system,omitempty"`
	Name   string `json:"name"`
	Path   string `json:"path"`
	PID    uint32 `json:"pid"`
}

type globalDelta struct {
	ruleProcTrafficDelta
	Proxy      string                        `json:"proxy"`
	Apps       int                           `json:"apps"`
	SystemApps int                           `json:"systemApps"`
	Count      int                           `json:"count"`
	Full       bool                          `json:"full,omitempty"`
	Procs      map[string]globalProcessDelta `json:"procs,omitempty"`
	Removed    []string                      `json:"removed,omitempty"`
}

// Only the traffic loop owns the rate baseline and scratch space.
type globalTracker struct {
	generation              uint64
	at                      time.Time
	totals                  ruleProcTrafficDelta
	count, apps, systemApps int
	buf                     []engine.GlobalProcess
	procs, spare            map[string]globalProcessDelta
}

func trafficRates(prev ruleProcTrafficDelta, flows, up, down int64, dt time.Duration) ruleProcTrafficDelta {
	v := ruleProcTrafficDelta{Flows: flows, Up: up, Down: down}
	if dt > 0 && dt <= 5*rateEvery {
		v.UpRate = perSec(up-prev.Up, dt)
		v.DownRate = perSec(down-prev.Down, dt)
	}
	return v
}

func (t *globalTracker) sample(s engine.GlobalTraffic, now time.Time, details, full bool) (globalDelta, bool) {
	if s.Generation == 0 {
		*t = globalTracker{}
		return globalDelta{}, false
	}
	reset := s.Generation != t.generation
	if reset {
		*t = globalTracker{generation: s.Generation}
	}
	dt := now.Sub(t.at)
	totals := trafficRates(t.totals, s.Flows, s.Up, s.Down, dt)
	changed := reset || t.totals != totals || s.Count != t.count || s.Apps != t.apps || s.SystemApps != t.systemApps || full
	t.at, t.totals, t.count = now, totals, s.Count
	t.apps, t.systemApps = s.Apps, s.SystemApps
	d := globalDelta{Apps: s.Apps, SystemApps: s.SystemApps, ruleProcTrafficDelta: totals, Proxy: s.Proxy, Count: s.Count}
	if !details {
		t.procs = nil
		t.spare = nil
		t.buf = nil
		return d, changed
	}
	d.Full = full || reset || t.procs == nil
	if t.procs == nil {
		t.procs = make(map[string]globalProcessDelta, len(s.Procs))
	}
	// Reuse two maps by deleting visited instances from the previous sample.
	next := t.spare
	if next == nil {
		next = make(map[string]globalProcessDelta, len(s.Procs))
	}
	for _, p := range s.Procs {
		prev, ok := t.procs[p.Key]
		delete(t.procs, p.Key)
		interval := dt
		if !ok {
			interval = 0
		}
		cur := globalProcessDelta{ruleProcTrafficDelta: trafficRates(prev.ruleProcTrafficDelta, p.Flows, p.Up, p.Down, interval), App: p.App, System: p.System, Name: p.Name, Path: p.Path, PID: p.PID}
		next[p.Key] = cur
		if !d.Full && cur != prev {
			if d.Procs == nil {
				d.Procs = make(map[string]globalProcessDelta)
			}
			d.Procs[p.Key] = cur
		}
	}
	if d.Full {
		d.Procs = next
	} else {
		for key := range t.procs {
			d.Removed = append(d.Removed, key)
		}
	}
	clear(t.procs)
	t.spare, t.procs = t.procs, next
	clear(s.Procs)
	t.buf = s.Procs[:0]
	return d, changed
}

// Build the breakdown once, regardless of subscriber count. Never send
// process metadata to collapsed cards, including during a view change.
func (h *eventHub) sendRuleTraffic(t *globalTracker, sess sseSession, now time.Time, ev ruleTrafficEvent, changed bool) {
	var details, full, collapsed, initialSummary bool
	h.mu.Lock()
	for _, sub := range h.subs {
		if sub.view != "rules" {
			continue
		}
		if sub.globalProcs {
			details = true
		} else {
			collapsed = true
		}
		full = full || (sub.globalProcs && !sub.globalReady)
		initialSummary = initialSummary || (!sub.globalProcs && !sub.globalReady)
		sub.globalReady = true
	}
	h.mu.Unlock()
	d, summaryChanged := t.sample(sess.GlobalTraffic(details, t.buf), now, details, full)
	if d.Proxy == "" {
		if changed {
			h.broadcast("rule_traffic", ev, func(s *sseSub) bool { return s.view == "rules" })
		}
		return
	}
	sendSummary := collapsed && (changed || summaryChanged || initialSummary)
	sendDetails := details && (changed || summaryChanged || d.Full || len(d.Procs) > 0 || len(d.Removed) > 0)
	if !sendSummary && !sendDetails {
		return
	}
	if !changed {
		stamp := sess.TrafficStamp()
		ev = ruleTrafficEvent{TS: now.UnixMilli(), Active: stamp.Active, TCPFlows: stamp.TCPFlows, UDPFlows: stamp.UDPFlows, BytesUp: stamp.BytesUp, BytesDown: stamp.BytesDown}
	}
	ev.Global = &d
	if sendDetails {
		h.broadcast("rule_traffic", ev, func(s *sseSub) bool { return s.view == "rules" && s.globalProcs && s.globalReady })
	}
	if sendSummary {
		d.Full, d.Procs, d.Removed = false, nil, nil
		h.broadcast("rule_traffic", ev, func(s *sseSub) bool { return s.view == "rules" && !s.globalProcs && s.globalReady })
	}
}
