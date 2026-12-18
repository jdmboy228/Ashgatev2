package engine

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/rules"
)

type ruleStatEntry struct {
	key  string
	stat *ruleStat
}

type subProcEntry struct {
	key string
	sub *subProcStat
}

type subProcMeta struct {
	name string
	path string
	kind string
}

type ruleErrState struct {
	msg string
	at  time.Time
}

// ruleStat counts the traffic of one rule, including child processes that
// inherited it. The window shows it on the rule's row.
type ruleStat struct {
	// Nonzero only for the current global route. Its process map is owned by Engine.mu.
	generation uint64
	flows      atomic.Int64
	up, down   atomic.Int64
	errGen     *atomic.Uint64
	errPtr     atomic.Pointer[ruleErrState]
	procsList  atomic.Pointer[[]subProcEntry]
	mu         sync.Mutex
	err        string
	errAt      time.Time
	// App rules retain up to maxSubProcs entries under mu. The global
	// route retains only active instances, under Engine.mu.
	procs      map[string]*subProcStat
	apps       map[string]int
	systemApps int
}

// maxSubProcs caps the per-process breakdown of one rule. A rule that
// catches a folder of unrelated programs must not keep growing its stats.
const maxSubProcs = 64

// subProcStat is one process's share of a rule's traffic.
type subProcStat struct {
	instance string
	app      string
	system   bool
	pid      uint32
	name     string
	path     string
	kind     string
	meta     atomic.Pointer[subProcMeta]
	flows    atomic.Int64
	up, down atomic.Int64
	lastSeen atomic.Int64
}

// upCounter and downCounter are the atomic counters of a sub-process; nil
// is allowed so callers need not check.
func (s *subProcStat) upCounter() *atomic.Int64 {
	if s == nil {
		return nil
	}
	return &s.up
}

func (s *subProcStat) downCounter() *atomic.Int64 {
	if s == nil {
		return nil
	}
	return &s.down
}

func (s *subProcStat) seenCounter() *atomic.Int64 {
	if s == nil {
		return nil
	}
	return &s.lastSeen
}

// kindRank orders match kinds: a rule's own process and its companions are
// more specific than a child or a folder match, and an inferred match is the
// weakest of all.
func kindRank(kind string) int {
	switch kind {
	case rules.MatchExact, rules.MatchCompanion:
		return 3
	case rules.MatchChild, rules.MatchFolder:
		return 2
	case rules.MatchAuto:
		return 1
	}
	return 0
}

// procFor returns the counters of proc under this rule, creating them when
// there is room. The kind of an existing entry is upgraded when the new
// match is more specific (exact/companion over child/folder).
func (s *ruleStat) procFor(proc rules.Process, kind string) *subProcStat {
	if s == nil {
		return nil
	}
	key := rules.NormalizePath(proc.Path)
	if key == "" {
		key = rules.NormalizeName(proc.Name)
	}
	if key == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.procs == nil {
		s.procs = map[string]*subProcStat{}
	}
	sub := s.procs[key]
	if sub == nil {
		if len(s.procs) >= maxSubProcs {
			oldKey := ""
			var oldest int64
			for k, p := range s.procs {
				if p.flows.Load() != 0 {
					continue
				}
				ls := p.lastSeen.Load()
				if oldKey == "" || ls < oldest {
					oldest, oldKey = ls, k
				}
			}
			if oldKey == "" {
				return nil
			}
			delete(s.procs, oldKey)
		}
		name := display(proc)
		sub = &subProcStat{name: name, path: proc.Path, kind: kind}
		sub.meta.Store(&subProcMeta{name: name, path: proc.Path, kind: kind})
		s.procs[key] = sub
		list := make([]subProcEntry, 0, len(s.procs))
		for k, p := range s.procs {
			list = append(list, subProcEntry{key: k, sub: p})
		}
		s.procsList.Store(&list)
	} else {
		changed := false
		if name := display(proc); name != "" && name != sub.name {
			sub.name = name
			changed = true
		}
		if proc.Path != "" && proc.Path != sub.path {
			sub.path = proc.Path
			changed = true
		}
		if kind != "" && kindRank(kind) > kindRank(sub.kind) {
			sub.kind = kind
			changed = true
		}
		if changed {
			sub.meta.Store(&subProcMeta{name: sub.name, path: sub.path, kind: sub.kind})
		}
	}
	sub.lastSeen.Store(time.Now().UnixMilli())
	return sub
}

func (s *ruleStat) fail(msg string, at time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.err, s.errAt = msg, at
	s.errPtr.Store(&ruleErrState{msg: msg, at: at})
	s.mu.Unlock()
	if s.errGen != nil {
		s.errGen.Add(1)
	}
}

// RuleProcStat is a snapshot of one process's traffic under a rule.
type RuleProcStat struct {
	Name     string `json:"name"`
	Path     string `json:"path,omitempty"`
	Kind     string `json:"kind"` // exact, companion, child, folder
	Flows    int64  `json:"flows"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
	LastSeen int64  `json:"lastSeen"` // Unix ms
}

// RuleStat is a copy of one rule's counters.
type RuleStat struct {
	Flows int64
	Up    int64
	Down  int64
	Err   string
	ErrAt time.Time
	// Procs splits the counters by process, most traffic first.
	Procs []RuleProcStat
}

// TrafficStamp is a compact, lock-free summary of engine counters and error
// state used to detect whether any counter changed since the last sample.
type TrafficStamp struct {
	BytesUp   int64
	BytesDown int64
	Active    int64
	TCPFlows  int
	UDPFlows  int
	ErrGen    uint64
	StatsLen  int
}

// RuleProcTrafficEntry is a lock-free snapshot of one sub-process's traffic
// counters under a rule.
type RuleProcTrafficEntry struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Path     string `json:"path,omitempty"`
	Kind     string `json:"kind"`
	Flows    int64  `json:"flows"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
	LastSeen int64  `json:"lastSeen"` // Unix ms
}

// RuleTrafficEntry is a lock-free snapshot of one rule's counters and errors.
type RuleTrafficEntry struct {
	Key   string                 `json:"key"`
	Flows int64                  `json:"flows"`
	Up    int64                  `json:"up"`
	Down  int64                  `json:"down"`
	Err   string                 `json:"err,omitempty"`
	ErrAt time.Time              `json:"errAt,omitempty"`
	Procs []RuleProcTrafficEntry `json:"procs,omitempty"`
}

// RuleTrafficSnap is a lock-free snapshot of engine-wide and per-rule traffic
// counters.
type RuleTrafficSnap struct {
	BytesUp   int64              `json:"bytesUp"`
	BytesDown int64              `json:"bytesDown"`
	Active    int64              `json:"active"`
	TCPFlows  int                `json:"tcpFlows"`
	UDPFlows  int                `json:"udpFlows"`
	Rules     []RuleTrafficEntry `json:"rules,omitempty"`
}

// RuleKey identifies a rule for statistics: its process field, lower-case.
// It stays the same when rules are reordered.
func RuleKey(process string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(process), `"`))
}

// statFor returns the counters for key. Callers hold e.mu.
func (e *Engine) statFor(key string) *ruleStat {
	if key == "" {
		return nil
	}
	s := e.stats[key]
	if s == nil {
		s = &ruleStat{errGen: &e.ruleErrGen}
		e.stats[key] = s
		var next []ruleStatEntry
		if cur := e.statList.Load(); cur != nil {
			next = make([]ruleStatEntry, len(*cur)+1)
			copy(next, *cur)
			next[len(*cur)] = ruleStatEntry{key: key, stat: s}
		} else {
			next = []ruleStatEntry{{key: key, stat: s}}
		}
		e.statList.Store(&next)
	}
	return s
}

func lessProcTraffic(flowsA, upA, downA int64, nameA string, flowsB, upB, downB int64, nameB string) bool {
	if flowsA != flowsB {
		return flowsA > flowsB
	}
	if ta, tb := upA+downA, upB+downB; ta != tb {
		return ta > tb
	}
	return nameA < nameB
}

// TrafficStamp returns a lock-free stamp of the engine's counters using only
// atomic loads (zero locks, zero allocations).
func (e *Engine) TrafficStamp() TrafficStamp {
	if e == nil {
		return TrafficStamp{}
	}
	statsLen := 0
	if sl := e.statList.Load(); sl != nil {
		statsLen = len(*sl)
	}
	return TrafficStamp{
		BytesUp:   e.bytesUp.Load(),
		BytesDown: e.bytesDown.Load(),
		Active:    e.active.Load(),
		TCPFlows:  int(e.tcpFlows.Load()),
		UDPFlows:  int(e.udpFlows.Load()),
		ErrGen:    e.ruleErrGen.Load(),
		StatsLen:  statsLen,
	}
}

// RuleTrafficSnapshot returns a lock-free snapshot of global and per-rule
// traffic counters without acquiring Engine or ruleStat mutexes.
func (e *Engine) RuleTrafficSnapshot() RuleTrafficSnap {
	if e == nil {
		return RuleTrafficSnap{}
	}
	snap := RuleTrafficSnap{
		BytesUp:   e.bytesUp.Load(),
		BytesDown: e.bytesDown.Load(),
		Active:    e.active.Load(),
		TCPFlows:  int(e.tcpFlows.Load()),
		UDPFlows:  int(e.udpFlows.Load()),
	}
	sl := e.statList.Load()
	if sl == nil || len(*sl) == 0 {
		return snap
	}
	entries := *sl
	snap.Rules = make([]RuleTrafficEntry, 0, len(entries))
	for _, re := range entries {
		s := re.stat
		if s == nil {
			continue
		}
		entry := RuleTrafficEntry{
			Key:   re.key,
			Flows: s.flows.Load(),
			Up:    s.up.Load(),
			Down:  s.down.Load(),
		}
		if errState := s.errPtr.Load(); errState != nil {
			entry.Err = errState.msg
			entry.ErrAt = errState.at
		}
		if pl := s.procsList.Load(); pl != nil && len(*pl) > 0 {
			procs := *pl
			entry.Procs = make([]RuleProcTrafficEntry, 0, len(procs))
			for _, pe := range procs {
				if pe.sub == nil {
					continue
				}
				var name, path, kind string
				if m := pe.sub.meta.Load(); m != nil {
					name, path, kind = m.name, m.path, m.kind
				}
				entry.Procs = append(entry.Procs, RuleProcTrafficEntry{
					Key:      pe.key,
					Name:     name,
					Path:     path,
					Kind:     kind,
					Flows:    pe.sub.flows.Load(),
					Up:       pe.sub.up.Load(),
					Down:     pe.sub.down.Load(),
					LastSeen: pe.sub.lastSeen.Load(),
				})
			}
			if len(entry.Procs) > 1 {
				sort.Slice(entry.Procs, func(i, j int) bool {
					a, b := entry.Procs[i], entry.Procs[j]
					return lessProcTraffic(a.Flows, a.Up, a.Down, a.Name, b.Flows, b.Up, b.Down, b.Name)
				})
			}
		}
		snap.Rules = append(snap.Rules, entry)
	}
	return snap
}

// RuleStats returns every rule's counters since the engine started.
func (e *Engine) RuleStats() map[string]RuleStat {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]RuleStat, len(e.stats))
	for k, s := range e.stats {
		s.mu.Lock()
		st := RuleStat{Flows: s.flows.Load(), Up: s.up.Load(), Down: s.down.Load(), Err: s.err, ErrAt: s.errAt}
		if len(s.procs) > 0 {
			st.Procs = make([]RuleProcStat, 0, len(s.procs))
			for _, p := range s.procs {
				st.Procs = append(st.Procs, RuleProcStat{
					Name:     p.name,
					Path:     p.path,
					Kind:     p.kind,
					Flows:    p.flows.Load(),
					Up:       p.up.Load(),
					Down:     p.down.Load(),
					LastSeen: p.lastSeen.Load(),
				})
			}
			sort.Slice(st.Procs, func(i, j int) bool {
				a, b := st.Procs[i], st.Procs[j]
				return lessProcTraffic(a.Flows, a.Up, a.Down, a.Name, b.Flows, b.Up, b.Down, b.Name)
			})
		}
		out[k] = st
		s.mu.Unlock()
	}
	return out
}

var globalGeneration atomic.Uint64

// flowStats runs after exemptions and drops. Only the fallback route and
// global DNS lack an application stat, even when both use the same proxy.
// Creation and last-flow removal are serialized by Engine.mu.
func (s *snapshot) flowStats(stat *ruleStat, proc rules.Process, kind string) (*ruleStat, *subProcStat) {
	if stat != nil {
		return stat, stat.procFor(proc, kind)
	}
	stat = s.globalStat
	if stat == nil || proc.PID == 0 {
		return stat, nil
	}
	key := strconv.FormatUint(uint64(proc.PID), 10) + ":" + strconv.FormatInt(proc.Started, 10)
	sub := stat.procs[key]
	if sub == nil {
		sub = &subProcStat{instance: key, pid: proc.PID, name: display(proc), path: proc.Path}
		// Maintain the collapsed card's counts without copying process details.
		sub.app = rules.NormalizePath(proc.Path)
		if sub.app == "" {
			sub.app = rules.Base(sub.name)
		}
		sub.system = rules.IsSystemPath(sub.app) || rules.IsShellOrSystem(rules.Process{Name: sub.app}) || rules.Base(sub.app) == "msmpeng.exe"
		if stat.apps == nil {
			stat.apps = make(map[string]int)
		}
		if stat.apps[sub.app] == 0 && sub.system {
			stat.systemApps++
		}
		stat.apps[sub.app]++
		stat.procs[key] = sub
	}
	return stat, sub
}

func (s *ruleStat) releaseProc(p *subProcStat) {
	if p.flows.Add(-1) == 0 && p.instance != "" {
		delete(s.procs, p.instance)
		s.apps[p.app]--
		if s.apps[p.app] == 0 {
			delete(s.apps, p.app)
			if p.system {
				s.systemApps--
			}
		}
	}
}

type GlobalProcess struct {
	Key, Name, Path string
	App             string
	System          bool
	PID             uint32
	Flows, Up, Down int64
}

// GlobalTraffic contains counters for a single activation of the fallback route.
type GlobalTraffic struct {
	Proxy            string
	Generation       uint64
	Flows, Up, Down  int64
	Count            int
	Apps, SystemApps int
	Procs            []GlobalProcess
}

// GlobalTraffic copies active instances into caller-owned scratch space.
// Collapsed views only read aggregate counters and the map length.
func (e *Engine) GlobalTraffic(details bool, buf []GlobalProcess) GlobalTraffic {
	if snap := e.snap.Load(); snap == nil || snap.globalStat == nil {
		return GlobalTraffic{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	snap := e.snap.Load()
	if snap == nil || snap.globalStat == nil || e.logClosed.Load() {
		return GlobalTraffic{}
	}
	s := snap.globalStat
	out := GlobalTraffic{Proxy: snap.global, Generation: s.generation, Flows: s.flows.Load(), Up: s.up.Load(), Down: s.down.Load(), Count: len(s.procs), Apps: len(s.apps), SystemApps: s.systemApps}
	if details {
		if cap(buf) < out.Count {
			buf = make([]GlobalProcess, 0, out.Count)
		}
		out.Procs = buf[:0]
		for key, p := range s.procs {
			out.Procs = append(out.Procs, GlobalProcess{Key: key, App: p.app, System: p.system, Name: p.name, Path: p.path, PID: p.pid, Flows: p.flows.Load(), Up: p.up.Load(), Down: p.down.Load()})
		}
	}
	return out
}
