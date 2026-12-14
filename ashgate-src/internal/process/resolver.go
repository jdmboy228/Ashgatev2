package process

import (
	"context"
	"sync"
	"time"

	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rules"
)

const (
	closeGrace = 15 * time.Second
	helperGap  = 50 * time.Millisecond
	// pruneEvery bounds how often Observe drops expired entries. Without it
	// every socket the machine ever closed would stay in memory.
	pruneEvery = 30 * time.Second
	// maxImages caps the PID cache when the platform cannot tell whether a
	// process has exited.
	maxImages = 4096
	// maxParents bounds the ancestor chain.
	maxParents = 8
	// maxMisses bounds missAt; a full map is cleared.
	maxMisses = 4096
	// missKeep is how long a miss is remembered. Held packets are decided
	// within 50 ms; older entries are of packets decided elsewhere.
	missKeep = 10 * time.Second
	// systemPID is the kernel ("System"). It has no image to read, and its
	// sockets (SMB, NetBIOS) belong to no program a rule can name.
	systemPID = 4
	// recentClose is how long after its close a UDP socket still owns a
	// NewDatagram packet. A program that sends one datagram and closes
	// (syslog, STUN, NTP, a QUIC close) has its socket event closed before
	// the capture loop decides the packet. Another program taking that
	// random port within this time, before its own event arrives, is far
	// less likely than the packet being the closing program's.
	recentClose = 2 * time.Second
)

// Start says how a closed socket counts for the packet being looked up.
type Start uint8

const (
	// Continuing: the packet belongs to a flow that may be over (the last
	// packets of a connection). A closed socket keeps its owner for
	// closeGrace.
	Continuing Start = iota
	// NewFlow: the packet starts a flow (a TCP SYN, a DNS query). A closed
	// socket never counts: its port may be another program's by now.
	NewFlow
	// NewDatagram: the packet is a UDP datagram that may be a program's
	// first and last. A closed socket counts for recentClose.
	NewDatagram
)

type exactKey struct {
	proto uint8
	addr  packet.Addr
}

type wildKey struct {
	proto uint8
	ver   uint8
	port  uint16
}

type entry struct {
	proc  rules.Process
	until time.Time
	// closed is when the socket closed; zero while it is open.
	closed time.Time
}

// Resolver remembers SOCKET/FLOW events and falls back to the IP Helper tables.
// A socket event wins over the helper table so a stale table cannot replace it.
type Resolver struct {
	mu         sync.Mutex
	exact      map[exactKey]entry
	exactPorts map[wildKey]map[exactKey]struct{}
	wild       map[wildKey]entry
	helper     map[exactKey]uint32
	helperWild map[wildKey]uint32
	images     map[uint32]rules.Process
	// helperAt is when the tables in helper were read (the read's start);
	// triedAt is when the last read started, failed ones included. loading
	// is closed when the read in progress ends; nil when none runs.
	helperAt time.Time
	triedAt  time.Time
	loading  chan struct{}
	// missAt is when a lookup of a socket first came back empty. Its packet
	// is held from then, so only tables read after it can list its socket.
	missAt     map[exactKey]time.Time
	pruneAt    time.Time
	now        func() time.Time
	image      func(pid uint32) rules.Process
	loadHelper func() ([]Endpoint, error)
	// present reports that a process with pid runs, even one whose image
	// cannot be read (a protected process). Nil means it does.
	present func(pid uint32) bool
	// exited reports that pid no longer names the process cached for it.
	// Windows reuses PIDs, so a cached name must be checked before reuse.
	// Nil means the platform cannot tell; the cache is then only size-capped.
	exited func(pid uint32, started int64) bool
	// release frees platform resources, such as held process handles.
	release func()
}

// Close releases process handles held for the PID cache.
func (r *Resolver) Close() {
	if r != nil && r.release != nil {
		r.release()
	}
}

// New returns an empty resolver. On Windows it also queries IP Helper.
func New() *Resolver {
	r := &Resolver{
		exact:      map[exactKey]entry{},
		exactPorts: map[wildKey]map[exactKey]struct{}{},
		wild:       map[wildKey]entry{},
		helper:     map[exactKey]uint32{},
		helperWild: map[wildKey]uint32{},
		images:     map[uint32]rules.Process{},
		missAt:     map[exactKey]time.Time{},
		now:        time.Now,
		image: func(pid uint32) rules.Process {
			return rules.Process{PID: pid}
		},
	}
	configure(r)
	return r
}

// Observe records a LayerSocket event (BIND, CONNECT, ACCEPT, CLOSE).
// closing keeps the entry for closeGrace.
func (r *Resolver) Observe(proto uint8, local packet.Addr, pid uint32, closing bool) {
	r.observe(proto, local, pid, closing, false)
}

// ObserveFlow records a LayerFlow event (ESTABLISHED, DELETED).
// Unlike LayerSocket events, a delayed ESTABLISHED event never overwrites
// another process's open socket or resurrects a socket LayerSocket already closed.
func (r *Resolver) ObserveFlow(proto uint8, local packet.Addr, pid uint32, closing bool) {
	r.observe(proto, local, pid, closing, true)
}

func (r *Resolver) observe(proto uint8, local packet.Addr, pid uint32, closing, fromFlow bool) {
	if r == nil || pid == 0 || local.Port == 0 || (proto != packet.ProtoTCP && proto != packet.ProtoUDP) {
		return
	}
	now := r.now()
	proc := r.resolve(pid)
	e := entry{proc: proc}
	if closing {
		e.closed = now
		e.until = now.Add(closeGrace)
	}
	r.mu.Lock()
	wk := wildKey{proto, local.Len, local.Port}
	if unspecified(local) {
		if closing {
			// Do not clobber a newer open wildcard socket of another process.
			if cur, ok := r.wild[wk]; !ok || !cur.until.IsZero() || cur.proc.PID == pid {
				r.wild[wk] = e
			}
			// Retire exact entries created by LayerFlow ESTABLISHED for this closing
			// wildcard socket so they cannot stay open forever and shadow reuse.
			// A dual-stack [::]:port socket also carries IPv4 flows.
			for ek := range r.exactPorts[wk] {
				cur := r.exact[ek]
				if cur.proc.PID == pid || !alive(cur, now) {
					r.delExactLocked(ek)
				}
			}
			if local.Len == 16 {
				wk4 := wildKey{proto, 4, local.Port}
				for ek := range r.exactPorts[wk4] {
					cur := r.exact[ek]
					if cur.proc.PID == pid || !alive(cur, now) {
						r.delExactLocked(ek)
					}
				}
			}
		} else {
			// A new wildcard socket on (proto, ver, port) invalidates stale exact entries
			// on that port and family (e.g. from a previous owner whose CLOSE was missed or late).
			for ek := range r.exactPorts[wk] {
				r.delExactLocked(ek)
			}
			if local.Len == 16 {
				wk4 := wildKey{proto, 4, local.Port}
				if w4, ok := r.wild[wk4]; !ok || !w4.until.IsZero() {
					for ek := range r.exactPorts[wk4] {
						r.delExactLocked(ek)
					}
				}
			}
			r.wild[wk] = e
		}
	} else {
		ek := exactKey{proto, local}
		if closing {
			cur, hasCur := r.exact[ek]
			switch {
			case hasCur && cur.until.IsZero() && cur.proc.PID != pid:
				// Newer open exact socket belongs to another process.
			case (!hasCur || !cur.until.IsZero()) && r.wildOpenForOtherLocked(wk, pid):
				// Newer open wildcard socket belongs to another process; do not insert
				// a closed exact entry that would shadow it.
			default:
				r.setExactLocked(ek, e)
			}
		} else if fromFlow {
			cur, hasCur := r.exact[ek]
			w, hasWild := r.wildEntryLocked(wk)
			wildAlive := hasWild && alive(w, now)
			switch {
			case hasCur && cur.until.IsZero() && cur.proc.PID != pid:
				// Newer open exact socket belongs to another process.
			case hasCur && !cur.until.IsZero() && cur.proc.PID == pid && alive(cur, now):
				// LayerSocket already closed this exact socket for pid.
			case wildAlive && w.until.IsZero() && w.proc.PID != pid:
				// Newer open wildcard socket belongs to another process.
			case wildAlive && !w.until.IsZero() && w.proc.PID == pid:
				// LayerSocket already closed pid's wildcard socket on this port.
			default:
				r.setExactLocked(ek, e)
			}
		} else {
			r.setExactLocked(ek, e)
		}
	}
	needPrune := false
	if r.pruneAt.IsZero() {
		r.pruneAt = now
	} else if now.Sub(r.pruneAt) >= pruneEvery {
		r.pruneAt = now
		needPrune = true
	}
	r.mu.Unlock()
	if needPrune {
		r.prune(now)
	}
}

func (r *Resolver) setExactLocked(k exactKey, e entry) {
	r.exact[k] = e
	if r.exactPorts == nil {
		r.exactPorts = map[wildKey]map[exactKey]struct{}{}
	}
	wk := wildKey{k.proto, k.addr.Len, k.addr.Port}
	m := r.exactPorts[wk]
	if m == nil {
		m = map[exactKey]struct{}{}
		r.exactPorts[wk] = m
	}
	m[k] = struct{}{}
}

func (r *Resolver) delExactLocked(k exactKey) {
	delete(r.exact, k)
	wk := wildKey{k.proto, k.addr.Len, k.addr.Port}
	if m := r.exactPorts[wk]; m != nil {
		delete(m, k)
		if len(m) == 0 {
			delete(r.exactPorts, wk)
		}
	}
}

func (r *Resolver) wildEntryLocked(wk wildKey) (entry, bool) {
	if w, ok := r.wild[wk]; ok {
		return w, true
	}
	if wk.ver == 4 {
		if w, ok := r.wild[wildKey{wk.proto, 16, wk.port}]; ok {
			return w, true
		}
	}
	return entry{}, false
}

func (r *Resolver) wildOpenForOtherLocked(wk wildKey, pid uint32) bool {
	if w, ok := r.wild[wk]; ok && w.until.IsZero() && w.proc.PID != pid {
		return true
	}
	if wk.ver == 4 {
		if w, ok := r.wild[wildKey{wk.proto, 16, wk.port}]; ok && w.until.IsZero() && w.proc.PID != pid {
			return true
		}
	}
	return false
}

// prune drops closed sockets past their grace period, sockets of processes
// that have exited (their CLOSE event may have been lost), and cached images
// of exited processes. Process-liveness probes run outside r.mu.
func (r *Resolver) prune(now time.Time) {
	type pidStart struct {
		pid     uint32
		started int64
	}
	r.mu.Lock()
	exitedFn := r.exited
	presentFn := r.present
	checkExited := map[pidStart]struct{}{}
	checkPresent := map[uint32]struct{}{}
	noteSock := func(p rules.Process) {
		if img, ok := r.images[p.PID]; ok && (img.Name != "" || img.Path != "") || presentFn == nil {
			if exitedFn != nil {
				st := p.Started
				if ok && st == 0 {
					st = img.Started
				}
				checkExited[pidStart{p.PID, st}] = struct{}{}
			}
			return
		}
		checkPresent[p.PID] = struct{}{}
	}
	for k, e := range r.exact {
		if !alive(e, now) {
			r.delExactLocked(k)
			continue
		}
		noteSock(e.proc)
	}
	for k, e := range r.wild {
		if !alive(e, now) {
			delete(r.wild, k)
			continue
		}
		noteSock(e.proc)
	}
	if exitedFn != nil {
		for pid, img := range r.images {
			checkExited[pidStart{pid, img.Started}] = struct{}{}
		}
	}
	for k, at := range r.missAt {
		if now.Sub(at) > missKeep {
			delete(r.missAt, k)
		}
	}
	if !r.helperAt.IsZero() && now.Sub(r.helperAt) > closeGrace {
		clear(r.helper)
		clear(r.helperWild)
		r.helperAt = time.Time{}
	}
	r.mu.Unlock()

	deadExited := map[pidStart]bool{}
	for ps := range checkExited {
		if exitedFn(ps.pid, ps.started) {
			deadExited[ps] = true
		}
	}
	deadPresent := map[uint32]bool{}
	for pid := range checkPresent {
		if !presentFn(pid) {
			deadPresent[pid] = true
		}
	}

	r.mu.Lock()
	sockDead := func(p rules.Process) bool {
		if img, ok := r.images[p.PID]; ok && (img.Name != "" || img.Path != "") || presentFn == nil {
			st := p.Started
			if ok && st == 0 {
				st = img.Started
			}
			return deadExited[pidStart{p.PID, st}]
		}
		return deadPresent[p.PID]
	}
	for k, e := range r.exact {
		if !alive(e, now) || sockDead(e.proc) {
			r.delExactLocked(k)
		}
	}
	for k, e := range r.wild {
		if !alive(e, now) || sockDead(e.proc) {
			delete(r.wild, k)
		}
	}
	for ps := range deadExited {
		if cur, ok := r.images[ps.pid]; ok && cur.Started == ps.started {
			delete(r.images, ps.pid)
		}
	}
	if len(r.images) > maxImages {
		clear(r.images)
		if r.release != nil {
			r.release()
		}
	}
	r.mu.Unlock()
}

// Lookup implements engine.Resolver. It is a last try: it may read the
// IP Helper tables before it answers.
func (r *Resolver) Lookup(proto uint8, src packet.Addr) (rules.Process, bool) {
	return r.Owner(proto, src, Continuing, true)
}

// LookupLive is Lookup without sockets that already closed; see Owner.
func (r *Resolver) LookupLive(proto uint8, src packet.Addr) (rules.Process, bool) {
	return r.Owner(proto, src, NewFlow, true)
}

// Owner finds the program of the local socket src.
//
// start is for a packet that starts a flow (a TCP SYN, any UDP): a closed
// socket's entry stays for closeGrace so a connection's last packets keep
// their owner, but its port may already be another program's whose event
// is still on the way. For a new flow, such an entry does not count, and
// neither does a table read before that socket closed: the table may still
// list it. Unknown, the packet waits for the event or a newer table. A
// NewDatagram is the exception for its first recentClose after the close.
//
// final is the last try for a held packet. Before it, a lookup never waits
// for the tables (four table reads on the packet goroutine stall every
// packet): a missing or outdated table starts a read in the background
// and the answer is "unknown", so the capture loop holds the packet and
// asks again. The last try waits for a read when none since the packet
// came has finished, at most one per helperGap.
func (r *Resolver) Owner(proto uint8, src packet.Addr, start Start, final bool) (rules.Process, bool) {
	if r == nil || src.Port == 0 {
		return rules.Process{}, false
	}
	key := exactKey{proto, src}
	now := r.now()
	r.mu.Lock()
	p, ok, closed := r.socketLocked(proto, src, now, start)
	if ok {
		delete(r.missAt, key)
		r.mu.Unlock()
		return r.finish(p)
	}
	since := r.sinceLocked(key, now, closed, start != Continuing)
	if !final {
		if r.tableFromLocked(since) {
			if p, ok := r.helperLocked(proto, src); ok {
				delete(r.missAt, key)
				r.mu.Unlock()
				return r.finish(p)
			}
		}
		if _, seen := r.missAt[key]; !seen {
			if len(r.missAt) >= maxMisses {
				clear(r.missAt)
			}
			r.missAt[key] = now
		}
		if !r.tableFromLocked(since) {
			r.startLoadLocked(now)
		}
		r.mu.Unlock()
		return rules.Process{}, false
	}
	delete(r.missAt, key)
	for try := 0; try < 2 && !r.tableFromLocked(since); try++ {
		ch := r.loading
		if ch == nil {
			if ch = r.startLoadLocked(r.now()); ch == nil {
				break // read too recently; use what there is
			}
		}
		r.mu.Unlock()
		<-ch
		r.mu.Lock()
	}
	// The socket's event may have come while the tables were read.
	now = r.now()
	p, ok, closed = r.socketLocked(proto, src, now, start)
	minAt := closed
	if start != Continuing {
		if since.After(minAt) {
			minAt = since
		}
	} else if cut := now.Add(-closeGrace); cut.After(minAt) {
		minAt = cut
	}
	if !ok && r.tableFromLocked(minAt) {
		p, ok = r.helperLocked(proto, src)
	}
	r.mu.Unlock()
	if !ok {
		return rules.Process{}, false
	}
	return r.finish(p)
}

// sinceLocked is the oldest table read that can answer for key. For a new
// flow it must be read after the packet came (the socket existed by then)
// and after the socket closed; otherwise a read within helperGap will do,
// or after the first miss, since an older one already had no answer.
func (r *Resolver) sinceLocked(key exactKey, now, closed time.Time, live bool) time.Time {
	since, seen := r.missAt[key]
	switch {
	case seen:
	case live:
		since = now
	default:
		since = now.Add(-helperGap).Add(time.Nanosecond)
	}
	if closed.After(since) {
		since = closed
	}
	return since
}

// tableFromLocked reports a table read at or after since. A zero since
// takes any table.
func (r *Resolver) tableFromLocked(since time.Time) bool {
	return !r.helperAt.IsZero() && !r.helperAt.Before(since)
}

// startLoadLocked starts a table read on its own goroutine unless one
// runs or the last one started less than helperGap ago. It returns the
// channel closed when the read ends, or nil when none was started.
func (r *Resolver) startLoadLocked(now time.Time) chan struct{} {
	if r.loadHelper == nil || r.loading != nil {
		return nil
	}
	if !r.triedAt.IsZero() && now.Sub(r.triedAt) < helperGap {
		return nil
	}
	ch := make(chan struct{})
	r.loading, r.triedAt = ch, now
	go func() {
		defer logging.Recover(context.Background(), "process.helper")
		rows, err := r.loadHelper()
		r.mu.Lock()
		if err == nil {
			r.storeHelper(rows, now)
		}
		r.loading = nil
		r.mu.Unlock()
		close(ch)
	}()
	return ch
}

func (r *Resolver) finish(p rules.Process) (rules.Process, bool) {
	if p.Name == "" && p.Path == "" {
		p = r.resolve(p.PID)
	}
	if p.Name != "" || p.Path != "" {
		return p, true
	}
	switch {
	case p.PID == systemPID:
		return rules.Process{PID: systemPID, Name: "System"}, true
	case p.PID == 0, r.present != nil && !r.present(p.PID):
		// The program is gone: its packets are a dead socket's last ones,
		// which the engine decides as having no program.
		return rules.Process{}, false
	}
	// Running, but its image cannot be read (a protected process): it is
	// known, and no rule names it.
	return rules.Process{PID: p.PID}, true
}

// socketLocked finds a socket event for src. Unless start is Continuing it
// skips closed sockets (a NewDatagram keeps those closed within
// recentClose) and reports the latest close among the skipped.
func (r *Resolver) socketLocked(proto uint8, src packet.Addr, now time.Time, start Start) (p rules.Process, ok bool, closed time.Time) {
	// counts reports that e answers: open, or closed but allowed by start.
	counts := func(e entry) bool {
		switch {
		case start == Continuing || e.until.IsZero():
			return true
		case start == NewDatagram:
			return now.Sub(e.closed) < recentClose
		}
		return false
	}
	if e, ok := r.exact[exactKey{proto, src}]; ok {
		switch {
		case !alive(e, now):
			r.delExactLocked(exactKey{proto, src})
		case counts(e):
			return e.proc, true, time.Time{}
		default:
			closed = e.closed
		}
	}
	checkWild := func(wk wildKey) (rules.Process, bool) {
		if e, ok := r.wild[wk]; ok {
			switch {
			case !alive(e, now):
				delete(r.wild, wk)
			case counts(e):
				return e.proc, true
			case e.closed.After(closed):
				closed = e.closed
			}
		}
		return rules.Process{}, false
	}
	if p, ok := checkWild(wildKey{proto, src.Len, src.Port}); ok {
		return p, true, time.Time{}
	}
	if src.Len == 4 {
		if p, ok := checkWild(wildKey{proto, 16, src.Port}); ok {
			return p, true, time.Time{}
		}
	}
	return rules.Process{}, false, closed
}

// helperLocked returns only the PID. finish resolves the name through
// resolve, which checks that the cached image still belongs to that PID.
func (r *Resolver) helperLocked(proto uint8, src packet.Addr) (rules.Process, bool) {
	if pid, ok := r.helper[exactKey{proto, src}]; ok {
		return rules.Process{PID: pid}, true
	}
	if pid, ok := r.helperWild[wildKey{proto, src.Len, src.Port}]; ok {
		return rules.Process{PID: pid}, true
	}
	if src.Len == 4 {
		if pid, ok := r.helperWild[wildKey{proto, 16, src.Port}]; ok {
			return rules.Process{PID: pid}, true
		}
	}
	return rules.Process{}, false
}

func (r *Resolver) storeHelper(rows []Endpoint, now time.Time) {
	h := make(map[exactKey]uint32, len(rows))
	w := map[wildKey]uint32{}
	for _, row := range rows {
		if row.PID == 0 || row.Addr.Port == 0 {
			continue
		}
		if row.Unspecified {
			w[wildKey{row.Proto, row.Addr.Len, row.Addr.Port}] = row.PID
			continue
		}
		h[exactKey{row.Proto, row.Addr}] = row.PID
	}
	r.helper = h
	r.helperWild = w
	r.helperAt = now
}

func (r *Resolver) resolve(pid uint32) rules.Process {
	return r.resolveAt(pid, 0)
}

// resolveAt resolves pid and, below maxParents, its ancestor chain. The
// chain is computed once, when the PID is first cached: a parent never
// changes, and it may exit later.
func (r *Resolver) resolveAt(pid uint32, depth int) rules.Process {
	r.mu.Lock()
	p, ok := r.images[pid]
	r.mu.Unlock()
	if ok && (p.Name != "" || p.Path != "") {
		if r.exited == nil || !r.exited(pid, p.Started) {
			return p
		}
		// The process is gone and the PID may now belong to another one.
		r.mu.Lock()
		if cur, ok := r.images[pid]; ok && cur.Started == p.Started && cur.Path == p.Path {
			delete(r.images, pid)
		}
		r.mu.Unlock()
	}
	if r.image == nil {
		return rules.Process{PID: pid}
	}
	got := r.image(pid)
	got.PID = pid
	if got.Name == "" && got.Path != "" {
		got.Name = rules.Base(got.Path)
	}
	if got.Name == "" && got.Path == "" {
		return got
	}
	if depth < maxParents {
		got.Parents = r.parents(got, depth)
	}
	r.mu.Lock()
	r.images[pid] = got
	r.mu.Unlock()
	return got
}

// parents returns child's ancestors, nearest first. A parent that started
// after the child holds a reused PID and ends the chain, as does one that
// has exited or cannot be opened.
func (r *Resolver) parents(child rules.Process, depth int) []rules.Process {
	if child.PPID == 0 || child.PPID == child.PID {
		return nil
	}
	par := r.resolveAt(child.PPID, depth+1)
	if par.Name == "" && par.Path == "" {
		return nil
	}
	if par.Started != 0 && child.Started != 0 && par.Started > child.Started {
		return nil
	}
	out := make([]rules.Process, 0, 1+len(par.Parents))
	flat := par
	flat.Parents = nil
	out = append(out, flat)
	for _, a := range par.Parents {
		if len(out) >= maxParents || a.PID == child.PID {
			break
		}
		out = append(out, a)
	}
	return out
}

func alive(e entry, now time.Time) bool {
	return e.until.IsZero() || now.Before(e.until)
}

func unspecified(a packet.Addr) bool {
	for i := uint8(0); i < a.Len; i++ {
		if a.IP[i] != 0 {
			return false
		}
	}
	return a.Len == 4 || a.Len == 16
}

// SetClock overrides the clock. Tests use it.
func (r *Resolver) SetClock(now func() time.Time) {
	if now != nil {
		r.now = now
	}
}

// SetImage overrides process-image lookup. Tests use it.
func (r *Resolver) SetImage(fn func(pid uint32) rules.Process) {
	r.image = fn
}

// ProcessExited reports whether the process identified by (pid, started) has
// already exited. It returns false when pid is 0 or process liveness cannot be
// determined (for example, protected processes).
func (r *Resolver) ProcessExited(pid uint32, started int64) bool {
	if r == nil || pid == 0 || r.exited == nil {
		return false
	}
	return r.exited(pid, started)
}

// SetExited overrides the process-exit check. Tests use it.
func (r *Resolver) SetExited(fn func(pid uint32) bool) {
	if fn == nil {
		r.exited = nil
		return
	}
	r.exited = func(pid uint32, _ int64) bool { return fn(pid) }
}

// SetHelper overrides the IP Helper refresh. Tests use it.
func (r *Resolver) SetHelper(fn func() ([]Endpoint, error)) {
	r.loadHelper = fn
}

// SetPresent overrides the check that a process runs. Tests use it.
func (r *Resolver) SetPresent(fn func(pid uint32) bool) {
	r.present = fn
}
