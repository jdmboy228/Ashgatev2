package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rubypass"
	"ashgate/internal/rules"
	"ashgate/internal/vless"
)

type tcpFlow struct {
	ver  int
	app  packet.Addr
	orig packet.Addr
	// connID correlates every structured log record of this flow.
	connID string
	// dial, when set, is where the proxy connects instead of orig (DNS
	// over TCP goes to the configured servers).
	dial     packet.Addr
	alloc    uint16
	release  func()
	proxy    config.Proxy
	proc     rules.Process
	ifIdx    uint32
	subIfIdx uint32
	created  time.Time
	// closedAt is set when the relay ended; the mapping lives on for
	// tcpCloseGrace (see closeFlowLocked).
	closedAt time.Time
	conn     net.Conn
	live     bool
	parent   string
	stat     *ruleStat
	// sub is the per-process share of stat's counters; nil for unattributed DNS.
	sub *subProcStat
	mu  sync.Mutex
	// settled is set when the relay got its first bytes back or ended; a
	// relay asks at most once before that. Guarded by relayBook.mu.
	settled    bool
	ruViaProxy bool
}

// ServeConn looks up the NAT entry for an accepted local connection and relays it.
func (e *Engine) ServeConn(ctx context.Context, conn net.Conn) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		conn.Close()
		return
	}
	ta, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		conn.Close()
		return
	}
	ver := 4
	if ta.IP.To4() == nil {
		ver = 6
	}
	e.mu.Lock()
	flow := e.byAlloc[allocKey{ver: ver, port: uint16(ta.Port)}]
	if flow != nil && !flow.closedAt.IsZero() {
		flow = nil // ended: only its last packets may still pass
	}
	if flow != nil {
		flow.mu.Lock()
		flow.conn = conn
		flow.mu.Unlock()
	}
	e.mu.Unlock()
	if flow == nil {
		conn.Close()
		return
	}
	e.serveFlow(ctx, conn, flow)
}

func (e *Engine) serveFlow(ctx context.Context, conn net.Conn, flow *tcpFlow) {
	if ctx == nil {
		ctx = context.Background()
	}
	if flow.connID == "" {
		flow.connID = logging.NewID()
	}
	ctx = logging.WithConnID(ctx, flow.connID)
	defer conn.Close()
	defer e.finishTCP(flow)

	procName, procPID := display(flow.proc), flow.proc.PID
	dest := flow.orig.String()
	server := logging.MaskServerAddr(flow.proxy.Address)
	start := time.Now()
	logging.Debug(ctx, "tunnel", logging.EventTunnelConnectStart, "tunnel connection started",
		"proto", "TCP", "proxy", flow.proxy.Name, "server", server,
		"dest", dest, "process", procName, "process_pid", procPID)

	target := flow.orig
	if !flow.dial.IsZero() {
		target = flow.dial
	}
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	upstream, err := e.dial.DialTCP(dialCtx, flow.proxy, target.NetIP().String(), target.Port)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if !errors.Is(err, vless.ErrBridgeNotRunning) {
			e.relays.dead(flow.proxy.Name, flow.created, e.now())
		}
		flow.stat.fail(err.Error(), e.now())
		e.log(logbuf.Event{
			Process:    procName,
			PID:        procPID,
			Proto:      "TCP",
			Dest:       dest,
			Via:        flow.proxy.Name,
			Status:     "error",
			Error:      err.Error(),
			Parent:     flow.parent,
			RUViaProxy: flow.ruViaProxy,
		})
		failAttrs := []any{
			"duration_ms", time.Since(start).Milliseconds(),
			"result", logging.ClassifyResult(err),
			"proxy", flow.proxy.Name, "server", server,
			"dest", dest, "process", procName, "process_pid", procPID,
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			logging.Warn(ctx, "tunnel", logging.EventTunnelTimeout, "tunnel dial timed out", failAttrs...)
		}
		logging.Error(ctx, "tunnel", logging.EventTunnelConnectFailed, "tunnel connection failed", err, failAttrs...)
		return
	}
	logging.Debug(ctx, "tunnel", logging.EventTunnelConnectEnd, "tunnel connection established",
		"duration_ms", time.Since(start).Milliseconds(), "result", "ok",
		"proto", "TCP", "proxy", flow.proxy.Name, "server", server,
		"dest", dest, "process", procName, "process_pid", procPID)
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		_ = upstream.Close()
	})
	defer stop()
	e.log(logbuf.Event{
		Process:    display(flow.proc),
		PID:        flow.proc.PID,
		Proto:      "TCP",
		Dest:       flow.orig.String(),
		Via:        flow.proxy.Name,
		Status:     "open",
		Parent:     flow.parent,
		RUViaProxy: flow.ruViaProxy,
	})
	var up, down atomic.Int64
	// From the app's first bytes until the first ones back, the relay
	// waits for an answer; see RelayHealth.
	asked := func() { e.relays.asked(flow.proxy.Name, flow, e.now()) }
	defer e.relays.settled(flow.proxy.Name, flow)
	good := func() {
		e.relays.settled(flow.proxy.Name, flow)
		// A VLESS bridge sends Direct domains past its server; their
		// answers say nothing about it.
		if d, ok := upstream.(interface{ Direct() bool }); ok && d.Direct() {
			return
		}
		e.relays.good(flow.proxy.Name, e.now())
	}
	var appExited func() bool
	if checker, ok := e.resolver.(exitChecker); ok && flow.proc.PID != 0 {
		pid, started := flow.proc.PID, flow.proc.Started
		appExited = func() bool { return checker.ProcessExited(pid, started) }
	}
	upErr := spliceWithExit(conn, upstream,
		counter{flow: &up, total: &e.bytesUp, rule: flow.stat.upCounter(), sub: flow.sub.upCounter(), subSeen: flow.sub.seenCounter(), first: asked},
		counter{flow: &down, total: &e.bytesDown, rule: flow.stat.downCounter(), sub: flow.sub.downCounter(), subSeen: flow.sub.seenCounter(), first: good},
		appExited)
	if down.Load() == 0 && (up.Load() > 0 || upErr != nil) {
		// The app spoke, or the upstream broke, and nothing came back.
		// Ignore connections terminated because Ashgate closed/swapped its own
		// local VLESS bridge — that is not a remote server failure.
		if cb, ok := upstream.(interface{ BridgeClosed() bool }); !ok || !cb.BridgeClosed() {
			e.relays.dead(flow.proxy.Name, flow.created, e.now())
		}
	}
	var domain string
	if dom, ok := upstream.(interface{ Domain() string }); ok {
		domain = dom.Domain()
	}
	var ruBypassed bool
	if d, ok := upstream.(interface{ Direct() bool }); ok && d.Direct() {
		if snap := e.snap.Load(); snap != nil && snap.ruProtection {
			if (domain != "" && rubypass.IsRussianDomain(domain)) || isRussianAddr(flow.orig) {
				e.ruStats.noteProtected()
				ruBypassed = true
				e.logRUBypassed(procName, dest, domain, "vless_direct")
			}
		}
	}
	e.log(logbuf.Event{
		Process:    procName,
		PID:        procPID,
		Proto:      "TCP",
		Dest:       dest,
		Via:        flow.proxy.Name,
		Status:     "closed",
		BytesUp:    up.Load(),
		BytesDown:  down.Load(),
		Parent:     flow.parent,
		Domain:     domain,
		RUViaProxy: flow.ruViaProxy && !ruBypassed,
		RUBypassed: ruBypassed,
	})
	logging.Debug(ctx, "tunnel", logging.EventTunnelDisconnect, "tunnel disconnected",
		"duration_ms", time.Since(start).Milliseconds(),
		"bytes_up", up.Load(), "bytes_down", down.Load(),
		"result", logging.ClassifyResult(upErr),
		"proto", "TCP", "proxy", flow.proxy.Name, "server", server,
		"dest", dest, "process", procName, "process_pid", procPID)
}

func (e *Engine) finishTCP(flow *tcpFlow) {
	e.mu.Lock()
	e.closeFlowLocked(flow)
	changed := e.takeFlowChangeLocked()
	e.mu.Unlock()
	if changed {
		e.notifyFlowChange()
	}
}

// tcpCloseGrace keeps the mapping of an ended flow. Its last FIN and ACKs
// can still sit in the capture queue when the relay closes; dropped
// untranslated, they left the app's socket half-closed, and it went on
// sending toward the server later (a crash of Ashgate then put it on the
// wire). The janitor drops the mapping afterwards; closedTCP then drops
// whatever is still late.
const tcpCloseGrace = 10 * time.Second

// closeFlowLocked ends a relayed flow and keeps its mapping for
// tcpCloseGrace, so both ends can finish closing through it.
func (e *Engine) closeFlowLocked(flow *tcpFlow) {
	if flow == nil || !flow.closedAt.IsZero() {
		return
	}
	flow.closedAt = e.now()
	if flow.live {
		flow.live = false
		e.active.Add(-1)
		e.tcpFlows.Add(-1)
		e.pendingFlowChange = true
		if flow.stat != nil {
			flow.stat.flows.Add(-1)
		}
		if flow.sub != nil {
			flow.stat.releaseProc(flow.sub)
		}
	}
	flow.mu.Lock()
	c := flow.conn
	flow.conn = nil
	flow.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (e *Engine) dropFlowLocked(flow *tcpFlow) {
	if flow == nil {
		return
	}
	key := tcpKey{Src: flow.app, Dst: flow.orig}
	if cur, ok := e.byClient[key]; ok && cur == flow {
		delete(e.byClient, key)
		e.closedTCP.add(key)
	}
	if cur, ok := e.byAlloc[allocKey{ver: flow.ver, port: flow.alloc}]; ok && cur == flow {
		delete(e.byAlloc, allocKey{ver: flow.ver, port: flow.alloc})
	}
	if flow.release != nil {
		flow.release()
		flow.release = nil
	}
	if flow.live {
		flow.live = false
		e.active.Add(-1)
		e.tcpFlows.Add(-1)
		e.pendingFlowChange = true
		if flow.stat != nil {
			flow.stat.flows.Add(-1)
		}
		if flow.sub != nil {
			flow.stat.releaseProc(flow.sub)
		}
	}
	flow.mu.Lock()
	c := flow.conn
	flow.conn = nil
	flow.mu.Unlock()
	if c != nil {
		// Unblock splice without waiting for it. Close is safe if serveFlow
		// already returned and closed the same connection.
		_ = c.Close()
	}
}

// CloseActiveTCP closes every currently open relay connection while keeping
// byClient/byAlloc NAT mappings intact so the capture loop can translate the
// resulting FIN/ACK packets back to proxied applications before shutdown.
// It returns the number of active or recently closed TCP flows whose closing
// packets may still be in flight.
func (e *Engine) CloseActiveTCP() int {
	if e == nil {
		return 0
	}
	now := e.now()
	e.mu.Lock()
	var conns []net.Conn
	recent := 0
	for _, f := range e.byClient {
		f.mu.Lock()
		c := f.conn
		f.mu.Unlock()
		if c != nil {
			conns = append(conns, c)
		} else if !f.closedAt.IsZero() && now.Sub(f.closedAt) < time.Second {
			recent++
		}
	}
	e.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	return len(conns) + recent
}

// counter adds relayed bytes to a per-flow and an engine-wide total as they
// move, so the window's traffic figure grows during long transfers instead
// of jumping when the connection closes.
type counter struct {
	flow, total *atomic.Int64
	rule        *atomic.Int64 // may be nil
	sub         *atomic.Int64 // the process's share of rule; may be nil
	subSeen     *atomic.Int64 // the process's last activity; may be nil
	first       func()        // runs on the flow's first bytes; may be nil
}

func (c counter) add(n int) {
	if c.flow.Add(int64(n)) == int64(n) && n > 0 && c.first != nil {
		c.first()
	}
	c.total.Add(int64(n))
	if c.rule != nil {
		c.rule.Add(int64(n))
	}
	if c.sub != nil {
		c.sub.Add(int64(n))
	}
	if c.subSeen != nil && n > 0 {
		c.subSeen.Store(time.Now().UnixMilli())
	}
}

func (s *ruleStat) upCounter() *atomic.Int64 {
	if s == nil {
		return nil
	}
	return &s.up
}

func (s *ruleStat) downCounter() *atomic.Int64 {
	if s == nil {
		return nil
	}
	return &s.down
}

type countWriter struct {
	w io.Writer
	c counter
}

func (cw countWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.c.add(n)
	return n, err
}

// relayBuf is one direction's copy buffer: twice what io.Copy uses, so
// fast transfers need half the reads and writes.
const relayBuf = 64 << 10

var relayBufs = sync.Pool{New: func() any {
	b := make([]byte, relayBuf)
	return &b
}}

// source hides its reader's WriteTo, so that io.CopyBuffer uses the pooled
// buffer (TCPConn.WriteTo would copy with 32 KiB of its own), and keeps
// the last read error.
type source struct {
	r   io.Reader
	err error
}

func (s *source) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil {
		s.err = err
	}
	return n, err
}

func relay(dst countWriter, src *source) error {
	bp := relayBufs.Get().(*[]byte)
	_, err := io.CopyBuffer(dst, src, *bp)
	relayBufs.Put(bp)
	return err
}

// noReplyGrace is how long an upstream that has sent nothing at all may
// stay open after the app ended its side. A half-closed connection that
// was answered goes on as long as the server likes; one that never was
// is a session nobody waits for, and closing it also cancels what Xray
// still does for it (the dial retries of a black-holed destination ran
// for over a minute after the app was gone).
var noReplyGrace = 5 * time.Second

// appCloseGrace is how long an idle half-closed app connection (CLOSE_WAIT)
// may stay open after the upstream finishes cleanly with EOF.
var appCloseGrace = 30 * time.Second

// appExitCheckDelays bounds follow-up process-exit checks after an application
// sends FIN while upstream (for example VLESS/XHTTP waiting on uplinkOnly or
// downlinkOnly) has not yet closed its downlink. Once the owning process has
// exited, half-closing app's write side transitions the orphaned Windows socket
// from FIN_WAIT_2 to TIME_WAIT immediately without cutting off buffered uploads
// or affecting live half-closed connections.
var appExitCheckDelays = []time.Duration{
	10 * time.Millisecond,
	40 * time.Millisecond,
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
}

// splice copies both ways until both ends are done. Each side gets EOF
// as a half-close when the other stops sending. It returns the error the
// upstream's reads ended with: nil for EOF or a close of our own.
func splice(app, upstream net.Conn, up, down counter) error {
	return spliceWithExit(app, upstream, up, down, nil)
}

func spliceWithExit(app, upstream net.Conn, up, down counter, appExited func() bool) error {
	exitDelays := appExitCheckDelays
	var wg sync.WaitGroup
	wg.Add(1)
	var grace atomic.Pointer[time.Timer]
	var (
		exitMu    sync.Mutex
		exitTimer *time.Timer
		exitDone  bool
		appWrOnce sync.Once
	)
	closeAppWrite := func() {
		appWrOnce.Do(func() {
			closeWrite(app)
		})
	}
	stopExitWatcher := func() {
		exitMu.Lock()
		exitDone = true
		if exitTimer != nil {
			exitTimer.Stop()
			exitTimer = nil
		}
		exitMu.Unlock()
	}
	defer stopExitWatcher()

	go func() {
		defer wg.Done()
		defer logging.Recover(context.Background(), "engine.tcp-splice")
		appSrc := &source{r: app}
		werr := relay(countWriter{upstream, up}, appSrc)
		if (appSrc.err != nil && appSrc.err != io.EOF) || (werr != nil && appSrc.err == nil) {
			// App aborted (RST/Close) or upstream write failed: abort upstream
			// immediately instead of letting the downlink read block forever.
			_ = upstream.Close()
			return
		}
		closeWrite(upstream)
		if appExited != nil {
			if appExited() {
				exitMu.Lock()
				if !exitDone {
					closeAppWrite()
				}
				exitMu.Unlock()
			} else if len(exitDelays) > 0 {
				var check func(step int)
				check = func(step int) {
					exitMu.Lock()
					if exitDone {
						exitMu.Unlock()
						return
					}
					exitMu.Unlock()
					if appExited() {
						exitMu.Lock()
						if !exitDone {
							closeAppWrite()
						}
						exitMu.Unlock()
						return
					}
					if step >= len(exitDelays) {
						return
					}
					d := exitDelays[step]
					exitMu.Lock()
					if !exitDone {
						exitTimer = time.AfterFunc(d, func() {
							defer logging.Recover(context.Background(), "engine.tcp-exit-watch")
							check(step + 1)
						})
					}
					exitMu.Unlock()
				}
				exitMu.Lock()
				if !exitDone {
					exitTimer = time.AfterFunc(exitDelays[0], func() {
						defer logging.Recover(context.Background(), "engine.tcp-exit-watch")
						check(1)
					})
				}
				exitMu.Unlock()
			}
		}
		// The app is gone or finished sending. If the upstream has not
		// said a single byte, give it noReplyGrace, then close it fully.
		grace.Store(time.AfterFunc(noReplyGrace, func() {
			if down.flow.Load() == 0 {
				_ = upstream.Close()
			}
		}))
	}()
	from := &source{r: upstream}
	downErr := relay(countWriter{app, down}, from)
	// Downlink is finished; stop the exit watcher before closing app so it
	// cannot race with app.Close() or arm a timer after downlink ends.
	stopExitWatcher()
	var (
		appMu    sync.Mutex
		appTimer *time.Timer
		appDone  bool
	)
	if (from.err != nil && from.err != io.EOF) || (downErr != nil && from.err == nil) {
		// Upstream broke, was closed (e.g. failover/reset), or app write failed:
		// abort both sides immediately so wg.Wait() cannot hang.
		_ = app.Close()
		_ = upstream.Close()
	} else {
		closeAppWrite()
		// Allow legitimate half-closed uploads, but reap silent CLOSE_WAIT sockets.
		graceDur := appCloseGrace
		lastUp := up.flow.Load()
		var check func()
		check = func() {
			appMu.Lock()
			if appDone {
				appMu.Unlock()
				return
			}
			cur := up.flow.Load()
			if cur == lastUp {
				appMu.Unlock()
				_ = app.Close()
				return
			}
			lastUp = cur
			appTimer.Reset(graceDur)
			appMu.Unlock()
		}
		appMu.Lock()
		appTimer = time.AfterFunc(graceDur, check)
		appMu.Unlock()
	}
	wg.Wait()
	appMu.Lock()
	appDone = true
	if appTimer != nil {
		appTimer.Stop()
	}
	appMu.Unlock()
	if t := grace.Load(); t != nil {
		t.Stop()
	}
	if err := from.err; err != nil && err != io.EOF && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		return err
	}
	return nil
}

// relayWindow: relays that ended longer ago than this leave RelayHealth.
const relayWindow = 20 * time.Second

// relayKeep caps the dead relays remembered per proxy.
const relayKeep = 32

// RelayHealth is how the TCP relays through one proxy go right now. The
// subscription failover reads it several times a second: unanswered
// relays are its sign that the server stopped answering, an answered one
// its proof that the server works. Relays that started before the cutoff
// given to Engine.RelayHealth are left out of Dead and Waiting.
type RelayHealth struct {
	// Dead counts relays that ended within relayWindow with nothing
	// downloaded although the app sent something (or the dial or the
	// upstream failed), after the last relay that got an answer.
	Dead int
	// LastDead is when the newest of those relays ended.
	LastDead time.Time
	// Waiting counts open relays whose app sent something, after the last
	// relay that got an answer, and that have received nothing yet.
	Waiting int
	// WaitingSince is when the first of those relays sent its first bytes.
	WaitingSince time.Time
	// LastGood is when a relay last got its first bytes back through the
	// proxy's server.
	LastGood time.Time
	// LastAsk is when a relay last sent its first bytes: programs use the
	// proxy.
	LastAsk time.Time
}

// relayBook keeps RelayHealth per proxy name. It has its own lock: relays
// must not wait on e.mu for it.
type relayBook struct {
	mu sync.Mutex
	m  map[string]*relayLog
}

type relayLog struct {
	dead     []deadRelay // by end time
	lastGood time.Time
	lastAsk  time.Time
	// waiting holds the open relays that sent and got nothing yet, with
	// the time of their first bytes.
	waiting map[*tcpFlow]waitingRelay
}

type deadRelay struct{ start, end time.Time }

type waitingRelay struct{ start, asked time.Time }

func (b *relayBook) logLocked(proxy string) *relayLog {
	if b.m == nil {
		b.m = map[string]*relayLog{}
	}
	l := b.m[proxy]
	if l == nil {
		l = &relayLog{}
		b.m[proxy] = l
	}
	return l
}

func (l *relayLog) prune(now time.Time) {
	cut := now.Add(-relayWindow)
	i := 0
	for i < len(l.dead) && l.dead[i].end.Before(cut) {
		i++
	}
	l.dead = append(l.dead[:0], l.dead[i:]...)
}

// asked notes the first bytes flow's app sent.
func (b *relayBook) asked(proxy string, flow *tcpFlow, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	l := b.logLocked(proxy)
	l.lastAsk = now
	if flow.settled {
		return // the server spoke first
	}
	if l.waiting == nil {
		l.waiting = map[*tcpFlow]waitingRelay{}
	}
	l.waiting[flow] = waitingRelay{start: flow.created, asked: now}
}

// settled ends flow's wait: its first bytes came back, or it ended.
func (b *relayBook) settled(proxy string, flow *tcpFlow) {
	b.mu.Lock()
	flow.settled = true
	if l := b.m[proxy]; l != nil {
		delete(l.waiting, flow)
	}
	b.mu.Unlock()
}

func (b *relayBook) good(proxy string, now time.Time) {
	b.mu.Lock()
	l := b.logLocked(proxy)
	l.lastGood = now
	l.dead = l.dead[:0]
	b.mu.Unlock()
}

func (b *relayBook) dead(proxy string, start, now time.Time) {
	b.mu.Lock()
	l := b.logLocked(proxy)
	l.prune(now)
	if len(l.dead) >= relayKeep {
		l.dead = append(l.dead[:0], l.dead[1:]...)
	}
	l.dead = append(l.dead, deadRelay{start: start, end: now})
	b.mu.Unlock()
}

func (b *relayBook) health(proxy string, since, now time.Time) RelayHealth {
	b.mu.Lock()
	defer b.mu.Unlock()
	l := b.m[proxy]
	if l == nil {
		return RelayHealth{}
	}
	l.prune(now)
	h := RelayHealth{LastGood: l.lastGood, LastAsk: l.lastAsk}
	for _, d := range l.dead {
		if d.start.Before(since) {
			continue
		}
		h.Dead++
		if d.end.After(h.LastDead) {
			h.LastDead = d.end
		}
	}
	for _, w := range l.waiting {
		// One that asked before the last answer is waiting for its own
		// destination, not for the server.
		if w.start.Before(since) || !w.asked.After(l.lastGood) {
			continue
		}
		h.Waiting++
		if h.WaitingSince.IsZero() || w.asked.Before(h.WaitingSince) {
			h.WaitingSince = w.asked
		}
	}
	return h
}

// RelayHealth reports how the TCP relays through the proxy named proxy
// go; see RelayHealth. Relays that started before since are not counted
// as dead or waiting: the caller knows they say nothing (they used the
// server it has since replaced, or it has judged them already).
func (e *Engine) RelayHealth(proxy string, since time.Time) RelayHealth {
	return e.relays.health(proxy, since, e.now())
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// OSAllocator reserves a localhost port by binding it for the life of the flow.
type OSAllocator struct{}

// Reserve binds 127.0.0.1 or ::1 on an ephemeral port and returns that port.
func (OSAllocator) Reserve(ver int) (uint16, func(), error) {
	network := "tcp4"
	host := "127.0.0.1"
	if ver == 6 {
		network = "tcp6"
		host = "::1"
	}
	ln, err := net.Listen(network, net.JoinHostPort(host, "0"))
	if err != nil {
		return 0, nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	return uint16(port), func() { _ = ln.Close() }, nil
}
