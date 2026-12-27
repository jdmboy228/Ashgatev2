package engine

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/dialer"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rubypass"
	"ashgate/internal/rules"
)

type udpFlow struct {
	key   udpKey
	app   packet.Addr
	orig  packet.Addr
	relay packet.Addr
	proxy config.Proxy
	proc  rules.Process
	ifIdx uint32
	sub   uint32
	// connID correlates every structured log record of this flow; created is
	// when its first association was opened.
	connID  string
	created time.Time
	last    atomic.Int64
	up      atomic.Int64
	down    atomic.Int64
	live    bool
	closed  bool
	parent  string
	stat    *ruleStat
	// owner is the per-process share of stat's counters; nil for unattributed DNS.
	owner         *subProcStat
	statsReleased bool // guarded by Engine.mu
	// sys marks system DNS (see dns.go): split by name per packet, and
	// DNS over TCP through SOCKS5.
	sys  bool
	sess dialer.Session
	// failedAt is the last failed DialUDP. While the proxy is down, packets
	// within udpRetry of it are dropped instead of each starting a new
	// association and logging another error.
	failedAt time.Time
	// mu guards closed, sess and failedAt and is never held across I/O.
	// dialMu serializes the dial and is.
	mu         sync.Mutex
	dialMu     sync.Mutex
	ruViaProxy bool
}

const (
	udpRetry = 3 * time.Second
	// udpIdle retires a UDP flow; dnsIdle a DNS one sooner. A DNS flow is
	// one query and its answer (Xray's DNS gives up within ~10 s), and with
	// every Windows lookup going through the tunnel there are many.
	udpIdle = 30 * time.Second
	dnsIdle = 15 * time.Second
	// httpDNSParallel bounds concurrent DNS-over-CONNECT queries. Each one
	// is a full TCP round trip, so running them inline would let four slow
	// lookups stall every proxied UDP flow.
	httpDNSParallel = 32
)

func (f *udpFlow) touch(t time.Time) {
	f.last.Store(t.UnixNano())
}

// ForwardUDP sends one datagram through the proxy and injects replies.
func (e *Engine) ForwardUDP(ctx context.Context, d UDPDatagram) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	flow := d.flow
	if flow == nil {
		e.mu.Lock()
		flow = e.udp[d.Key]
		e.mu.Unlock()
		if flow == nil {
			return nil
		}
	}
	flow.touch(e.now())
	if flow.proxy.Type == "http" || (flow.sys && flow.proxy.Type == "socks5") {
		select {
		case e.dnsSem <- struct{}{}:
			e.wg.Add(1)
			go func() {
				defer e.wg.Done()
				defer logging.Recover(ctx, "engine.dns-tcp")
				defer func() { <-e.dnsSem }()
				_ = e.forwardDNSTCP(ctx, flow, d.Payload)
			}()
			return nil
		default:
			return e.forwardDNSTCP(ctx, flow, d.Payload)
		}
	}
	return e.forwardSOCKS(ctx, flow, d)
}

func (e *Engine) forwardSOCKS(ctx context.Context, flow *udpFlow, d UDPDatagram) error {
	sess, err := e.udpSession(ctx, flow, d.Payload)
	if sess == nil {
		if err != nil && ctx.Err() == nil && flow.proxy.Type == "socks5" {
			e.rejectFailedAssociation(flow, d.Payload)
		}
		return err
	}
	// Sent outside flow.mu: the Janitor and Stop take it, and must not wait
	// for I/O.
	dst := &net.UDPAddr{IP: flow.relay.NetIP(), Port: int(flow.relay.Port)}
	if err := sess.Send(ctx, dst, d.Payload); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		e.log(logbuf.Event{Process: display(flow.proc), PID: flow.proc.PID, Proto: "UDP", Dest: flow.orig.String(), Via: flow.proxy.Name, Status: "error", Error: err.Error(), RUViaProxy: flow.ruViaProxy})
		e.failDNS(flow, d.Payload)
		return err
	}
	return nil
}

// A failed SOCKS association has no reply for the application. Signal
// the socket once per dial, never on backoff drops or retired mappings.
func (e *Engine) rejectFailedAssociation(flow *udpFlow, payload []byte) {
	if flow.orig.Port != 443 && flow.orig.Port != 853 {
		return
	}
	e.mu.Lock()
	current := e.udp[flow.key] == flow
	e.mu.Unlock()
	inj := e.injector()
	if !current || inj == nil {
		return
	}
	pkt, err := packet.BuildUDP(flow.app, flow.orig, payload)
	if err != nil {
		return
	}
	if reply := packet.RejectTransport(pkt); reply != nil {
		_ = inj.InjectInbound(reply, flow.ifIdx, flow.sub)
	}
}

// udpSession returns the flow's session and opens it when there is none. It
// returns nil when the datagram is not to be sent: the flow is closed, or
// the proxy is down and err says so (nil for a retry-window drop). flow.mu
// only guards the fields; dialMu keeps two dials of one flow apart, so the
// dial itself, which does I/O, never holds flow.mu.
func (e *Engine) udpSession(ctx context.Context, flow *udpFlow, payload []byte) (dialer.Session, error) {
	flow.dialMu.Lock()
	defer flow.dialMu.Unlock()
	flow.mu.Lock()
	closed, sess, failedAt := flow.closed, flow.sess, flow.failedAt
	flow.mu.Unlock()
	if closed || ctx.Err() != nil {
		return nil, nil
	}
	if sess != nil {
		return sess, nil
	}
	if !failedAt.IsZero() && e.now().Sub(failedAt) < udpRetry {
		e.failDNS(flow, payload)
		return nil, nil
	}
	flow.mu.Lock()
	if flow.connID == "" {
		flow.connID = logging.NewID()
		flow.created = e.now()
	}
	connID := flow.connID
	flow.mu.Unlock()
	ctx = logging.WithConnID(ctx, connID)
	procName, procPID := display(flow.proc), flow.proc.PID
	dest := flow.orig.String()
	server := logging.MaskServerAddr(flow.proxy.Address)
	logging.Debug(ctx, "tunnel", logging.EventTunnelConnectStart, "UDP flow started",
		"proto", "UDP", "proxy", flow.proxy.Name, "server", server,
		"dest", dest, "process", procName, "process_pid", procPID)
	start := time.Now()
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	sess, err := e.dial.DialUDP(dialCtx, flow.proxy)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		flow.mu.Lock()
		flow.failedAt = e.now()
		flow.mu.Unlock()
		flow.stat.fail(err.Error(), e.now())
		e.log(logbuf.Event{Process: procName, PID: procPID, Proto: "UDP", Dest: dest, Via: flow.proxy.Name, Status: "error", Error: err.Error(), RUViaProxy: flow.ruViaProxy})
		failAttrs := []any{
			"duration_ms", time.Since(start).Milliseconds(),
			"result", logging.ClassifyResult(err),
			"proto", "UDP", "proxy", flow.proxy.Name, "server", server,
			"dest", dest, "process", procName, "process_pid", procPID,
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			logging.Warn(ctx, "tunnel", logging.EventTunnelTimeout, "UDP dial timed out", failAttrs...)
		}
		logging.Error(ctx, "tunnel", logging.EventTunnelConnectFailed, "UDP flow failed", err, failAttrs...)
		e.failDNS(flow, payload)
		return nil, err
	}
	logging.Debug(ctx, "tunnel", logging.EventTunnelConnectEnd, "UDP flow established",
		"duration_ms", time.Since(start).Milliseconds(), "result", "ok",
		"proto", "UDP", "proxy", flow.proxy.Name, "server", server,
		"dest", dest, "process", procName, "process_pid", procPID)
	flow.mu.Lock()
	if flow.closed || ctx.Err() != nil {
		// Retired or stopped while dialing.
		flow.mu.Unlock()
		_ = sess.Close()
		return nil, nil
	}
	flow.sess = sess
	flow.mu.Unlock()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer logging.Recover(ctx, "engine.read-udp")
		e.readUDP(flow, sess)
	}()
	return sess, nil
}

func (e *Engine) readUDP(flow *udpFlow, sess dialer.Session) {
	defer e.retireUDP(flow)
	for {
		_, payload, err := sess.Recv(context.Background())
		if err != nil {
			return
		}
		n := int64(len(payload))
		flow.down.Add(n)
		e.bytesDown.Add(n)
		if flow.stat != nil {
			flow.stat.down.Add(n)
		}
		if flow.owner != nil {
			flow.owner.down.Add(n)
			flow.owner.lastSeen.Store(e.now().UnixMilli())
		}
		flow.touch(e.now())
		if flow.orig.Port == 53 {
			e.noteFlowDNSAnswer(payload, flow)
		}
		// A reply that cannot be built (too big for one packet) or
		// injected is lost like any UDP datagram; the flow goes on.
		_ = e.injectUDP(flow, payload)
	}
}

func (e *Engine) injectUDP(flow *udpFlow, payload []byte) error {
	inj := e.injector()
	if inj == nil {
		return nil
	}
	pkt, err := packet.BuildUDP(flow.orig, flow.app, payload)
	if err != nil {
		return err
	}
	return inj.InjectInbound(pkt, flow.ifIdx, flow.sub)
}

// A socket may close while its final queued datagrams are still draining.
func (flow *udpFlow) releaseStatsLocked() {
	if flow.stat == nil || flow.statsReleased {
		return
	}
	flow.statsReleased = true
	flow.stat.flows.Add(-1)
	if flow.owner != nil {
		flow.stat.releaseProc(flow.owner)
	}
}

func (e *Engine) retireUDP(flow *udpFlow) {
	flow.mu.Lock()
	if flow.closed {
		flow.mu.Unlock()
		return
	}
	flow.closed = true
	sess := flow.sess
	flow.sess = nil
	flow.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
	e.mu.Lock()
	if cur, ok := e.udp[flow.key]; ok && cur == flow {
		delete(e.udp, flow.key)
	}
	e.removeDrainingLocked(flow)
	dec := flow.live
	flow.live = false
	if dec {
		e.active.Add(-1)
		e.udpFlows.Add(-1)
		flow.releaseStatsLocked()
	}
	e.mu.Unlock()
	if dec {
		e.notifyFlowChange()
	}
	e.log(logbuf.Event{
		Process:    display(flow.proc),
		PID:        flow.proc.PID,
		Proto:      "UDP",
		Dest:       flow.orig.String(),
		Via:        flow.proxy.Name,
		Status:     "closed",
		BytesUp:    flow.up.Load(),
		BytesDown:  flow.down.Load(),
		Parent:     flow.parent,
		RUViaProxy: flow.ruViaProxy,
	})
	flow.mu.Lock()
	connID, created := flow.connID, flow.created
	flow.mu.Unlock()
	if connID == "" {
		return
	}
	ctx := logging.WithConnID(context.Background(), connID)
	duration := int64(0)
	if !created.IsZero() {
		duration = e.now().Sub(created).Milliseconds()
	}
	logging.Debug(ctx, "tunnel", logging.EventTunnelDisconnect, "UDP flow closed",
		"duration_ms", duration,
		"bytes_up", flow.up.Load(), "bytes_down", flow.down.Load(),
		"result", "ok", "proto", "UDP", "proxy", flow.proxy.Name,
		"server", logging.MaskServerAddr(flow.proxy.Address),
		"dest", flow.orig.String(), "process", display(flow.proc), "process_pid", flow.proc.PID)
}

// Janitor closes idle UDP flows and TCP handshakes that never completed.
func (e *Engine) Janitor(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			e.closeAll()
			return
		case <-tick.C:
			e.sweep(e.now())
		}
	}
}

// cacheAge is how often the direct/block caches age. A flow idle for one to
// two intervals is classified again on its next packet, which gives the same
// answer; the caches no longer grow with every connection the machine makes.
const cacheAge = 2 * time.Minute

func (e *Engine) sweep(now time.Time) {
	e.mu.Lock()
	if e.rotatedAt.IsZero() {
		e.rotatedAt = now
	} else if now.Sub(e.rotatedAt) >= cacheAge {
		e.rotatedAt = now
		e.directTCP.rotate()
		e.directUDP.rotate()
		e.reindexDirectUDP()
		e.blockTCP.rotate()
		e.blockUDP.rotate()
		e.closedTCP.rotate()
		e.fragDrop.rotate()
	}
	var staleTCP []*tcpFlow
	for _, f := range e.byClient {
		f.mu.Lock()
		accepted := f.conn != nil
		f.mu.Unlock()
		switch {
		case !f.closedAt.IsZero():
			if now.Sub(f.closedAt) >= tcpCloseGrace {
				staleTCP = append(staleTCP, f)
			}
		case !accepted && now.Sub(f.created) > 30*time.Second:
			staleTCP = append(staleTCP, f)
		}
	}
	var staleUDP []*udpFlow
	for _, f := range e.udp {
		last := time.Unix(0, f.last.Load())
		idle := udpIdle
		if f.orig.Port == 53 {
			idle = dnsIdle
		}
		if now.Sub(last) > idle {
			staleUDP = append(staleUDP, f)
		}
	}
	keepDraining := e.draining[:0]
	for _, f := range e.draining {
		f.mu.Lock()
		closed := f.closed
		f.mu.Unlock()
		if closed {
			continue
		}
		keepDraining = append(keepDraining, f)
		last := time.Unix(0, f.last.Load())
		idle := udpIdle
		if f.orig.Port == 53 {
			idle = dnsIdle
		}
		if now.Sub(last) > idle {
			staleUDP = append(staleUDP, f)
		}
	}
	clear(e.draining[len(keepDraining):])
	e.draining = keepDraining
	for _, f := range staleTCP {
		e.dropFlowLocked(f)
	}
	changed := e.takeFlowChangeLocked()
	e.mu.Unlock()
	if changed {
		e.notifyFlowChange()
	}
	e.direct.sweep(now)
	for _, f := range staleUDP {
		f.mu.Lock()
		sess := f.sess
		f.mu.Unlock()
		if sess != nil {
			_ = sess.Close()
		} else {
			e.retireUDP(f)
		}
	}
}

func (e *Engine) removeDrainingLocked(flow *udpFlow) {
	for i, f := range e.draining {
		if f == flow {
			last := len(e.draining) - 1
			e.draining[i] = e.draining[last]
			e.draining[last] = nil
			e.draining = e.draining[:last]
			return
		}
	}
}

func (e *Engine) closeAll() {
	e.mu.Lock()
	var udps []*udpFlow
	for _, f := range e.udp {
		udps = append(udps, f)
	}
	udps = append(udps, e.draining...)
	clear(e.draining)
	e.draining = nil
	var tcps []*tcpFlow
	for _, f := range e.byClient {
		tcps = append(tcps, f)
	}
	for _, f := range tcps {
		e.dropFlowLocked(f)
	}
	changed := e.takeFlowChangeLocked()
	e.mu.Unlock()
	if changed {
		e.notifyFlowChange()
	}
	for _, f := range udps {
		f.mu.Lock()
		sess := f.sess
		f.mu.Unlock()
		if sess != nil {
			_ = sess.Close()
		} else {
			e.retireUDP(f)
		}
	}
}

// udpFlowMatchesLocked reports whether flow still matches snap: same routing
// decision (rule or system DNS), proxy endpoint/credentials, rule stat, and
// DNS relay configuration. Callers hold e.mu.
func (e *Engine) udpFlowMatchesLocked(flow *udpFlow, snap *snapshot) bool {
	if snap == nil {
		return false
	}
	dns := flow.orig.Port == 53
	if destinationBypass(flow.orig, snap.bypassPrivate && !dns, dns) {
		return false
	}
	if e.selfPID != 0 && flow.proc.PID == e.selfPID {
		return false
	}
	var wantProxy config.Proxy
	var wantSys bool
	var wantStat *ruleStat
	if flow.proc.PID == 0 && flow.proc.Name == "" && flow.proc.Path == "" {
		if !dns || snap.sysProxy == nil {
			return false
		}
		wantProxy = *snap.sysProxy
		wantSys = true
	} else {
		dec := snap.rules.Match(flow.proc)
		if dec.Action == "" && e.auto != nil && !rules.IsSystemDNS(flow.proc.Name) && flow.proc.PID != 4 && (flow.proc.Name != "" || flow.proc.Path != "") {
			// The process reached the proxy through an auto match, not a rule
			// of its own; keep the flow while the same rule/proxy still
			// applies (see auto.go).
			if am, ok, _, _ := e.auto.lookup(flow.proc); ok && !snap.rules.IsExcluded(am.RuleIndex, flow.proc) && e.autoCompatible(snap, am) {
				dec = rules.Decision{
					Action:     am.Action,
					Proxy:      am.Proxy,
					RuleIndex:  am.RuleIndex,
					MatchKind:  rules.MatchAuto,
					Parent:     am.RuleName,
					KillSwitch: am.KillSwitch,
					TCPOnly:    am.TCPOnly,
				}
			}
		}
		globalDNS := snap.global != "" && dec.Action != "block" && (dns || flow.orig.Port == 853 || isDoHServer(flow.orig))
		dec = snap.withFallback(dec)
		if globalDNS || (dec.Action == "" && (rules.IsSystemDNS(flow.proc.Name) || flow.proc.PID == 4 || (flow.proc.Name == "" && flow.proc.Path == ""))) {
			switch {
			case dns:
				if snap.sysProxy == nil {
					return false
				}
				wantProxy = *snap.sysProxy
				wantSys = true
			case flow.orig.Port == 853 || isDoHServer(flow.orig):
				if snap.sysProxy == nil {
					return false
				}
				if snap.ruProtection {
					dstAddr := dstNetIP(flow.orig)
					if rubypass.IsYandexDNSIP(dstAddr) || rubypass.ContainsAddr(dstAddr) {
						return false
					}
				}
				wantProxy = *snap.sysProxy
				wantSys = false
			default:
				return false
			}
		} else {
			if dec.Action != "proxy" || (dec.TCPOnly && !dns) {
				return false
			}
			if !dns {
				dstAddr := dstNetIP(flow.orig)
				ruByCIDR := rubypass.ContainsAddr(dstAddr) || rubypass.IsYandexDNSIP(dstAddr)
				ruByResolved := false
				if !ruByCIDR {
					_, ruByResolved = e.lookupRUResolvedIP(dstAddr, flow.proc)
				}
				if ruByCIDR || ruByResolved {
					excluded := snap.isExcludedIP(dstAddr) || (len(snap.excludeNames) > 0 && e.isExcludedResolvedIP(dstAddr))
					if snap.ruProtection && !excluded {
						return false
					}
				}
			}
			p, ok := snap.proxies[dec.Proxy]
			if !ok {
				return false
			}
			wantProxy = p
			wantSys = false
			if dec.RuleIndex >= 0 && dec.RuleIndex < len(snap.ruleKeys) {
				wantStat = e.stats[snap.ruleKeys[dec.RuleIndex]]
			}
		}
	}
	if wantSys != flow.sys {
		return false
	}
	if wantProxy.Type != "socks5" && wantProxy.Type != "vless" && !dns {
		return false
	}
	if flow.orig.Port == 443 && snap.visionNoQUIC[wantProxy.Name] {
		return false
	}
	if !sameProxyTransport(flow.proxy, wantProxy) {
		return false
	}
	if wantStat == nil {
		wantStat = snap.globalStat
	}
	if wantStat != flow.stat {
		return false
	}
	if dns {
		if wantSys {
			return relayInDNSServers(flow.orig, flow.relay, snap.dnsServers)
		}
		dstAddr := dstNetIP(flow.orig)
		if rubypass.ContainsAddr(dstAddr) || rubypass.IsYandexDNSIP(dstAddr) {
			excluded := snap.isExcludedIP(dstAddr) || (len(snap.excludeNames) > 0 && e.isExcludedResolvedIP(dstAddr))
			if (snap.ruProtection && !excluded) || snap.dns.Mode == "proxy" {
				if isRussianAddr(flow.relay) {
					return false
				}
				return relayInForeignDNSServers(flow.relay, snap.dnsServers)
			}
			return flow.relay.Equal(flow.orig)
		}
		if snap.dns.Mode == "proxy" {
			return relayInDNSServers(flow.orig, flow.relay, snap.dnsServers)
		}
	}
	return flow.relay.Equal(flow.orig)
}

func sameProxyTransport(a, b config.Proxy) bool {
	return a.Name == b.Name &&
		a.Type == b.Type &&
		a.Address == b.Address &&
		a.Username == b.Username &&
		a.Password == b.Password &&
		a.Local == b.Local &&
		a.LocalAuthUser == b.LocalAuthUser &&
		a.LocalAuthPass == b.LocalAuthPass
}

func relayInDNSServers(orig, relay packet.Addr, servers []string) bool {
	validAny := false
	for i := range servers {
		if alt, ok := dnsRelay(servers, uint64(i)); ok {
			validAny = true
			if alt.Equal(relay) {
				return true
			}
		}
	}
	if !validAny {
		return relay.Equal(orig)
	}
	return false
}

func relayInForeignDNSServers(relay packet.Addr, servers []string) bool {
	if isRussianAddr(relay) {
		return false
	}
	hasForeign := false
	for _, s := range servers {
		if alt, ok := parseDNSServer(s); ok && !isRussianAddr(alt) {
			hasForeign = true
			if alt.Equal(relay) {
				return true
			}
		}
	}
	if hasForeign {
		return false
	}
	for _, s := range config.DefaultDNSServers {
		if alt, ok := parseDNSServer(s); ok && !isRussianAddr(alt) && alt.Equal(relay) {
			return true
		}
	}
	return false
}
