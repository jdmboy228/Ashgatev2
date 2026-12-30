// Package engine decides which packets to redirect and relays the accepted
// TCP connections and UDP payloads through the configured proxy.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/bootstrap"
	"ashgate/internal/config"
	"ashgate/internal/dialer"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/process"
	"ashgate/internal/rubypass"
	"ashgate/internal/rules"
)

// Action is what the capture loop should do with a packet.
type Action int

const (
	// ActionPass reinjects the packet unchanged.
	ActionPass Action = iota
	// ActionModified reinjects the rewritten packet.
	ActionModified
	// ActionDrop discards the packet.
	ActionDrop
	// ActionUDP forwards the payload through the proxy and does not reinject.
	ActionUDP
	// ActionUnknown asks the capture loop to hold the packet briefly and retry.
	ActionUnknown
)

// Meta is capture metadata needed to inject a reply later.
type Meta struct {
	IfIdx    uint32
	SubIfIdx uint32
}

// Result is the classification of one packet.
type Result struct {
	Action          Action
	Inbound         bool
	IfIdx           uint32
	SubIfIdx        uint32
	UDP             *UDPDatagram
	sendRST         bool
	rejectTransport bool
}

// UDPDatagram is a proxied UDP payload. The capture loop passes it to ForwardUDP.
type UDPDatagram struct {
	Key       udpKey
	App       packet.Addr
	OrigDst   packet.Addr
	RelayDst  packet.Addr
	Payload   []byte
	IfIdx     uint32
	SubIfIdx  uint32
	ProxyName string
	Process   string
	PID       uint32
	flow      *udpFlow
}

type tcpKey struct {
	Src packet.Addr
	Dst packet.Addr
}

type udpKey struct {
	Src packet.Addr
	Dst packet.Addr
}

// Resolver maps a local endpoint to the owning process.
type Resolver interface {
	Lookup(proto uint8, src packet.Addr) (rules.Process, bool)
}

// liveResolver also answers without sockets that already closed; see
// process.Resolver.LookupLive. A packet that starts a flow uses it.
type liveResolver interface {
	LookupLive(proto uint8, src packet.Addr) (rules.Process, bool)
}

// ownerResolver is process.Resolver: start as for liveResolver, and before
// the last try (final) it never waits for the IP Helper tables.
type ownerResolver interface {
	Owner(proto uint8, src packet.Addr, start process.Start, final bool) (rules.Process, bool)
}

// exitChecker reports whether a process that owns a proxied TCP flow has
// already exited.
type exitChecker interface {
	ProcessExited(pid uint32, started int64) bool
}

// Allocator reserves a local port used as the source of a redirected TCP handshake.
type Allocator interface {
	Reserve(ver int) (port uint16, release func(), err error)
}

// Injector delivers a locally generated reply to the operating system.
type Injector interface {
	InjectInbound(pkt []byte, ifIdx, subIfIdx uint32) error
}

// Options overrides production dependencies. Zero values use the defaults.
type Options struct {
	Resolver Resolver
	Alloc    Allocator
	Dialer   dialer.Dialer
	Logs     *logbuf.Buffer
	Injector Injector
	SelfPID  uint32
	Now      func() time.Time
	SkipSelf bool
	// Inspector enables the auto matcher (see auto.go). When nil the matcher
	// is not created and the engine behaves as before.
	Inspector AutoInspector
	// Snapshot supplies the process list to the auto matcher; nil uses
	// process.Snapshot. Tests replace it.
	Snapshot func() []rules.Process
	// AutoRefresh is how often the auto matcher re-reads the process list;
	// zero uses defaultAutoRefresh. Tests shorten it.
	AutoRefresh time.Duration
	// OnKillSwitchTarget is called once per unique executable path when a
	// process matches a proxy rule with KillSwitch enabled (in the packet
	// path or via the auto matcher).
	OnKillSwitchTarget func(path string)
}

// Engine is safe for one packet goroutine plus the accept and UDP goroutines.
type Engine struct {
	logs     *logbuf.Buffer
	alloc    Allocator
	dial     dialer.Dialer
	resolver Resolver
	now      func() time.Time
	selfPID  uint32
	verbose  atomic.Bool

	snap atomic.Pointer[snapshot]
	// Hostname cache for RefreshBypass.
	bypassMu    sync.Mutex
	bypassHosts map[string][]net.IP
	inj         atomic.Pointer[Injector]
	// noRelay6 is set when the IPv6 relay could not listen; see
	// DisableIPv6Relay. relay6Logged keeps its log to one line.
	noRelay6     atomic.Bool
	relay6Logged atomic.Bool

	mu       sync.Mutex
	byClient map[tcpKey]*tcpFlow
	byAlloc  map[allocKey]*tcpFlow
	// directTCP and directUDP cache direct decisions with the unmatched
	// program behind them (nil for an explicit direct rule), so their bytes
	// keep counting; see direct.go.
	directTCP ageMap[tcpKey, *directProcEntry]
	directUDP ageMap[udpKey, *directProcEntry]
	// directPorts indexes directUDP by source port; see udpport.go.
	directPorts map[uint16]map[udpKey]struct{}
	// direct lists the programs whose traffic went direct without a rule.
	direct   directTracker
	blockTCP ageSet[tcpKey]
	blockUDP ageSet[udpKey]
	// closedTCP holds the app side of proxied TCP flows that ended. Their
	// last packets (FIN, ACK, keepalives, retransmits) often come after the
	// relay closed and after the app exited, when the owner can no longer
	// be found; passing them would send the app's own address to the
	// server directly. Apply keeps it; a new SYN from the address clears it.
	closedTCP ageSet[tcpKey]
	// fragDrop remembers datagrams whose first fragment was dropped, so
	// their later fragments (which carry no ports) are dropped too instead
	// of reaching the destination directly.
	fragDrop ageSet[fragKey]
	// fragHeld remembers datagrams whose first fragment is held for the
	// owner lookup: their later fragments wait for its decision.
	fragHeld ageSet[fragKey]
	udp      map[udpKey]*udpFlow
	// draining holds detached UDP flows whose source port was closed; already
	// queued datagrams finish forwarding while new packets on the port are
	// re-decided. sweep and closeAll retire them.
	draining []*udpFlow
	// unknownUDP remembers UDP flows dropped for want of a program. Their
	// next packets skip the hold (a stream of them would fill the capture
	// loop's queue) but are still looked up, so once the owner is known
	// they follow its rule. unknownRot is when it last aged.
	unknownUDP ageSet[udpKey]
	unknownRot time.Time
	// unknownDrops counts packets of no known program dropped since the
	// last log line about them, written at unknownLogAt.
	unknownDrops int
	unknownLogAt time.Time
	// parseDrops and parseLogAt do the same for packets that do not parse.
	parseDrops int
	parseLogAt time.Time
	// stats are per-rule counters keyed by RuleKey.
	stats    map[string]*ruleStat
	statList atomic.Pointer[[]ruleStatEntry]
	// rotatedAt is when the direct/block caches last aged; see sweep.
	rotatedAt time.Time

	dnsSem chan struct{}
	wg     sync.WaitGroup
	// relays is how TCP relays go per proxy; see RelayHealth.
	relays relayBook

	active     atomic.Int64
	tcpFlows   atomic.Int64
	udpFlows   atomic.Int64
	bytesUp    atomic.Int64
	bytesDown  atomic.Int64
	ruleErrGen atomic.Uint64
	dnsRR      atomic.Uint64

	onFlowChange      atomic.Pointer[func()]
	pendingFlowChange bool

	// auto attributes the processes rules cover indirectly (see auto.go). It
	// is nil unless Options.Inspector was set.
	auto *autoMatcher

	// Structured logging. The limiters are nil while no process logger exists,
	// so the packet path builds no keys and allocates nothing (see logDecision).
	routingRL *logging.RateLimiter
	dnsRL     *logging.RateLimiter
	stopLog   func()
	// logClosed keeps startLogging from restarting the summarizer after Close.
	logClosed atomic.Bool
	// logMu guards stopLog, which Apply and Close touch outside the packet
	// path, and routingMeta. The limiter fields themselves are guarded by e.mu
	// (see startLogging). Lock order is e.mu -> e.logMu: logDecision runs under
	// e.mu, emitRoutingSummary on the limiter goroutine takes only e.logMu.
	logMu sync.Mutex
	// processSeen holds the process instances already announced; e.mu guards
	// it (see logProcessDiscovered).
	processSeen map[procKey]struct{}
	// routingMeta carries the latest context (process, rule, proxy, destination)
	// of each routing tuple, so the summary that replaces the suppressed
	// decisions still says where the traffic went. logMu guards it; the map is
	// bounded like the rate limiter (see noteRoutingMeta).
	routingMeta map[string]routingSummaryMeta
	// appliedCfgHash is the SHA-256 of the JSON form of the config whose Apply
	// was logged, so a repeated Apply of the same routing configuration reports
	// once without retaining plaintext proxy secrets in RAM. e.mu guards it.
	appliedCfgHash [32]byte
	appliedCfgSet  bool

	// ksTargetCb is notified when a process matches a proxy rule with
	// KillSwitch enabled; ksNotified deduplicates by lower-case path under e.mu.
	ksTargetCb atomic.Pointer[func(string)]
	ksNotified map[string]struct{}

	// RU traffic protection stats, resolved domain IP caches, and
	// rate limiting / one-time download-child notices.
	ruStats            ruStatsTracker
	excludedIPs        excludedIPCache
	ruResolved         *rubypass.ResolvedIPCache
	ruRL               *logging.RateLimiter
	downloadNoticeSeen map[pidKey]struct{}
	sysDNS             sysDNSHealthTracker

	// pendingDecision and pendingProc buffer structured-log emission until
	// HandlePacket releases e.mu, keeping mutex hold time minimal.
	pendingDecision pendingDecisionLog
	pendingProc     rules.Process
	hasPendingProc  bool
}

type pendingDecisionLog struct {
	set     bool
	proto   uint8
	dst     packet.Addr
	proc    rules.Process
	dec     rules.Decision
	ruleKey string
	action  string
	reason  string
}

// routingSummaryMeta is the latest context of one (process, rule, action)
// routing tuple. The key itself holds the same identity fields; the
// destination is what the log reader needs and what a key cannot carry.
type routingSummaryMeta struct {
	process    string
	processPID uint32
	proto      string
	ruleKey    string
	action     string
	proxy      string
	dst        packet.Addr
}

type fragKey struct {
	src, dst packet.Addr // ports zero
	id       uint32
}

func fragOf(h *packet.Header) fragKey {
	k := fragKey{src: h.Src, dst: h.Dst, id: h.FragID}
	k.src.Port, k.dst.Port = 0, 0
	return k
}

// dropFragment records h's datagram when h is a first fragment.
func (e *Engine) dropFragment(h *packet.Header) {
	if h.Frag {
		e.fragDrop.add(fragOf(h))
	}
}

type allocKey struct {
	ver  int
	port uint16
}

type snapshot struct {
	rules          *rules.Set
	proxies        map[string]config.Proxy
	visionNoQUIC   map[string]bool
	dns            config.DNS
	udpUnsupported string
	bypassPrivate  bool
	relay4         packet.Addr
	relay6         packet.Addr
	// ruleKeys maps a rule index to its RuleKey.
	ruleKeys []string
	// dnsServers is where proxied queries go (dns.servers or defaults).
	dnsServers []string
	// sysProxy carries system DNS (see dns.go); nil leaves it alone.
	sysProxy *config.Proxy
	// bypassNames resolve with the provider's DNS even in system DNS.
	bypassNames nameSet
	// ruBypassNames holds effective RU/direct bypass domains (without local
	// suffixes) for DNS answer IP classification.
	ruBypassNames excludeNameSet
	// excludeNames override bypassNames so excluded domains resolve via tunnel.
	excludeNames excludeNameSet
	// excludePrefixes override RU IP bypass so excluded IPs/CIDRs stay on proxy.
	excludePrefixes []netip.Prefix
	// ruProtection enables RU IP/domain/DoH protection.
	ruProtection bool
	// strict is set when an enabled rule sends a program through a proxy.
	// A packet whose program stays unknown may then be that program's, and
	// is dropped instead of sent direct.
	strict     bool
	global     string
	globalStat *ruleStat
	servers    atomic.Pointer[map[packet.Addr]struct{}]
}

// New compiles cfg and returns an engine. The relay addresses come from cfg.
func New(cfg *config.Config, opt Options) (*Engine, error) {
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	e := &Engine{
		logs:       opt.Logs,
		alloc:      opt.Alloc,
		dial:       opt.Dialer,
		resolver:   opt.Resolver,
		now:        opt.Now,
		byClient:   map[tcpKey]*tcpFlow{},
		byAlloc:    map[allocKey]*tcpFlow{},
		directTCP:  newAgeMap[tcpKey, *directProcEntry](),
		directUDP:  newAgeMap[udpKey, *directProcEntry](),
		blockTCP:   newAgeSet[tcpKey](),
		blockUDP:   newAgeSet[udpKey](),
		closedTCP:  newAgeSet[tcpKey](),
		fragDrop:   newAgeSet[fragKey](),
		fragHeld:   newAgeSet[fragKey](),
		unknownUDP: newAgeSet[udpKey](),
		udp:        map[udpKey]*udpFlow{},
		dnsSem:     make(chan struct{}, httpDNSParallel),
		stats:      map[string]*ruleStat{},
		ruResolved: rubypass.NewResolvedIPCacheWithOptions(rubypass.ResolvedIPCacheOptions{
			MaxEntries: rubypass.MaxResolvedIPs,
			MinTTL:     0,
			ZeroTTL:    rubypass.ResolvedIPMinTTL,
			MaxTTL:     rubypass.ResolvedIPMaxTTL,
		}),
		ruRL: logging.NewRateLimiter(logRateWindow, logRateKeys),
	}
	e.direct.init()
	if e.alloc == nil {
		e.alloc = OSAllocator{}
	}
	if e.dial == nil {
		e.dial = dialer.Net{}
	}
	if e.now == nil {
		e.now = time.Now
	}
	if opt.SelfPID != 0 {
		e.selfPID = opt.SelfPID
	} else if !opt.SkipSelf {
		e.selfPID = uint32(os.Getpid())
	}
	if opt.Injector != nil {
		e.SetInjector(opt.Injector)
	}
	if opt.OnKillSwitchTarget != nil {
		e.SetOnKillSwitchTarget(opt.OnKillSwitchTarget)
	}
	e.startLogging()
	if err := e.Apply(cfg); err != nil {
		e.Close()
		return nil, err
	}
	if opt.Inspector != nil {
		e.auto = newAutoMatcher(opt.Inspector, opt.Snapshot, opt.AutoRefresh, e.onAutoMatchAdded)
		if snap := e.snap.Load(); snap != nil {
			e.auto.configure(cfg.EffectiveRules(), snap.rules, snap.ruleKeys)
		}
	}
	return e, nil
}

// Close stops the auto matcher and the structured-logging summarizer. It is
// safe to call more than once and safe when neither was ever created.
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.logClosed.Store(true)
	e.logMu.Lock()
	stop := e.stopLog
	e.stopLog = nil
	e.logMu.Unlock()
	if stop != nil {
		stop()
	}
	if e.auto != nil {
		e.auto.stop()
	}
}

// AutoMatches copies the processes the auto matcher currently attributes to
// rules. It is empty when no inspector was configured.
func (e *Engine) AutoMatches() []AutoMatch {
	if e == nil || e.auto == nil {
		return nil
	}
	t := e.auto.table()
	if t == nil || len(t.byPID) == 0 {
		return nil
	}
	out := make([]AutoMatch, 0, len(t.byPID))
	for _, am := range t.byPID {
		out = append(out, am)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RuleIndex != out[j].RuleIndex {
			return out[i].RuleIndex < out[j].RuleIndex
		}
		if out[i].Proc.PID != out[j].Proc.PID {
			return out[i].Proc.PID < out[j].Proc.PID
		}
		return out[i].Proc.Started < out[j].Proc.Started
	})
	return out
}

// onAutoMatchAdded forgets what the caches said about a process that just
// became routed, so its DIRECT row disappears and the next packet follows
// the rule. The address caches are cleared whole: they are small, hold no
// process key, and the packet path will refill them.
func (e *Engine) onAutoMatchAdded(am AutoMatch) {
	if e == nil {
		return
	}
	var ksFn func(string)
	var ksPath string
	e.mu.Lock()
	e.directTCP.clear()
	e.directUDP.clear()
	e.directPorts = nil
	e.direct.pruneKey(autoProcKey(am.Proc))
	if am.Action == "proxy" && am.KillSwitch && am.Proc.Path != "" {
		ksFn, ksPath = e.noteKillTargetLocked(am.Proc.Path)
	}
	e.mu.Unlock()
	if ksFn != nil {
		ksFn(ksPath)
	}
}

// autoCompatible reports that am still names the same rule in snap. The table
// can lag one Apply behind, and an index that no longer points at the same
// rule must not route traffic by its old action.
func (e *Engine) autoCompatible(snap *snapshot, am AutoMatch) bool {
	if snap == nil {
		return false
	}
	if am.RuleIndex < 0 || am.RuleIndex >= len(snap.ruleKeys) {
		return false
	}
	key := snap.ruleKeys[am.RuleIndex]
	if key == "" || am.RuleKey == "" {
		return true
	}
	return key == am.RuleKey
}

// SetInjector installs the reply path used by UDP.
func (e *Engine) SetInjector(inj Injector) {
	e.inj.Store(&inj)
}

// SetOnKillSwitchTarget installs a callback invoked once per unique executable
// path when a process matches a proxy rule with KillSwitch enabled.
func (e *Engine) SetOnKillSwitchTarget(fn func(path string)) {
	if e == nil {
		return
	}
	e.ksTargetCb.Store(&fn)
}

func (e *Engine) killSwitchTargetCallback() func(path string) {
	p := e.ksTargetCb.Load()
	if p == nil || *p == nil {
		return nil
	}
	return *p
}

// noteKillTargetLocked records path if not yet notified for the current
// configuration and returns (fn, path) to invoke after releasing e.mu.
// Caller holds e.mu.
func (e *Engine) noteKillTargetLocked(path string) (func(string), string) {
	fn := e.killSwitchTargetCallback()
	if fn == nil {
		return nil, ""
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, ""
	}
	key := strings.ToLower(path)
	if e.ksNotified == nil {
		e.ksNotified = make(map[string]struct{}, 16)
	} else if _, ok := e.ksNotified[key]; ok {
		return nil, ""
	} else if len(e.ksNotified) >= maxKSNotified {
		clear(e.ksNotified)
	}
	e.ksNotified[key] = struct{}{}
	return fn, path
}

// Wait blocks until background UDP reader and DNS-over-TCP goroutines exit.
// Callers must stop submitting new ForwardUDP work and cancel the session
// context before calling Wait.
func (e *Engine) Wait() {
	if e == nil {
		return
	}
	e.wg.Wait()
}

func (e *Engine) injector() Injector {
	p := e.inj.Load()
	if p == nil || *p == nil {
		return nil
	}
	return *p
}

// Apply installs a new rule set. Changing the global route closes old flows.
// Ordinary edits preserve established TCP connections.
func (e *Engine) Apply(cfg *config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	snap, err := compile(cfg)
	if err != nil {
		return err
	}
	e.verbose.Store(strings.EqualFold(cfg.Log.Level, "debug"))
	// A JSON snapshot of the config detects a repeated Apply: the window starts
	// a session (engine.New applies the config) and then applies the same
	// config again. The fields that differ between runs (Proxy.Local, its
	// auth) are json:"-", and encoding/json sorts map keys, so equal
	// configurations marshal to equal bytes. Only the log is skipped; the
	// config is still applied.
	loggingOn := logging.Default() != nil
	var sigHash [32]byte
	var sigErr error
	if loggingOn {
		var sig []byte
		sig, sigErr = json.Marshal(cfg)
		if sigErr == nil {
			sigHash = sha256.Sum256(sig)
		}
		clear(sig)
	}
	e.mu.Lock()
	// Under e.mu: the packet path reads the limiter fields without a lock.
	e.startLogging()
	changed := loggingOn && (sigErr != nil || !e.appliedCfgSet || e.appliedCfgHash != sigHash)
	if loggingOn {
		if sigErr == nil {
			e.appliedCfgHash = sigHash
			e.appliedCfgSet = true
		} else {
			e.appliedCfgSet = false
		}
	}
	prevSnap := e.snap.Load()
	// Publish the new route and invalidate old NAT mappings under the same lock.
	switchRoute := prevSnap != nil && (prevSnap.global != snap.global || (snap.global != "" && !sameProxyTransport(prevSnap.proxies[snap.global], snap.proxies[snap.global])))
	if snap.global != "" {
		if prevSnap != nil && !switchRoute {
			snap.globalStat = prevSnap.globalStat
		} else {
			snap.globalStat = &ruleStat{generation: globalGeneration.Add(1), procs: make(map[string]*subProcStat)}
		}
	}
	e.snap.Store(snap)
	if switchRoute {
		for _, f := range e.byClient {
			e.closeFlowLocked(f)
		}
	}
	if prevSnap == nil || !sameExcludeNames(prevSnap.excludeNames, snap.excludeNames) {
		e.excludedIPs.clear()
	}
	if prevSnap == nil || prevSnap.ruProtection != snap.ruProtection ||
		!sameExcludeNames(prevSnap.ruBypassNames, snap.ruBypassNames) ||
		!sameExcludeNames(prevSnap.excludeNames, snap.excludeNames) {
		e.ruResolved.Clear()
	}
	if systemDNSConfigChanged(prevSnap, snap) {
		e.sysDNS.reset()
	}
	clear(e.ksNotified)
	e.directTCP = newAgeMap[tcpKey, *directProcEntry]()
	e.directUDP = newAgeMap[udpKey, *directProcEntry]()
	e.directPorts = nil
	e.blockTCP = newAgeSet[tcpKey]()
	e.blockUDP = newAgeSet[udpKey]()
	e.unknownUDP = newAgeSet[udpKey]()
	// Prune under e.mu after publishing snap and clearing direct caches so no
	// concurrent decide() on the old snapshot can re-insert a matched program.
	// Lock order (e.mu -> direct.mu) matches decide() -> direct.record().
	e.direct.pruneMatched(snap.rules, snap.global != "")
	var stale []*udpFlow
	if switchRoute {
		stale = e.draining
		e.draining = nil
	}
	for k, f := range e.udp {
		f.mu.Lock()
		failed := f.sess == nil && !f.failedAt.IsZero()
		closed := f.closed
		f.mu.Unlock()
		if switchRoute || failed || !e.udpFlowMatchesLocked(f, snap) {
			delete(e.udp, k)
			stale = append(stale, f)
			if f.sys && !closed && snap.dns.SystemTunnel() && snap.sysProxy != nil && f.proxy.Name == snap.sysProxy.Name {
				e.sysDNS.expectStaleClose(sysUDPEventKey{
					process: display(f.proc),
					pid:     f.proc.PID,
					dest:    f.orig.String(),
					via:     f.proxy.Name,
				})
			}
		}
	}
	flowChanged := e.takeFlowChangeLocked()
	e.mu.Unlock()
	if flowChanged {
		e.notifyFlowChange()
	}
	for _, f := range stale {
		e.retireUDP(f)
	}
	// Outside e.mu: configure wakes the matcher, whose callback takes e.mu.
	if e.auto != nil {
		e.auto.configure(cfg.EffectiveRules(), snap.rules, snap.ruleKeys)
	}
	if changed {
		e.logConfigApply(cfg)
	}
	return nil
}

// Active is the number of proxied TCP and UDP flows.
func (e *Engine) Active() int64 { return e.active.Load() }

// FlowCounts splits the active proxied flows by protocol.
func (e *Engine) FlowCounts() (tcp, udp int) {
	if e == nil {
		return 0, 0
	}
	return int(e.tcpFlows.Load()), int(e.udpFlows.Load())
}

// SetOnFlowChange installs a non-blocking callback invoked strictly after
// Engine's mutex is released whenever a proxied TCP or UDP flow opens or
// closes.
func (e *Engine) SetOnFlowChange(fn func()) {
	if e == nil {
		return
	}
	if fn == nil {
		e.onFlowChange.Store(nil)
		return
	}
	e.onFlowChange.Store(&fn)
}

func (e *Engine) notifyFlowChange() {
	if p := e.onFlowChange.Load(); p != nil && *p != nil {
		(*p)()
	}
}

func (e *Engine) takeFlowChangeLocked() bool {
	changed := e.pendingFlowChange
	e.pendingFlowChange = false
	return changed
}

// Traffic is the bytes relayed since the engine was created.
func (e *Engine) Traffic() (up, down int64) {
	if e == nil {
		return 0, 0
	}
	return e.bytesUp.Load(), e.bytesDown.Load()
}

// lookupIP resolves proxy host names with DoH (see internal/bootstrap), so
// the provider's DNS never sees them; tests count the calls.
var lookupIP = func(ctx context.Context, _, host string) ([]net.IP, error) {
	return bootstrap.Default.LookupIP(ctx, host)
}

// RefreshBypass resolves the proxies' host names. A connection to a proxy
// server's IP:port whose program is unknown passes direct: it is almost
// surely Ashgate's own, whose socket event was missed (a known Ashgate
// socket passes by its PID). Only IP:port, and only for an unknown
// program: a VLESS server behind a CDN shares its IP with other sites, and
// a routed program's connection to them follows its rule.
func (e *Engine) RefreshBypass(ctx context.Context) {
	e.bypassMu.Lock()
	defer e.bypassMu.Unlock()
	snap := e.snap.Load()
	if snap == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m := map[packet.Addr]struct{}{}
	nextHosts := make(map[string][]net.IP)
	resolved := make(map[string][]net.IP)
	for _, p := range snap.proxies {
		host, portStr, err := net.SplitHostPort(p.Address)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			m[packet.FromIP(ip, uint16(port))] = struct{}{}
			continue
		}
		key := strings.ToLower(host)
		ips, ok := resolved[key]
		if !ok {
			ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
			got, err := lookupIP(ctx2, "ip", host)
			cancel()
			if err == nil && len(got) > 0 {
				ips = append([]net.IP(nil), got...)
			} else if prev := e.bypassHosts[key]; len(prev) > 0 {
				ips = prev
			}
			resolved[key] = ips
			if len(ips) > 0 {
				nextHosts[key] = ips
			}
		}
		for _, ip := range ips {
			m[packet.FromIP(ip, uint16(port))] = struct{}{}
		}
	}
	e.bypassHosts = nextHosts
	snap.servers.Store(&m)
}

// proxyServer reports dst as a proxy server's IP:port; see RefreshBypass.
func (e *Engine) proxyServer(dst packet.Addr) bool {
	m := e.snap.Load().servers.Load()
	if m == nil {
		return false
	}
	_, ok := (*m)[dst]
	return ok
}

// DisableIPv6Relay is for when the IPv6 relay could not listen: another
// program may hold its port, and routed IPv6 TCP would be handed to it.
// Such connections are dropped instead; programs then use IPv4.
func (e *Engine) DisableIPv6Relay() { e.noRelay6.Store(true) }

func compile(cfg *config.Config) (*snapshot, error) {
	r4, err := parseRelay(cfg.Relay.TCP4, 4)
	if err != nil {
		return nil, err
	}
	r6, err := parseRelay(cfg.Relay.TCP6, 6)
	if err != nil {
		return nil, err
	}
	keys := make([]string, len(cfg.Rules))
	for i, r := range cfg.Rules {
		keys[i] = RuleKey(r.Process)
	}
	visionNoQUIC := make(map[string]bool)
	proxies := make(map[string]config.Proxy, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		if p.Type == "vless" {
			// The engine only dials the local VLESS bridge (Local/LocalAuth*);
			// drop upstream VLESS secrets and share links from the live snapshot.
			// Plain Vision refuses UDP/443 inside Xray. Keep just that
			// capability before removing credentials from the snapshot.
			if p.VLESS != nil && p.VLESS.DialFlow() == "xtls-rprx-vision" {
				visionNoQUIC[p.Name] = true
			}
			p.Link = ""
			p.VLESS = nil
			p.LocalUser = ""
			p.LocalPass = ""
			p.Sub = nil
		}
		proxies[p.Name] = p
	}
	strict := cfg.GlobalProxy != ""
	for _, r := range cfg.EffectiveRules() {
		if r.IsEnabled() && r.Action == "proxy" {
			strict = true
		}
	}
	snap := &snapshot{
		rules:           rules.Compile(cfg.EffectiveRules()),
		proxies:         proxies,
		visionNoQUIC:    visionNoQUIC,
		dns:             cfg.DNS,
		udpUnsupported:  cfg.UDPUnsupported,
		global:          cfg.GlobalProxy,
		bypassPrivate:   cfg.BypassPrivate || cfg.GlobalProxy != "",
		relay4:          r4,
		relay6:          r6,
		ruleKeys:        keys,
		dnsServers:      cfg.DNS.ProxyDNSServers(),
		bypassNames:     newNameSet(cfg.EffectiveBypassDomains()),
		ruBypassNames:   newExcludeNameSet(cfg.EffectiveBypassDomains()),
		excludeNames:    newExcludeNameSet(cfg.ExcludedBypassDomains()),
		excludePrefixes: cfg.ExcludedBypassPrefixes(),
		ruProtection:    cfg.RUProtectionEnabled(),
		strict:          strict,
	}
	// Publish literal endpoints with the route, before async hostname refresh.
	endpoints := make(map[packet.Addr]struct{})
	for _, p := range proxies {
		if addr, err := netip.ParseAddrPort(p.Address); err == nil {
			endpoints[packet.FromIP(addr.Addr().AsSlice(), addr.Port())] = struct{}{}
		}
	}
	snap.servers.Store(&endpoints)
	if snap.global != "" {
		p := proxies[snap.global]
		snap.sysProxy = &p
		snap.dns.Mode = "proxy"
		snap.dns.SystemResolver = "tunnel"
		snap.dns.SystemResolverProxy = snap.global
		snap.udpUnsupported = "block"
	} else if p, ok := systemProxy(cfg, proxies); ok {
		snap.sysProxy = &p
	}
	return snap, nil
}

func parseRelay(addr string, ver int) (packet.Addr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return packet.Addr{}, err
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		return packet.Addr{}, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return packet.Addr{}, errors.New("relay address must be an IP")
	}
	a := packet.FromIP(ip, uint16(port))
	if ver == 4 && a.Len != 4 {
		return packet.Addr{}, errors.New("relay tcp4 must be ipv4")
	}
	if ver == 6 && a.Len != 16 {
		return packet.Addr{}, errors.New("relay tcp6 must be ipv6")
	}
	return a, nil
}

// HandlePacket classifies one IPv4 or IPv6 packet.
// final is set when the capture loop has already held the packet and must decide.
func (e *Engine) HandlePacket(pkt []byte, meta Meta, final bool) Result {
	var h packet.Header
	if err := packet.Parse(pkt, &h); err != nil {
		// The filter only takes TCP and UDP, so this is one whose headers
		// do not parse. With proxy rules it may be a routed program's and
		// is dropped (CI saw the DNS client's lookups leave in plain text
		// while such packets passed). The log says what it was.
		if snap := e.snap.Load(); snap != nil && snap.strict {
			e.mu.Lock()
			e.parseDropLocked(pkt, err)
			e.mu.Unlock()
			return Result{Action: ActionDrop}
		}
		return Result{Action: ActionPass}
	}
	if snap := e.snap.Load(); snap != nil && snap.global != "" && (h.Frag || h.L4Off == 0) {
		return Result{Action: ActionDrop}
	}
	if h.L4Off == 0 {
		return e.laterFragment(&h, final)
	}
	e.mu.Lock()
	if res, done := e.fastPath(pkt, &h); done {
		e.firstFragmentLocked(&h, res.Action)
		flowChanged := e.takeFlowChangeLocked()
		e.mu.Unlock()
		if flowChanged {
			e.notifyFlowChange()
		}
		return res
	}
	again := !final && h.Proto == packet.ProtoUDP && e.unknownUDP.has(udpKey{Src: h.Src, Dst: h.Dst})
	flowChanged := e.takeFlowChangeLocked()
	e.mu.Unlock()
	if flowChanged {
		e.notifyFlowChange()
	}

	var proc rules.Process
	found := false
	if e.resolver != nil {
		proc, found = e.lookup(&h, final)
	}

	var ksFn func(string)
	var ksPath string
	var pdec pendingDecisionLog
	var pproc rules.Process
	var hasPProc bool
	e.mu.Lock()
	res, done := e.fastPath(pkt, &h)
	if !done {
		res, ksFn, ksPath = e.decide(pkt, &h, meta, proc, found, final || again)
	}
	e.firstFragmentLocked(&h, res.Action)
	if e.pendingDecision.set {
		pdec = e.pendingDecision
		e.pendingDecision = pendingDecisionLog{}
	}
	if e.hasPendingProc {
		pproc = e.pendingProc
		e.pendingProc = rules.Process{}
		e.hasPendingProc = false
		hasPProc = true
	}
	flowChanged = e.takeFlowChangeLocked()
	e.mu.Unlock()
	if flowChanged {
		e.notifyFlowChange()
	}
	if hasPProc {
		logging.Debug(context.Background(), "process", logging.EventProcessDiscover,
			"process discovered",
			"process", display(pproc), "path", pproc.Path, "process_pid", pproc.PID, "ppid", pproc.PPID)
	}
	if pdec.set {
		e.emitDecisionLog(pdec)
	}
	if ksFn != nil {
		ksFn(ksPath)
	}
	if res.rejectTransport {
		res.rejectTransport = false
		if inj := e.injector(); inj != nil {
			if reply := packet.RejectTransport(pkt); reply != nil {
				_ = inj.InjectInbound(reply, meta.IfIdx, meta.SubIfIdx)
			}
		}
	}
	if res.sendRST {
		res.sendRST = false
		if inj := e.injector(); inj != nil {
			if rst, err := packet.BuildRST(h.Dst, h.Src, h.Ack); err == nil {
				_ = inj.InjectInbound(rst, meta.IfIdx, meta.SubIfIdx)
			}
		}
	}
	return res
}

// lookup finds the program of the packet's socket. A packet that starts a
// flow (a TCP SYN, any UDP) is never credited to a socket that already
// closed: its port may be another program's by now, whose event is still
// on the way. The last packets of a connection keep the closed socket's
// owner for a while. UDP other than DNS is the exception for a moment: a
// program that sends one datagram and closes has its socket closed by the
// time the packet is decided, and dropping it for that would lose syslog,
// STUN and NTP.
func (e *Engine) lookup(h *packet.Header, final bool) (rules.Process, bool) {
	start := process.Continuing
	switch {
	case h.Proto == packet.ProtoUDP && h.Dst.Port != 53:
		start = process.NewDatagram
	case h.Proto == packet.ProtoUDP, h.SYN && !h.ACK:
		start = process.NewFlow
	}
	switch r := e.resolver.(type) {
	case ownerResolver:
		return r.Owner(h.Proto, h.Src, start, final)
	case liveResolver:
		if start != process.Continuing {
			return r.LookupLive(h.Proto, h.Src)
		}
	}
	return e.resolver.Lookup(h.Proto, h.Src)
}

// laterFragment decides a fragment without ports. It is dropped when its
// first fragment was, or it would reach the destination directly, and it
// waits while the first one is held.
func (e *Engine) laterFragment(h *packet.Header, final bool) Result {
	if !h.Frag {
		return Result{Action: ActionPass}
	}
	k := fragOf(h)
	e.mu.Lock()
	drop := e.fragDrop.has(k)
	held := !drop && e.fragHeld.has(k)
	e.mu.Unlock()
	switch {
	case drop:
		return Result{Action: ActionDrop}
	case held && !final:
		return Result{Action: ActionUnknown}
	case held:
		if snap := e.snap.Load(); snap != nil && snap.strict {
			return Result{Action: ActionDrop}
		}
	}
	return Result{Action: ActionPass}
}

// firstFragmentLocked notes whether h, when a first fragment, is held.
func (e *Engine) firstFragmentLocked(h *packet.Header, a Action) {
	if !h.Frag {
		return
	}
	if a == ActionUnknown {
		if e.fragHeld.len() >= maxFragHeld {
			e.fragHeld.rotate()
		}
		e.fragHeld.add(fragOf(h))
	} else {
		e.fragHeld.del(fragOf(h))
	}
}

func (e *Engine) fastPath(pkt []byte, h *packet.Header) (Result, bool) {
	snap := e.snap.Load()
	if snap == nil {
		return Result{Action: ActionPass}, true
	}
	if h.Proto == packet.ProtoTCP {
		if res, ok := e.tcpReturn(pkt, h, snap); ok {
			return res, true
		}
		key := tcpKey{Src: h.Src, Dst: h.Dst}
		if h.SYN && !h.ACK {
			if flow := e.byClient[key]; flow != nil && flow.closedAt.IsZero() {
				return e.rewriteForward(pkt, h, flow, snap), true
			}
			if flow := e.byClient[key]; flow != nil {
				e.dropFlowLocked(flow)
			}
			e.directTCP.del(key)
			e.blockTCP.del(key)
			e.closedTCP.del(key)
		} else if flow := e.byClient[key]; flow != nil {
			return e.rewriteForward(pkt, h, flow, snap), true
		} else if e.closedTCP.has(key) {
			return Result{Action: ActionDrop}, true
		} else if dp, ok := e.directTCP.get(key); ok {
			if dp != nil && dp.evicted.Load() {
				e.directTCP.del(key)
				return Result{}, false
			}
			if dp != nil {
				dp.addBytes(int64(len(pkt)), e.now().UnixMilli())
			}
			return Result{Action: ActionPass}, true
		} else if e.blockTCP.has(key) {
			return Result{Action: ActionDrop}, true
		}
	}
	if h.Proto == packet.ProtoUDP {
		key := udpKey{Src: h.Src, Dst: h.Dst}
		if flow := e.udp[key]; flow != nil {
			if h.Frag {
				// A fragmented datagram cannot be relayed; forwarding the
				// first piece would send a truncated payload.
				e.dropFragment(h)
				return Result{Action: ActionDrop}, true
			}
			if flow.sys {
				// One socket of the DNS client may ask for a bypass name next.
				if name, _, _, ok := question(payloadOf(pkt, h)); ok && snap.isBypassDomain(name) {
					return Result{Action: ActionPass}, true
				}
				e.noteSystemDNSQuery(payloadOf(pkt, h))
			}
			flow.touch(e.now())
			n := int64(h.PayloadLen)
			flow.up.Add(n)
			e.bytesUp.Add(n)
			if flow.stat != nil {
				flow.stat.up.Add(n)
			}
			if flow.owner != nil {
				flow.owner.up.Add(n)
				flow.owner.lastSeen.Store(e.now().UnixMilli())
			}
			return Result{Action: ActionUDP, UDP: datagram(pkt, h, flow)}, true
		}
		if dp, ok := e.directUDP.get(key); ok {
			if dp != nil && dp.evicted.Load() {
				e.directUDP.del(key)
				return Result{}, false
			}
			if dp != nil {
				dp.addBytes(int64(len(pkt)), e.now().UnixMilli())
			}
			return Result{Action: ActionPass}, true
		}
		if e.blockUDP.has(key) {
			e.dropFragment(h)
			return Result{Action: ActionDrop}, true
		}
	}
	return Result{}, false
}

func (e *Engine) decide(pkt []byte, h *packet.Header, meta Meta, proc rules.Process, found, final bool) (Result, func(string), string) {
	snap := e.snap.Load()
	if snap.global != "" && h.Frag {
		return Result{Action: ActionDrop}, nil, ""
	}
	if h.Frag && h.PayloadOff == 0 {
		return Result{Action: ActionPass}, nil, ""
	}
	// DNS is never exempt as a private or link-local destination: a
	// proxied app asking the router (192.168.1.1:53, fe80::1:53) would leak
	// its names outside the tunnel. Direct UDP DNS is not cached either: a
	// port another program used a moment ago must not pass a routed
	// program's query.
	dns := h.Dst.Port == 53
	resolver := dns || (snap.global != "" && encryptedDNS(h))
	if destinationBypass(h.Dst, snap.bypassPrivate && !resolver, resolver) {
		if dns {
			e.logDNSRoute(logging.EventDNSQueryDirect, "DNS query sent directly", h, proc, "direct", "destination bypass")
		}
		e.logDecision(h, proc, snap, rules.NoRule(""), "direct", "destination bypass")
		e.rememberDirectExceptDNS(h, nil)
		return Result{Action: ActionPass}, nil, ""
	}
	dhcp := h.Proto == packet.ProtoUDP && ((h.Src.Port == 68 && h.Dst.Port == 67) || (h.Src.Port == 546 && h.Dst.Port == 547))
	if dhcp {
		e.logDecision(h, proc, snap, rules.NoRule(""), "direct", "dhcp bypass")
		e.rememberDirectExceptDNS(h, nil)
		return Result{Action: ActionPass}, nil, ""
	}
	if snap.global != "" && !resolver && e.proxyServer(h.Dst) {
		return Result{Action: ActionPass}, nil, ""
	}
	if !found {
		if !final && (h.Proto == packet.ProtoUDP || h.Proto == packet.ProtoTCP) {
			return Result{Action: ActionUnknown}, nil, ""
		}
		if e.proxyServer(h.Dst) && snap.global == "" {
			e.logDecision(h, proc, snap, rules.NoRule(""), "direct", "proxy server address")
			e.rememberDirectExceptDNS(h, nil)
			return Result{Action: ActionPass}, nil, ""
		}
		if dns {
			// Any program may have sent it, a routed one included.
			return e.systemDNS(pkt, h, meta, rules.Process{}, snap), nil, ""
		}
		if h.Proto == packet.ProtoTCP && !(h.SYN && !h.ACK) {
			// A mid-connection packet with no process behind it: the app
			// exited and Windows still closes its socket (keepalives, the
			// last FIN/ACK). If that connection was proxied before a restart
			// of capture, passing it would put the app's own address on the
			// wire. A dead socket loses nothing by being dropped.
			e.logDecision(h, proc, snap, rules.NoRule(""), "block", "dead socket")
			e.rememberBlock(h)
			return Result{Action: ActionDrop}, nil, ""
		}
		if snap.strict {
			// A new connection or UDP of a program still unknown after the
			// hold may be a routed program's. It is not remembered: a
			// retransmit is decided again, by then often with its owner.
			e.dropFragment(h)
			if h.Proto == packet.ProtoUDP {
				if now := e.now(); now.Sub(e.unknownRot) >= unknownKeep {
					e.unknownUDP.rotate()
					e.unknownRot = now
				}
				e.unknownUDP.add(udpKey{Src: h.Src, Dst: h.Dst})
			}
			e.unknownDropLocked()
			e.logDecision(h, proc, snap, rules.NoRule(""), "block", "process unknown")
			return Result{Action: ActionDrop}, nil, ""
		}
		e.logDecision(h, proc, snap, rules.NoRule(""), "direct", "process unknown")
		e.rememberDirect(h, nil)
		return Result{Action: ActionPass}, nil, ""
	}
	e.logProcessDiscovered(proc)
	if e.selfPID != 0 && proc.PID == e.selfPID {
		e.logDecision(h, proc, snap, rules.NoRule(""), "direct", "own traffic")
		e.rememberDirectExceptDNS(h, nil)
		return Result{Action: ActionPass}, nil, ""
	}

	dec := snap.rules.Match(proc)
	if dec.SkippedDownloadChild {
		e.logChildDownloadSkipped(proc, dec.Parent)
		e.noteDownloadChildNoticeLocked(h, proc, dec.Parent)
	}
	if e.auto != nil {
		if dec.Action != "" {
			// The rule matched this process; hand its folder to the matcher
			// at once, so a candidate in a sibling folder is attributed
			// without waiting for the next snapshot.
			e.auto.noteRuleProc(dec.RuleIndex, proc)
		} else if !dec.SkippedDownloadChild && !rules.IsShellOrSystem(proc) && !rules.IsSystemDNS(proc.Name) && !rules.IsSystemPath(proc.Path) {
			am, ok, decided, hasRules := e.auto.lookup(proc)
			if ok && !snap.rules.IsExcluded(am.RuleIndex, proc) && e.autoCompatible(snap, am) {
				dec = rules.Decision{
					Action:     am.Action,
					Proxy:      am.Proxy,
					RuleIndex:  am.RuleIndex,
					MatchKind:  rules.MatchAuto,
					Parent:     am.RuleName,
					KillSwitch: am.KillSwitch,
					TCPOnly:    am.TCPOnly,
				}
			} else if hasRules && !decided {
				// Ask the matcher to classify the process. Holding the first
				// packet (ActionUnknown) gives the pass up to holdFor (50 ms)
				// to finish, so the connection starts through the proxy rather
				// than leaking out direct.
				e.auto.enqueue(proc)
				if !final && (h.Proto == packet.ProtoTCP || h.Proto == packet.ProtoUDP) {
					return Result{Action: ActionUnknown}, nil, ""
				}
			}
		}
	}
	var ksFn func(string)
	var ksPath string
	if dec.Action == "proxy" && dec.KillSwitch && proc.Path != "" {
		ksFn, ksPath = e.noteKillTargetLocked(proc.Path)
	}
	if snap.global != "" && dec.Action != "block" {
		if dns {
			return e.systemDNS(pkt, h, meta, proc, snap), ksFn, ksPath
		}
		if encryptedDNS(h) {
			return e.systemEncryptedDNS(pkt, h, meta, proc, snap), ksFn, ksPath
		}
		dec = snap.withFallback(dec)
	}
	parent := dec.Parent
	var stat *ruleStat
	if dec.RuleIndex >= 0 && dec.RuleIndex < len(snap.ruleKeys) {
		stat = e.statFor(snap.ruleKeys[dec.RuleIndex])
	}
	proxyName := dec.Proxy
	action := dec.Action
	// DNS that the Windows DNS client may have sent goes its way, never
	// direct: the client itself, a process whose image cannot be read (no
	// name for a rule), and System (PID 4), which Windows reports as the
	// owner of the DNS client's long-lived socket (CI, leaks/Browser).
	if action == "" && (rules.IsSystemDNS(proc.Name) || proc.PID == 4 || (proc.Name == "" && proc.Path == "")) {
		if dns {
			return e.systemDNS(pkt, h, meta, proc, snap), ksFn, ksPath
		}
		if encryptedDNS(h) {
			return e.systemEncryptedDNS(pkt, h, meta, proc, snap), ksFn, ksPath
		}
	}
	switch action {
	case "direct":
		e.logDecision(h, proc, snap, dec, "direct", "rule direct")
		e.rememberDirectExceptDNS(h, nil)
		e.log(logbuf.Event{
			Process: display(proc),
			Path:    proc.Path,
			PID:     proc.PID,
			Proto:   protoName(h.Proto),
			Dest:    h.Dst.String(),
			Via:     "direct",
			Status:  "direct",
			Parent:  parent,
		})
		return Result{Action: ActionPass}, ksFn, ksPath
	case "block":
		e.logDecision(h, proc, snap, dec, "block", "rule block")
		e.rememberBlock(h)
		e.dropFragment(h)
		e.log(logbuf.Event{
			Process: display(proc),
			Path:    proc.Path,
			PID:     proc.PID,
			Proto:   protoName(h.Proto),
			Dest:    h.Dst.String(),
			Status:  "blocked",
			Parent:  parent,
		})
		return Result{Action: ActionDrop}, ksFn, ksPath
	case "proxy":
		p, ok := snap.proxies[proxyName]
		if !ok {
			e.logDecision(h, proc, snap, dec, "block", "unknown proxy")
			e.rememberBlock(h)
			e.log(logbuf.Event{Process: display(proc), Path: proc.Path, PID: proc.PID, Proto: protoName(h.Proto), Dest: h.Dst.String(), Via: proxyName, Status: "error", Error: "unknown proxy"})
			return Result{Action: ActionDrop}, ksFn, ksPath
		}
		if h.Proto == packet.ProtoTCP && !(h.SYN && !h.ACK) {
			if dec.KillSwitch {
				e.logDecision(h, proc, snap, dec, "block", "kill switch: connection reset")
				return e.resetExisting(h, meta, proc, p, parent), ksFn, ksPath
			}
			e.logDecision(h, proc, snap, dec, "direct", "connection started before capture")
			e.rememberDirect(h, nil)
			return Result{Action: ActionPass}, ksFn, ksPath
		}
		ruViaProxy := false
		var forcedDNS packet.Addr
		var dnsRedirected bool
		if dns && !e.proxyServer(h.Dst) {
			dstAddr := dstNetIP(h.Dst)
			if rubypass.ContainsAddr(dstAddr) || rubypass.IsYandexDNSIP(dstAddr) {
				excluded := snap.isExcludedIP(dstAddr) || (len(snap.excludeNames) > 0 && e.isExcludedResolvedIP(dstAddr))
				if (snap.ruProtection && !excluded) || snap.dns.Mode == "proxy" {
					if alt, ok := e.pickForeignDNS(snap); ok {
						forcedDNS = alt
						dnsRedirected = true
					}
				} else {
					reason := "protection_disabled"
					if excluded {
						reason = "excluded"
					}
					e.recordRUViaProxy(proc, h.Dst, protoName(h.Proto), "", p.Name, reason)
					ruViaProxy = true
				}
			}
		} else if !dns && !e.proxyServer(h.Dst) {
			dstAddr := dstNetIP(h.Dst)
			ruByCIDR := rubypass.ContainsAddr(dstAddr) || rubypass.IsYandexDNSIP(dstAddr)
			ruDomain := ""
			ruByResolved := false
			if !ruByCIDR {
				if dom, ok := e.lookupRUResolvedIP(dstAddr, proc); ok {
					ruDomain = dom
					ruByResolved = true
				}
			}
			if ruByCIDR || ruByResolved {
				excluded := snap.isExcludedIP(dstAddr) || (len(snap.excludeNames) > 0 && e.isExcludedResolvedIP(dstAddr))
				if snap.ruProtection && !excluded {
					if isRUEncryptedDNS(h, dstAddr) {
						return e.blockRUEncryptedDNS(h, proc, snap, dec, p.Name, parent), ksFn, ksPath
					}
					e.ruStats.noteProtected()
					reason := "ru_ip"
					decReason := "ru protection: ip bypass"
					if ruByResolved {
						reason = "ru_domain_ip"
						decReason = "ru protection: resolved domain ip bypass"
					}
					e.logDecision(h, proc, snap, dec, "direct", decReason)
					e.logRUBypassed(display(proc), h.Dst.String(), ruDomain, reason)
					e.rememberDirectExceptDNS(h, nil)
					e.log(logbuf.Event{
						Process:    display(proc),
						Path:       proc.Path,
						PID:        proc.PID,
						Proto:      protoName(h.Proto),
						Dest:       h.Dst.String(),
						Domain:     ruDomain,
						Via:        "direct",
						Status:     "direct",
						Parent:     parent,
						RUBypassed: true,
					})
					return Result{Action: ActionPass}, ksFn, ksPath
				}
				reason := "protection_disabled"
				if excluded {
					reason = "excluded"
				}
				e.recordRUViaProxy(proc, h.Dst, protoName(h.Proto), ruDomain, p.Name, reason)
				ruViaProxy = true
			}
		}
		if h.Proto != packet.ProtoTCP && dec.TCPOnly && h.Dst.Port != 53 {
			// "Only TCP": drop UDP so QUIC and the like fall back to TCP,
			// which goes through the proxy. DNS still goes via the proxy.
			e.logDecision(h, proc, snap, dec, "block", "tcp only: udp dropped")
			e.rememberBlock(h)
			e.dropFragment(h)
			e.log(logbuf.Event{Process: display(proc), Path: proc.Path, PID: proc.PID, Proto: "UDP", Dest: h.Dst.String(), Via: p.Name, Status: "blocked", Error: "только TCP: UDP отброшен", Parent: parent})
			return Result{Action: ActionDrop, rejectTransport: h.Dst.Port == 443 || h.Dst.Port == 853}, ksFn, ksPath
		}
		if dnsRedirected {
			e.ruStats.noteProtected()
			e.logDecision(h, proc, snap, dec, "proxy", "rule proxy: ru dns redirected")
			e.logDNSRoute(logging.EventDNSQueryProxy, "DNS query sent through the tunnel", h, proc, p.Name, "ru_dns_redirect")
			e.logDNSRedirected(h, proc, forcedDNS, p.Name, "ru_dns_redirect")
		} else {
			e.logDecision(h, proc, snap, dec, "proxy", "rule proxy")
			if dns {
				e.logDNSRoute(logging.EventDNSQueryProxy, "DNS query sent through the tunnel", h, proc, p.Name, "proxied")
			}
		}
		if h.Proto == packet.ProtoTCP {
			return e.startTCP(pkt, h, meta, proc, p, snap, parent, stat, dec.MatchKind, false, ruViaProxy, forcedDNS), ksFn, ksPath
		}
		return e.startUDP(pkt, h, meta, proc, p, snap, parent, stat, dec.MatchKind, dec.KillSwitch, false, ruViaProxy, forcedDNS), ksFn, ksPath
	default:
		if dns {
			e.logDNSRoute(logging.EventDNSQueryDirect, "DNS query sent directly", h, proc, "direct", "program without a rule")
			e.debugDNS(h, proc, "программа без правила: DNS напрямую")
		}
		e.logDecision(h, proc, snap, dec, "direct", "no matching rule")
		// A known program with no matching rule: remember it for the window,
		// so it can be attached to an application as a companion.
		dp := e.direct.record(proc, protoName(h.Proto), h.Dst.String(), len(pkt), e.now())
		e.rememberDirectExceptDNS(h, dp)
		return Result{Action: ActionPass}, ksFn, ksPath
	}
}

// startTCP maps a new connection to the relay. sys marks system DNS; kind is
// the rule match that routed the process (see rules.Decision.MatchKind).
func (e *Engine) startTCP(pkt []byte, h *packet.Header, meta Meta, proc rules.Process, p config.Proxy, snap *snapshot, parent string, stat *ruleStat, kind string, sys, ruViaProxy bool, forcedDst packet.Addr) Result {
	if h.Ver == 6 && e.noRelay6.Load() {
		if !e.relay6Logged.Swap(true) {
			e.log(logbuf.Event{Process: display(proc), PID: proc.PID, Proto: "TCP", Dest: h.Dst.String(), Via: p.Name, Status: "blocked",
				Error: "IPv6-приёмник не открыт: IPv6-соединения программ с правилом отброшены, они пойдут по IPv4"})
		}
		return Result{Action: ActionDrop, rejectTransport: true}
	}
	if h.Frag {
		e.dropFragment(h)
		e.log(logbuf.Event{Process: display(proc), PID: proc.PID, Proto: "TCP", Dest: h.Dst.String(), Via: p.Name, Status: "blocked", Error: "fragmented tcp dropped"})
		return Result{Action: ActionDrop}
	}
	port, release, err := e.alloc.Reserve(h.Ver)
	if err != nil {
		e.log(logbuf.Event{Process: display(proc), PID: proc.PID, Proto: "TCP", Dest: h.Dst.String(), Via: p.Name, Status: "error", Error: err.Error()})
		return Result{Action: ActionDrop}
	}
	stat, sub := snap.flowStats(stat, proc, kind)
	flow := &tcpFlow{
		ver:        h.Ver,
		app:        h.Src,
		orig:       h.Dst,
		alloc:      port,
		release:    release,
		proxy:      p,
		proc:       proc,
		sub:        sub,
		ifIdx:      meta.IfIdx,
		subIfIdx:   meta.SubIfIdx,
		created:    e.now(),
		live:       true,
		parent:     parent,
		stat:       stat,
		ruViaProxy: ruViaProxy,
	}
	if !forcedDst.IsZero() {
		flow.dial = forcedDst
	} else if h.Dst.Port == 53 && (snap.dns.Mode == "proxy" || sys) {
		// DNS over TCP goes to the configured servers like UDP does, not
		// to the resolver the program chose (the provider's).
		if alt, ok := e.pickDNS(snap); ok {
			flow.dial = alt
		}
	}
	actualDst := flow.orig
	if !flow.dial.IsZero() {
		actualDst = flow.dial
	}
	if !ruViaProxy && !e.proxyServer(actualDst) && isRussianAddr(actualDst) {
		e.recordRUViaProxy(proc, actualDst, protoName(h.Proto), "", p.Name, "ru_ip_via_proxy")
		flow.ruViaProxy = true
	}
	if stat != nil {
		stat.flows.Add(1)
	}
	if sub != nil {
		sub.flows.Add(1)
	}
	e.byClient[tcpKey{Src: h.Src, Dst: h.Dst}] = flow
	e.byAlloc[allocKey{ver: h.Ver, port: port}] = flow
	e.active.Add(1)
	e.tcpFlows.Add(1)
	e.pendingFlowChange = true
	return e.rewriteForward(pkt, h, flow, snap)
}

// resetExisting handles a TCP connection of a proxied application that was
// open before capture started. It cannot be moved to the proxy, so with the
// kill switch it is dropped and the application gets a reset, which makes
// it reconnect through the proxy instead of staying direct.
func (e *Engine) resetExisting(h *packet.Header, _ Meta, proc rules.Process, p config.Proxy, parent string) Result {
	res := e.reset(h)
	e.log(logbuf.Event{Process: display(proc), Path: proc.Path, PID: proc.PID, Proto: "TCP", Dest: h.Dst.String(), Via: p.Name, Status: "blocked",
		Error: "kill switch: соединение открыто до запуска перехвата, сброшено", Parent: parent})
	return res
}

// reset drops a connection that cannot be moved to the proxy and marks the
// result so HandlePacket sends the program a reset outside e.mu.
func (e *Engine) reset(h *packet.Header) Result {
	e.rememberBlock(h)
	return Result{Action: ActionDrop, sendRST: !h.RST}
}

const (
	// unknownLogEvery bounds the log lines about packets of no known program.
	unknownLogEvery = 10 * time.Second
	// unknownDropWarnAt is how many such packets in one window make the line a
	// warning. A stray one is ordinary noise (a closing socket, a protocol
	// Ashgate cannot parse) and is logged at info.
	unknownDropWarnAt = 5
	// unknownKeep is how long unknownUDP remembers a flow without packets.
	unknownKeep = 30 * time.Second
	// maxFragHeld bounds fragHeld; a full set ages at once.
	maxFragHeld = 4096
	// maxKSNotified bounds ksNotified; a full set resets so newly matched
	// processes keep notifying without unbounded memory growth.
	maxKSNotified = 4096
)

// parseDropLocked logs a dropped packet whose headers do not parse, at
// most once per unknownLogEvery, with its size and first bytes.
func (e *Engine) parseDropLocked(pkt []byte, err error) {
	e.parseDrops++
	now := e.now()
	if !e.parseLogAt.IsZero() && now.Sub(e.parseLogAt) < unknownLogEvery {
		return
	}
	e.parseLogAt = now
	head := pkt[:min(len(pkt), 24)]
	e.log(logbuf.Event{Status: "blocked", Error: fmt.Sprintf("неразборчивый пакет отброшен (%d): %v, %d байт, %x", e.parseDrops, err, len(pkt), head)})
	e.parseDrops = 0
}

// debugDNS logs, at log level debug only, why a DNS packet went direct.
func (e *Engine) debugDNS(h *packet.Header, proc rules.Process, why string) {
	if !e.verbose.Load() {
		return
	}
	e.log(logbuf.Event{Process: display(proc), PID: proc.PID, Proto: protoName(h.Proto), Dest: h.Dst.String(), Status: "direct", Error: why, Time: e.now()})
}

// unknownDropLocked counts a dropped packet of no known program and logs
// the count at most once per unknownLogEvery.
func (e *Engine) unknownDropLocked() {
	e.unknownDrops++
	now := e.now()
	if !e.unknownLogAt.IsZero() && now.Sub(e.unknownLogAt) < unknownLogEvery {
		return
	}
	e.unknownLogAt = now
	n := e.unknownDrops
	e.log(logbuf.Event{Status: "blocked", Error: fmt.Sprintf("программа не определена: пакеты отброшены (%d)", n)})
	if logging.Default() != nil {
		log := logging.Info
		if n >= unknownDropWarnAt {
			log = logging.Warn
		}
		log(context.Background(), "process", logging.EventProcessUnknownDrop,
			"packets of an unknown process dropped", "dropped_count", n)
	}
	e.unknownDrops = 0
}

// startUDP opens a proxied UDP flow. sys marks system DNS (see dns.go); kind
// is the rule match that routed the process.
func (e *Engine) startUDP(pkt []byte, h *packet.Header, meta Meta, proc rules.Process, p config.Proxy, snap *snapshot, parent string, stat *ruleStat, kind string, killSwitch, sys, ruViaProxy bool, forcedDst packet.Addr) Result {
	key := udpKey{Src: h.Src, Dst: h.Dst}
	if h.Frag {
		e.blockUDP.add(key)
		e.dropFragment(h)
		e.log(logbuf.Event{Process: display(proc), PID: proc.PID, Proto: "UDP", Dest: h.Dst.String(), Via: p.Name, Status: "blocked", Error: "fragmented udp dropped"})
		return Result{Action: ActionDrop}
	}
	if h.Dst.Port == 443 && snap.visionNoQUIC[p.Name] {
		e.blockUDP.add(key)
		e.log(logbuf.Event{Process: display(proc), PID: proc.PID, Proto: "UDP", Dest: h.Dst.String(), Via: p.Name, Status: "blocked", Error: "VLESS Vision does not carry UDP/443"})
		return Result{Action: ActionDrop, rejectTransport: true}
	}
	if p.Type != "socks5" && p.Type != "vless" && h.Dst.Port != 53 {
		if snap.udpUnsupported == "direct" && !killSwitch {
			e.addDirectUDP(key, nil)
			e.log(logbuf.Event{Process: display(proc), PID: proc.PID, Proto: "UDP", Dest: h.Dst.String(), Via: "direct", Status: "direct", Error: "http proxy has no udp; sent direct"})
			return Result{Action: ActionPass}
		}
		e.blockUDP.add(key)
		e.log(logbuf.Event{Process: display(proc), PID: proc.PID, Proto: "UDP", Dest: h.Dst.String(), Via: p.Name, Status: "blocked", Error: "http proxy cannot carry this udp flow"})
		return Result{Action: ActionDrop, rejectTransport: h.Dst.Port == 443 || h.Dst.Port == 853}
	}
	stat, sub := snap.flowStats(stat, proc, kind)
	relay := h.Dst
	if !forcedDst.IsZero() {
		relay = forcedDst
	} else if h.Dst.Port == 53 && (snap.dns.Mode == "proxy" || sys) {
		if alt, ok := e.pickDNS(snap); ok {
			relay = alt
		}
	}
	if !ruViaProxy && !e.proxyServer(relay) && isRussianAddr(relay) {
		e.recordRUViaProxy(proc, relay, protoName(h.Proto), "", p.Name, "ru_ip_via_proxy")
		ruViaProxy = true
	}
	flow := &udpFlow{
		key:        key,
		app:        h.Src,
		orig:       h.Dst,
		relay:      relay,
		proxy:      p,
		proc:       proc,
		ifIdx:      meta.IfIdx,
		sub:        meta.SubIfIdx,
		live:       true,
		parent:     parent,
		stat:       stat,
		owner:      sub,
		sys:        sys,
		ruViaProxy: ruViaProxy,
	}
	if stat != nil {
		stat.flows.Add(1)
		stat.up.Add(int64(h.PayloadLen))
	}
	if sub != nil {
		sub.flows.Add(1)
		sub.up.Add(int64(h.PayloadLen))
		sub.lastSeen.Store(e.now().UnixMilli())
	}
	flow.touch(e.now())
	n := int64(h.PayloadLen)
	flow.up.Add(n)
	e.bytesUp.Add(n)
	e.udp[key] = flow
	e.active.Add(1)
	e.udpFlows.Add(1)
	e.pendingFlowChange = true
	if sys {
		e.noteSystemDNSQuery(payloadOf(pkt, h))
	}
	e.log(logbuf.Event{Process: display(proc), PID: proc.PID, Proto: "UDP", Dest: h.Dst.String(), Via: p.Name, Status: "open", Parent: parent, RUViaProxy: ruViaProxy})
	return Result{Action: ActionUDP, UDP: datagram(pkt, h, flow)}
}

func sameExcludeNames(a, b excludeNameSet) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func (e *Engine) noteDownloadChildNoticeLocked(h *packet.Header, proc rules.Process, parent string) {
	if e.downloadNoticeSeen == nil {
		e.downloadNoticeSeen = map[pidKey]struct{}{}
	}
	k := pidKey{pid: proc.PID, started: proc.Started}
	if _, ok := e.downloadNoticeSeen[k]; ok {
		return
	}
	if len(e.downloadNoticeSeen) >= maxProcessSeen {
		clear(e.downloadNoticeSeen)
	}
	e.downloadNoticeSeen[k] = struct{}{}
	e.log(logbuf.Event{
		Process: display(proc),
		Path:    proc.Path,
		PID:     proc.PID,
		Proto:   protoName(h.Proto),
		Dest:    h.Dst.String(),
		Via:     "direct",
		Status:  "direct",
		Parent:  parent,
		Error:   "процесс из Загрузок/Temp не унаследовал прокси браузера",
	})
}

func (e *Engine) pickDNS(snap *snapshot) (packet.Addr, bool) {
	if snap.global != "" && snap.ruProtection {
		return e.pickForeignDNS(snap)
	}
	return dnsRelay(snap.dnsServers, e.dnsRR.Add(1))
}

func datagram(pkt []byte, h *packet.Header, f *udpFlow) *UDPDatagram {
	var payload []byte
	if h.PayloadLen > 0 && h.PayloadOff >= 0 && h.PayloadOff+h.PayloadLen <= len(pkt) {
		payload = append([]byte(nil), pkt[h.PayloadOff:h.PayloadOff+h.PayloadLen]...)
	}
	return &UDPDatagram{
		Key:       f.key,
		App:       f.app,
		OrigDst:   f.orig,
		RelayDst:  f.relay,
		Payload:   payload,
		IfIdx:     f.ifIdx,
		SubIfIdx:  f.sub,
		ProxyName: f.proxy.Name,
		Process:   display(f.proc),
		PID:       f.proc.PID,
		flow:      f,
	}
}

func (e *Engine) tcpReturn(pkt []byte, h *packet.Header, snap *snapshot) (Result, bool) {
	var relay packet.Addr
	if h.Ver == 4 {
		relay = snap.relay4
	} else {
		relay = snap.relay6
	}
	if !h.Src.Equal(relay) {
		return Result{}, false
	}
	flow := e.byAlloc[allocKey{ver: h.Ver, port: h.Dst.Port}]
	if flow == nil {
		return Result{Action: ActionPass}, true
	}
	if err := packet.Rewrite(pkt, h, flow.orig, flow.app); err != nil {
		return Result{Action: ActionDrop}, true
	}
	return Result{Action: ActionModified, Inbound: true, IfIdx: flow.ifIdx, SubIfIdx: flow.subIfIdx}, true
}

// loopback6 is ::1, the source of redirected IPv6 handshakes. It is built
// once: rewriteForward runs for every packet of a proxied TCP flow.
var loopback6 = packet.FromIP(net.IPv6loopback, 0)

func (e *Engine) rewriteForward(pkt []byte, h *packet.Header, flow *tcpFlow, snap *snapshot) Result {
	if h.Frag {
		// Only the first fragment has ports to rewrite; the rest would
		// reach the site with the app's own address. TCP resends.
		e.dropFragment(h)
		return Result{Action: ActionDrop}
	}
	var src, dst packet.Addr
	if h.Ver == 4 {
		src = packet.V4(127, 0, 0, 1, flow.alloc)
		dst = snap.relay4
	} else {
		src = loopback6
		src.Port = flow.alloc
		dst = snap.relay6
	}
	if err := packet.Rewrite(pkt, h, src, dst); err != nil {
		return Result{Action: ActionDrop}
	}
	return Result{Action: ActionModified, IfIdx: flow.ifIdx, SubIfIdx: flow.subIfIdx}
}

// rememberDirect caches a direct decision. dp is the unmatched program behind
// it, nil for a program with an explicit direct rule or no program at all.
func (e *Engine) rememberDirect(h *packet.Header, dp *directProcEntry) {
	if h.Proto == packet.ProtoTCP {
		e.directTCP.set(tcpKey{Src: h.Src, Dst: h.Dst}, dp)
		return
	}
	e.addDirectUDP(udpKey{Src: h.Src, Dst: h.Dst}, dp)
}

// rememberDirectExceptDNS is rememberDirect for anything but UDP to port
// 53. A DNS socket's port is soon another program's, and the cache is keyed
// by address. TCP is safe: a new connection's SYN clears the entry.
func (e *Engine) rememberDirectExceptDNS(h *packet.Header, dp *directProcEntry) {
	if h.Proto != packet.ProtoUDP || h.Dst.Port != 53 {
		e.rememberDirect(h, dp)
	}
}

func (e *Engine) rememberBlock(h *packet.Header) {
	if h.Proto == packet.ProtoTCP {
		e.blockTCP.add(tcpKey{Src: h.Src, Dst: h.Dst})
		return
	}
	e.blockUDP.add(udpKey{Src: h.Src, Dst: h.Dst})
}

// Global routing owns proxied flows. Keep direct, block and TCP-only restrictions.
// Even without WFP, never continue old direct TCP or bypass unsupported UDP.
func (s *snapshot) withFallback(d rules.Decision) rules.Decision {
	if s.global != "" && (d.Action == "" || d.Action == "proxy") {
		d.Action = "proxy"
		d.Proxy = s.global
		d.RuleIndex = -1
		d.KillSwitch = true
	}
	return d
}

// destinationBypass reports a destination that never leaves the machine or
// the LAN this way: loopback, multicast, link-local (not DNS) and, when
// private is set, private networks.
func destinationBypass(dst packet.Addr, private, dns bool) bool {
	if packet.Loopback(dst) || packet.MulticastOrBroadcast(dst) {
		return true
	}
	if packet.LinkLocal(dst) && !dns {
		return true
	}
	return private && packet.Private(dst)
}

func (e *Engine) log(ev logbuf.Event) {
	e.noteSystemDNSLogEvent(ev)
	if e.logs == nil {
		return
	}
	if !e.verbose.Load() && ev.Proto == "UDP" && (ev.Status == "open" || ev.Status == "closed" || ev.Status == "direct") && strings.HasSuffix(ev.Dest, ":53") {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = e.now()
	}
	e.logs.Add(ev)
}

func display(p rules.Process) string {
	if p.Name != "" {
		return p.Name
	}
	if p.Path != "" {
		return rules.Base(p.Path)
	}
	if p.PID != 0 {
		// Known, but its image cannot be read (a protected process).
		return "PID " + strconv.FormatUint(uint64(p.PID), 10)
	}
	return ""
}

func protoName(p uint8) string {
	switch p {
	case packet.ProtoTCP:
		return "TCP"
	case packet.ProtoUDP:
		return "UDP"
	default:
		return "IP"
	}
}

// Structured logging. Every helper below starts with a nil check on the
// package logger: while structured logging is off, the packet path must not
// build keys or attributes, so it adds one atomic load and no allocation.
//
// The owning process is reported as "process_pid": the schema reserves "pid"
// for Ashgate's own process (see internal/logging/handler.go).

const (
	// logRateWindow and logRateKeys bound the routing and DNS rate limiters.
	logRateWindow = 30 * time.Second
	logRateKeys   = 4096
	// maxProcessSeen bounds the announced process instances. A full set is
	// cleared; the processes that matter are announced again on their next
	// packet.
	maxProcessSeen = 4096
)

// procKey identifies one running process instance even after Windows reuses
// its PID.
type procKey struct {
	pid     uint32
	started int64
	path    string
}

// startLogging creates the rate limiters and the summarizer goroutine. It runs
// from New and, under e.mu, from Apply, so an engine created before
// logging.Init picks the logger up on its next configuration change.
func (e *Engine) startLogging() {
	if logging.Default() == nil || e.logClosed.Load() {
		return
	}
	// The caller runs before the engine is shared (New) or holds e.mu
	// (Apply, and the packet helpers below), so the limiter fields and
	// processSeen need no lock of their own.
	if e.routingRL == nil {
		e.routingRL = logging.NewRateLimiter(logRateWindow, logRateKeys)
	}
	if e.dnsRL == nil {
		e.dnsRL = logging.NewRateLimiter(logRateWindow, logRateKeys)
	}
	if e.processSeen == nil {
		e.processSeen = map[procKey]struct{}{}
	}
	e.logMu.Lock()
	defer e.logMu.Unlock()
	if e.stopLog == nil {
		e.stopLog = e.routingRL.Start(logRateWindow, e.emitRoutingSummary)
	}
}

// emitRoutingSummary reports the routing decisions suppressed during the last
// window. It runs on the limiter's goroutine, so it takes only e.logMu and
// never e.mu.
func (e *Engine) emitRoutingSummary(key string, count int64, firstSeen, lastSeen time.Time) {
	if logging.Default() == nil {
		return
	}
	meta, ok := e.takeRoutingMeta(key)
	if !ok {
		meta = metaFromDecisionKey(key)
	}
	destStr := ""
	if !meta.dst.IsZero() {
		destStr = meta.dst.String()
	}
	logging.Info(context.Background(), "routing", logging.EventRoutingDecisionSummary,
		"suppressed routing decisions",
		"process", meta.process, "process_pid", meta.processPID,
		"proto", meta.proto,
		"rule", meta.ruleKey, "action", meta.action,
		"proxy", meta.proxy, "dest", destStr,
		"count", count,
		"first_seen", firstSeen.UTC().Format(time.RFC3339Nano),
		"last_seen", lastSeen.UTC().Format(time.RFC3339Nano))
}

// takeRoutingMeta returns and forgets the context of one routing tuple, so an
// idle entry does not outlive its summary.
func (e *Engine) takeRoutingMeta(key string) (routingSummaryMeta, bool) {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	meta, ok := e.routingMeta[key]
	if ok {
		delete(e.routingMeta, key)
	}
	return meta, ok
}

// noteRoutingMeta records the context of the latest decision for key. The
// caller holds e.mu; logMu is taken inside, the allowed order (see the Engine
// fields). The map is bounded like the rate limiter.
func (e *Engine) noteRoutingMeta(key string, meta routingSummaryMeta) {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	if e.routingMeta == nil {
		e.routingMeta = make(map[string]routingSummaryMeta, 64)
	} else if _, ok := e.routingMeta[key]; !ok && len(e.routingMeta) >= logRateKeys {
		// The hot tuples are recorded again on their next packet.
		clear(e.routingMeta)
	}
	e.routingMeta[key] = meta
}

// metaFromDecisionKey recovers what the decision key itself carries when the
// stored context is gone (an eviction raced the summary). It returns an empty
// meta for a key it does not recognize instead of panicking.
func metaFromDecisionKey(key string) routingSummaryMeta {
	parts := strings.Split(key, "|")
	if len(parts) != 5 {
		return routingSummaryMeta{}
	}
	pid, _ := strconv.ParseUint(parts[1], 10, 32)
	return routingSummaryMeta{
		process:    parts[0],
		processPID: uint32(pid),
		ruleKey:    parts[3],
		action:     parts[4],
	}
}

// logConfigApply reports the rule set that became active.
func (e *Engine) logConfigApply(cfg *config.Config) {
	if logging.Default() == nil {
		return
	}
	logging.Info(context.Background(), "routing", logging.EventRoutingConfigApply,
		"routing configuration applied",
		"rules_count", len(cfg.Rules),
		"proxies_count", len(cfg.Proxies),
		"groups_count", len(cfg.Groups),
		"bypass_private", cfg.BypassPrivate,
		"dns_mode", cfg.DNS.Mode,
		"system_resolver", cfg.DNS.SystemResolver,
		"kill_switch", cfg.KillSwitch)
}

// logProcessDiscovered announces a process instance once. The caller holds
// e.mu; emission is deferred until HandlePacket unlocks e.mu.
func (e *Engine) logProcessDiscovered(proc rules.Process) {
	if logging.Default() == nil || proc.PID == 0 {
		return
	}
	if e.processSeen == nil {
		e.processSeen = map[procKey]struct{}{}
	}
	k := procKey{pid: proc.PID, started: proc.Started, path: proc.Path}
	if _, ok := e.processSeen[k]; ok {
		return
	}
	if len(e.processSeen) >= maxProcessSeen {
		clear(e.processSeen)
	}
	e.processSeen[k] = struct{}{}
	e.pendingProc = proc
	e.hasPendingProc = true
}

// logDecision queues the routing decision for emission after HandlePacket
// releases e.mu. The caller holds e.mu.
func (e *Engine) logDecision(h *packet.Header, proc rules.Process, snap *snapshot, dec rules.Decision, action, reason string) {
	if logging.Default() == nil || snap == nil {
		return
	}
	ruleKey := ""
	if dec.RuleIndex >= 0 && dec.RuleIndex < len(snap.ruleKeys) {
		ruleKey = snap.ruleKeys[dec.RuleIndex]
	}
	e.pendingDecision = pendingDecisionLog{
		set:     true,
		proto:   h.Proto,
		dst:     h.Dst,
		proc:    proc,
		dec:     dec,
		ruleKey: ruleKey,
		action:  action,
		reason:  reason,
	}
}

// emitDecisionLog records the first routing decision for a (process, rule, action)
// tuple and the rule match behind it, outside e.mu. Later identical decisions
// are counted and appear in the periodic summary instead.
func (e *Engine) emitDecisionLog(d pendingDecisionLog) {
	if logging.Default() == nil {
		return
	}
	e.logMu.Lock()
	rl := e.routingRL
	if rl == nil {
		rl = logging.NewRateLimiter(logRateWindow, logRateKeys)
		e.routingRL = rl
	}
	e.logMu.Unlock()

	proc := d.proc
	procName := display(proc)
	proto := protoName(d.proto)
	kind := matchKindName(d.dec.MatchKind)
	key := decisionKey(procName, proc.PID, proc.Started, d.ruleKey, d.action)
	// Record the context before the limiter decides: a suppressed repeat must
	// still update the destination the summary will report.
	e.noteRoutingMeta(key, routingSummaryMeta{
		process: procName, processPID: proc.PID,
		proto:   proto,
		ruleKey: d.ruleKey, action: d.action,
		proxy: d.dec.Proxy, dst: d.dst,
	})
	if !rl.Record(key) {
		return
	}
	ctx := context.Background()
	destStr := d.dst.String()
	logging.Debug(ctx, "routing", logging.EventRoutingDecision, "routing decision",
		"process", procName, "path", proc.Path, "process_pid", proc.PID, "ppid", proc.PPID,
		"proto", proto, "dest", destStr,
		"action", d.action, "proxy", d.dec.Proxy, "rule_key", d.ruleKey,
		"match_kind", kind, "reason", d.reason, "parent", d.dec.Parent)
	if kind == "none" {
		return
	}
	event := logging.EventRoutingRuleMatch
	switch kind {
	case rules.MatchChild:
		event = logging.EventRoutingRuleChildInherit
	case rules.MatchCompanion:
		event = logging.EventRoutingRuleCompanion
	case rules.MatchAuto:
		event = logging.EventRoutingRuleAutoMatch
	}
	logging.Debug(ctx, "routing", event, "routing rule matched",
		"process", procName, "path", proc.Path, "process_pid", proc.PID, "ppid", proc.PPID,
		"action", d.action, "proxy", d.dec.Proxy, "rule_key", d.ruleKey,
		"match_kind", kind, "reason", d.reason, "parent", d.dec.Parent)
}

// matchKindName maps rules.MatchKind to the schema's match_kind values. A
// folder match is explicit: the process lives in a folder a rule or companion
// names.
func matchKindName(kind string) string {
	switch kind {
	case rules.MatchExact, rules.MatchFolder:
		return "explicit"
	case rules.MatchChild:
		return "child"
	case rules.MatchCompanion:
		return "companion"
	case rules.MatchAuto:
		return "auto"
	default:
		return "none"
	}
}

// decisionKey identifies the (process, rule, action) tuple a decision belongs
// to, so the limiter suppresses only exact repeats.
func decisionKey(procName string, pid uint32, started int64, ruleKey, action string) string {
	var stack [128]byte
	b := stack[:0]
	b = append(b, procName...)
	b = append(b, '|')
	b = strconv.AppendUint(b, uint64(pid), 10)
	b = append(b, '|')
	b = strconv.AppendInt(b, started, 10)
	b = append(b, '|')
	b = append(b, ruleKey...)
	b = append(b, '|')
	b = append(b, action...)
	return string(b)
}
