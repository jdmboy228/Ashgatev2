package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"ashgate/internal/bootstrap"
	"ashgate/internal/config"
	"ashgate/internal/engine"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/rubypass"
	"ashgate/internal/vless"
)

// Session is one running capture engine.
type Session struct {
	eng     *engine.Engine
	cancel  context.CancelFunc
	done    chan struct{}
	bridges *vless.Manager
	bctx    context.Context
	relay   config.Relay
	// udp is the queue capture feeds; UDPQueueDrops reads its counter.
	udp *udpQueue
	// started is when capture came up, for the session duration.
	started time.Time
	onRU    func(vless.RUTrafficEvent)

	applyMu       sync.Mutex
	protocolGuard func(bool) error
	mu            sync.Mutex
	err           error
	// failed is closed when capture fails; see Failed.
	failed chan struct{}
}

// NewFakeSession builds a session backed by cancel and done (no driver).
// Tests in other packages use it to exercise lifecycle races.
func NewFakeSession(cancel context.CancelFunc, done chan struct{}) *Session {
	return &Session{cancel: cancel, done: done}
}

// Fail marks a session (typically from NewFakeSession) as failed, closing
// Failed(). Tests in other packages use it to exercise lifecycle races.
func (s *Session) Fail(err error) {
	if s == nil {
		return
	}
	if err == nil {
		err = errors.New("session failed")
	}
	s.setErr(err)
}

// ErrNoEngine is returned by Session.Apply when the session has no capture
// engine attached (for example, a test double from NewFakeSession).
var ErrNoEngine = errors.New("движок не запущен")

// Apply installs a new configuration. Global route changes also retire old flows.
func (s *Session) Apply(cfg *config.Config) error {
	return s.apply(cfg, true)
}

// ApplyWired installs a new configuration whose VLESS bridges have already been
// synchronized by the caller, preserving Proxy.Local and local auth fields
// without re-running WireVLESSWithObserver.
func (s *Session) ApplyWired(cfg *config.Config) error {
	return s.apply(cfg, false)
}

func (s *Session) apply(cfg *config.Config, syncBridges bool) error {
	if s == nil || s.eng == nil {
		return ErrNoEngine
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	cp, err := cloneConfig(cfg)
	if err != nil {
		return err
	}
	// Pin relay addresses to those bound at Start so live capture filter and
	// listeners cannot desync from the engine snapshot.
	if s.relay.TCP4 != "" {
		cp.Relay.TCP4 = s.relay.TCP4
	}
	if s.relay.TCP6 != "" {
		cp.Relay.TCP6 = s.relay.TCP6
	}
	var syncErr error
	if s.bridges != nil && syncBridges {
		ctx := s.bctx
		if ctx == nil {
			ctx = context.Background()
		}
		_, syncErr = WireVLESSWithObserver(ctx, s.bridges, cp, s.ruObserver())
	} else if !syncBridges {
		copyWiredProxyLocals(cp, cfg)
	}
	// Install the drop filter before publishing global routing. Release it
	// only after the selected-app snapshot has replaced that route.
	if s.protocolGuard != nil && cp.GlobalProxy != "" {
		if err := s.protocolGuard(true); err != nil {
			// Signal the existing failure watcher before tearing down capture.
			s.setErr(err)
			s.cancel()
			return err
		}
	}
	applyErr := s.eng.Apply(cp)
	if applyErr == nil && s.protocolGuard != nil && cp.GlobalProxy == "" {
		applyErr = s.protocolGuard(false)
	}
	if applyErr == nil {
		// New or moved proxy servers must stay direct right away; the
		// periodic refresh is slow on purpose (see bypassEvery).
		ctx := s.bctx
		if ctx == nil {
			ctx = context.Background()
		}
		go func() {
			defer logging.Recover(ctx, "runtime.refresh_bypass")
			s.eng.RefreshBypass(ctx)
		}()
	}
	if syncErr != nil {
		return syncErr
	}
	return applyErr
}

// Active is the number of proxied TCP and UDP flows.
func (s *Session) Active() int64 {
	if s == nil || s.eng == nil {
		return 0
	}
	return s.eng.Active()
}

// FlowCounts splits active proxied flows into TCP and UDP.
func (s *Session) FlowCounts() (tcp, udp int) {
	if s == nil || s.eng == nil {
		return 0, 0
	}
	return s.eng.FlowCounts()
}

// RuleStats returns per-rule counters, keyed by engine.RuleKey.
func (s *Session) RuleStats() map[string]engine.RuleStat {
	if s == nil || s.eng == nil {
		return nil
	}
	return s.eng.RuleStats()
}

// GlobalTraffic samples only the selected machine-wide route.
func (s *Session) GlobalTraffic(details bool, buf []engine.GlobalProcess) engine.GlobalTraffic {
	if s == nil || s.eng == nil || !s.Running() {
		return engine.GlobalTraffic{}
	}
	return s.eng.GlobalTraffic(details, buf)
}

// RuleTrafficSnapshot returns a lock-free snapshot of global and per-rule
// traffic counters.
func (s *Session) RuleTrafficSnapshot() engine.RuleTrafficSnap {
	if s == nil || s.eng == nil {
		return engine.RuleTrafficSnap{}
	}
	return s.eng.RuleTrafficSnapshot()
}

// TrafficStamp returns a lock-free stamp of the engine's traffic and flow
// counters.
func (s *Session) TrafficStamp() engine.TrafficStamp {
	if s == nil || s.eng == nil {
		return engine.TrafficStamp{}
	}
	return s.eng.TrafficStamp()
}

// SetOnFlowChange installs a non-blocking callback invoked when a proxied TCP
// or UDP flow opens or closes.
func (s *Session) SetOnFlowChange(fn func()) {
	if s == nil || s.eng == nil {
		return
	}
	s.eng.SetOnFlowChange(fn)
}

// RelayHealth is how the TCP relays through proxy that started at since
// or later go; see engine.RelayHealth.
func (s *Session) RelayHealth(proxy string, since time.Time) engine.RelayHealth {
	if s == nil || s.eng == nil {
		return engine.RelayHealth{}
	}
	return s.eng.RelayHealth(proxy, since)
}

// SystemDNSHealth reports whether system DNS queries through the tunnel proxy
// are succeeding or degraded.
func (s *Session) SystemDNSHealth() engine.SystemDNSHealth {
	if s == nil || s.eng == nil {
		return engine.SystemDNSHealth{}
	}
	return s.eng.SystemDNSHealth()
}

// AutoMatches returns the processes the auto matcher currently attributes to
// rules. Empty when the engine has no inspector.
func (s *Session) AutoMatches() []engine.AutoMatch {
	if s == nil || s.eng == nil {
		return nil
	}
	return s.eng.AutoMatches()
}

// SetOnKillSwitchTarget registers a callback invoked once per unique
// executable path when a process matches a proxy rule with KillSwitch enabled.
func (s *Session) SetOnKillSwitchTarget(fn func(path string)) {
	if s == nil || s.eng == nil {
		return
	}
	s.eng.SetOnKillSwitchTarget(fn)
}

// DirectSnapshot returns the programs whose traffic went direct without a
// matching rule, their event feed, and the feed's generation.
func (s *Session) DirectSnapshot() ([]engine.DirectProc, []logbuf.Event, uint64) {
	if s == nil || s.eng == nil {
		return nil, nil, 0
	}
	return s.eng.DirectSnapshot()
}

// DirectSince returns the unmatched programs, events added after sinceGen,
// the current feed generation, and whether a gap occurred.
func (s *Session) DirectSince(sinceGen uint64) ([]engine.DirectProc, []logbuf.Event, uint64, bool) {
	if s == nil || s.eng == nil {
		return nil, nil, 0, false
	}
	return s.eng.DirectSince(sinceGen)
}

// SetOnDirectChange installs a non-blocking callback invoked when unmatched
// direct events are recorded or cleared.
func (s *Session) SetOnDirectChange(fn func()) {
	if s == nil || s.eng == nil {
		return
	}
	s.eng.SetOnDirectChange(fn)
}

// DirectCount returns the number of non-system unmatched programs active within window.
func (s *Session) DirectCount(now time.Time, window time.Duration) int {
	if s == nil || s.eng == nil {
		return 0
	}
	return s.eng.DirectCount(now, window)
}

// ClearDirectEvents empties the unmatched-traffic feed.
func (s *Session) ClearDirectEvents() {
	if s == nil || s.eng == nil {
		return
	}
	s.eng.ClearDirectEvents()
}

// RUStats returns a thread-safe snapshot of RU protection and leak counters.
func (s *Session) RUStats() engine.RUStats {
	if s == nil || s.eng == nil {
		return engine.RUStats{}
	}
	return s.eng.RUStats()
}

// RecordExternalRUTraffic feeds externally observed RU traffic into the
// running engine's RU stats, structured logging, and connection log.
func (s *Session) RecordExternalRUTraffic(process, dest, domain, proxy, reason string, viaProxy bool) {
	if s == nil || s.eng == nil {
		return
	}
	s.eng.RecordExternalRUTraffic(process, dest, domain, proxy, reason, viaProxy)
}

func (s *Session) ruObserver() func(vless.RUTrafficEvent) {
	if s == nil {
		return nil
	}
	if s.onRU != nil {
		return s.onRU
	}
	if s.eng == nil {
		return nil
	}
	return s.handleRUTraffic
}

func (s *Session) handleRUTraffic(ev vless.RUTrafficEvent) {
	if s == nil || s.eng == nil {
		return
	}
	if ShouldForwardRUTraffic(ev) {
		s.eng.RecordExternalRUTraffic(ev.Inbound, ev.Dest, ev.Domain, ev.Proxy, ev.Reason, ev.ViaProxy)
	}
}

// ShouldForwardRUTraffic reports whether an externally observed bridge
// RUTrafficEvent should be forwarded to Engine.RecordExternalRUTraffic without
// double-counting connections already recorded by the capture engine.
func ShouldForwardRUTraffic(ev vless.RUTrafficEvent) bool {
	if ev.Inbound != "ashgate" {
		return true
	}
	if !ev.ViaProxy {
		// engine/tcp.go already increments ProtectedCount when Direct() is true.
		return false
	}
	// engine.decide already recorded RU IP leaks; forward only sniffed/domain
	// leaks whose destination host is not already a Russian IP.
	return ev.Domain != "" && !destIsRUIP(ev.Dest)
}

func destIsRUIP(dest string) bool {
	host := dest
	if h, _, err := net.SplitHostPort(dest); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return rubypass.ContainsAddr(addr)
}

// Traffic is bytes relayed by this session.
func (s *Session) Traffic() (up, down int64) {
	if s == nil || s.eng == nil {
		return 0, 0
	}
	return s.eng.Traffic()
}

// UDPQueueDrops is how many captured datagrams the UDP queue discarded
// because the workers could not keep up. It is cumulative for the session.
func (s *Session) UDPQueueDrops() int64 {
	if s == nil || s.udp == nil {
		return 0
	}
	return s.udp.drops()
}

// Stop asks the engine to exit. It is safe to call more than once.
func (s *Session) Stop() {
	if s != nil && s.cancel != nil {
		s.cancel()
	}
}

// Running reports whether the capture loop has not finished yet.
func (s *Session) Running() bool {
	if s == nil || s.done == nil {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// Done is closed after the driver handles have been released.
func (s *Session) Done() <-chan struct{} {
	if s == nil || s.done == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return s.done
}

// Failed is closed the moment capture fails by itself, before the teardown
// that ends with Done, which can take seconds (handles, workers, driver).
// The kill switch blocks at once instead of waiting for Done.
func (s *Session) Failed() <-chan struct{} {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed == nil {
		s.failed = make(chan struct{})
		if s.err != nil {
			close(s.failed)
		}
	}
	return s.failed
}

// Err is the first background failure, if the capture loop stopped by itself.
func (s *Session) Err() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Session) setErr(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return
	}
	s.err = err
	if s.failed == nil {
		s.failed = make(chan struct{})
	}
	close(s.failed)
}

// WireVLESS starts or updates the local bridges for every VLESS proxy and
// writes each SOCKS address into Proxy.Local. Proxies that fail to start
// get an empty Local; their error is in the status map and the returned error.
func WireVLESS(ctx context.Context, m *vless.Manager, cfg *config.Config) (map[string]vless.Status, error) {
	return WireVLESSWithObserver(ctx, m, cfg, nil)
}

// WireVLESSWithObserver is WireVLESS with an optional RU-traffic observer
// attached to each bridge's routing configuration.
func WireVLESSWithObserver(ctx context.Context, m *vless.Manager, cfg *config.Config, onRU func(vless.RUTrafficEvent)) (map[string]vless.Status, error) {
	if m == nil || cfg == nil {
		return nil, vless.ErrBridgeNotRunning
	}
	items := make([]vless.Endpoint, 0)
	// Server names below are looked up with these (test) resolvers.
	bootstrap.Default.SetServers(cfg.DNS.Bootstrap)
	routing := RoutingFor(cfg)
	routing.OnRUTraffic = onRU
	empty := map[string]bool{}
	for i := range cfg.Proxies {
		p := &cfg.Proxies[i]
		if p.Type != "vless" {
			continue
		}
		if p.Sub != nil && p.VLESS == nil {
			// A subscription with no usable server: no bridge, so its
			// traffic is refused, never sent direct.
			empty[p.Name] = true
			continue
		}
		if err := p.Prepare(); err != nil {
			return nil, fmt.Errorf("прокси %s: %w", p.Name, err)
		}
		rt := routing
		rt.ProxyName = p.Name
		items = append(items, vless.Endpoint{
			Name: p.Name, Address: p.Address, Params: *p.VLESS,
			Inbound: vless.Inbound{Port: p.SOCKSPort, User: p.LocalUser, Pass: p.LocalPass},
			Routing: rt,
		})
	}
	status, err := m.Sync(ctx, items)
	if status == nil {
		status = map[string]vless.Status{}
	}
	for name := range empty {
		status[name] = vless.Status{Err: "Подписка: нет рабочих серверов"}
	}
	for i := range cfg.Proxies {
		p := &cfg.Proxies[i]
		st, ok := status[p.Name]
		if ok && st.SOCKS != "" {
			p.Local, p.LocalAuthUser, p.LocalAuthPass = st.SOCKS, st.User, st.Pass
		} else if p.Type == "vless" {
			p.Local, p.LocalAuthUser, p.LocalAuthPass = "", "", ""
		}
	}
	return status, err
}

// RoutingFor is what every bridge does besides proxying: the bypass names
// (Russian zones, preset domains, and direct domains) go direct, built-in
// Russian IP ranges go direct when RU protection is on, exclusions force the
// VLESS proxy, and port 53 goes to Xray's DNS.
func RoutingFor(cfg *config.Config) vless.Routing {
	if cfg == nil {
		return vless.Routing{}
	}
	servers := cfg.DNS.ProxyDNSServers()
	var excludeIPs []string
	for _, p := range cfg.ExcludedBypassPrefixes() {
		excludeIPs = append(excludeIPs, p.String())
	}
	rt := vless.Routing{
		TunnelDNS:        cfg.GlobalProxy != "",
		Direct:           cfg.EffectiveBypassDomains(),
		ExcludeDomains:   cfg.ExcludedBypassDomains(),
		ExcludeIPs:       excludeIPs,
		RUProtection:     cfg.RUProtectionEnabled(),
		ProtectPublished: cfg.RUProtectPublishedEnabled(),
		DNS:              vless.DNSServers(servers),
	}
	for _, s := range servers {
		if host, _, err := net.SplitHostPort(s); err == nil && net.ParseIP(host) != nil {
			rt.Raw = s
			break
		}
	}
	return rt
}

// LogBridges writes one Russian line per bridge that is up or failed.
func LogBridges(logs *logbuf.Buffer, status map[string]vless.Status) {
	if logs == nil {
		return
	}
	for name, st := range status {
		if st.Err != "" {
			logs.Add(logbuf.Event{Process: "ashgate", Proto: "TCP", Via: name, Status: "error", Error: st.Err})
			continue
		}
		if st.Published != "" {
			logs.Add(logbuf.Event{Process: "ashgate", Proto: "TCP", Dest: st.Published, Via: name, Status: "open"})
		}
	}
}

func cloneConfig(cfg *config.Config) (*config.Config, error) {
	if cfg == nil {
		return nil, errors.New("пустая конфигурация")
	}
	out := config.DeepCopy(cfg)
	out.ApplyDefaults()
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return out, nil
}

func copyWiredProxyLocals(dst, src *config.Config) {
	if dst == nil || src == nil || len(src.Proxies) == 0 {
		return
	}
	byName := make(map[string]config.Proxy, len(src.Proxies))
	for _, p := range src.Proxies {
		byName[p.Name] = p
	}
	for i := range dst.Proxies {
		if sp, ok := byName[dst.Proxies[i].Name]; ok {
			dst.Proxies[i].Local = sp.Local
			dst.Proxies[i].LocalAuthUser = sp.LocalAuthUser
			dst.Proxies[i].LocalAuthPass = sp.LocalAuthPass
		}
	}
}
