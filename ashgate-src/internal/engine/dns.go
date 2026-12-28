package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/httpproxy"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rubypass"
	"ashgate/internal/rules"
	"ashgate/internal/vless"
)

// System DNS. The Windows DNS client (svchost.exe) resolves for every
// program that calls getaddrinfo, and browsers fall back to it when their
// own lookup fails. A DNS packet whose program is still unknown after the
// hold may come from any program too. Either can carry the name a routed
// program asked for, so neither goes to the provider's DNS unless the name
// is a bypass name; everything else goes through one tunnel proxy.

// nameSet holds bypass suffixes.
type nameSet map[string]struct{}

func newNameSet(domains []string) nameSet {
	s := make(nameSet, len(domains))
	for _, d := range domains {
		d = strings.Trim(strings.ToLower(d), ".")
		if d != "" {
			s[d] = struct{}{}
		}
	}
	return s
}

// bypass reports whether a lookup of name goes to the provider's DNS
// unchanged: a bypass domain or its subdomain, a local name, or a reverse
// lookup of a private address.
func (s nameSet) bypass(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" {
		return false
	}
	if rubypass.IsLocalOrPrivateDNSName(name) {
		return true
	}
	for n := name; ; {
		if _, ok := s[n]; ok {
			return true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return false
		}
		n = n[i+1:]
	}
}

// excludeNameSet holds domain suffixes excluded from bypass. Unlike nameSet,
// it never includes localNames or private PTR checks.
type excludeNameSet map[string]struct{}

func newExcludeNameSet(domains []string) excludeNameSet {
	if len(domains) == 0 {
		return nil
	}
	s := make(excludeNameSet, len(domains))
	for _, d := range domains {
		d = strings.Trim(strings.ToLower(d), ".")
		if d != "" {
			s[d] = struct{}{}
		}
	}
	return s
}

func (s excludeNameSet) matches(name string) bool {
	if len(s) == 0 {
		return false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" {
		return false
	}
	for n := name; ; {
		if _, ok := s[n]; ok {
			return true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return false
		}
		n = n[i+1:]
	}
}

func (s *snapshot) isBypassDomain(name string) bool {
	return s.global == "" && s.bypassNames.bypass(name) && !s.excludeNames.matches(name)
}

func (s *snapshot) isExcludedIP(addr netip.Addr) bool {
	if !addr.IsValid() || len(s.excludePrefixes) == 0 {
		return false
	}
	addr = addr.Unmap()
	for _, p := range s.excludePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// question returns the first question of a DNS query and where it ends.
func question(msg []byte) (name string, qtype uint16, end int, ok bool) {
	if len(msg) < 12 || msg[2]&0x80 != 0 || binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return "", 0, 0, false
	}
	var b strings.Builder
	off := 12
	for {
		if off >= len(msg) {
			return "", 0, 0, false
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		// A query has no compression pointers; anything else is not one.
		if l&0xC0 != 0 || off+l > len(msg) || b.Len()+l > 254 {
			return "", 0, 0, false
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.Write(msg[off : off+l])
		off += l
	}
	if off+4 > len(msg) {
		return "", 0, 0, false
	}
	return b.String(), binary.BigEndian.Uint16(msg[off:]), off + 4, true
}

// servfail answers query with SERVFAIL, so the program stops waiting
// instead of retrying or falling back to another resolver.
func servfail(query []byte) []byte {
	_, _, end, ok := question(query)
	if !ok {
		return nil
	}
	out := make([]byte, end)
	copy(out, query[:end])
	out[2] = 0x80 | query[2]&0x79 // a response; opcode and RD as asked
	out[3] = 0x80 | 2             // RA, SERVFAIL
	binary.BigEndian.PutUint16(out[4:], 1)
	clear(out[6:12])
	return out
}

// payloadOf is the UDP or TCP payload of a parsed packet.
func payloadOf(pkt []byte, h *packet.Header) []byte {
	if h.PayloadLen <= 0 || h.PayloadOff <= 0 || h.PayloadOff+h.PayloadLen > len(pkt) {
		return nil
	}
	return pkt[h.PayloadOff : h.PayloadOff+h.PayloadLen]
}

// systemProxy picks the proxy for system DNS: dns.systemResolverProxy, or
// the proxy of the first enabled proxy rule, VLESS first. None means no
// program is routed, so there is nothing to keep from the provider.
func systemProxy(cfg *config.Config, proxies map[string]config.Proxy) (config.Proxy, bool) {
	if !cfg.DNS.SystemTunnel() {
		return config.Proxy{}, false
	}
	if p, ok := proxies[cfg.DNS.SystemResolverProxy]; ok && cfg.DNS.SystemResolverProxy != "" {
		return p, true
	}
	var first *config.Proxy
	for _, r := range cfg.EffectiveRules() {
		if !r.IsEnabled() || r.Action != "proxy" {
			continue
		}
		p, ok := proxies[r.Proxy]
		if !ok {
			continue
		}
		if p.Type == "vless" {
			return p, true
		}
		if first == nil {
			first = &p
		}
	}
	if first != nil {
		return *first, true
	}
	return config.Proxy{}, false
}

// systemDNS decides a DNS packet of the Windows DNS client or of an unknown
// program; proc is empty for the latter.
func (e *Engine) systemDNS(pkt []byte, h *packet.Header, meta Meta, proc rules.Process, snap *snapshot) Result {
	if snap.sysProxy == nil {
		if h.Proto == packet.ProtoTCP && !(h.SYN && !h.ACK) && proc.PID == 0 {
			// As for any mid-connection packet without a program.
			e.rememberBlock(h)
			return Result{Action: ActionDrop}
		}
		e.logDNSRoute(logging.EventDNSSystemRoute, "DNS query took the system path", h, proc, "", "no system DNS proxy")
		e.logDNSRoute(logging.EventDNSQueryDirect, "DNS query sent directly", h, proc, "direct", "no system DNS proxy")
		e.logDecision(h, proc, snap, rules.NoRule(""), "direct", "system DNS: no proxy")
		e.debugDNS(h, proc, "DNS Windows: нет прокси для туннеля")
		e.rememberDirectExceptDNS(h, nil)
		return Result{Action: ActionPass}
	}
	p := *snap.sysProxy
	if h.Proto == packet.ProtoTCP {
		if !(h.SYN && !h.ACK) {
			// Opened before capture; Windows asks again on a new one.
			e.rememberBlock(h)
			return Result{Action: ActionDrop}
		}
		// The name is not visible before the handshake: all of it goes
		// through the tunnel. Windows uses TCP only after a truncated answer.
		e.logDNSRoute(logging.EventDNSQueryProxy, "DNS query sent through the tunnel", h, proc, p.Name, "system dns")
		e.logDecision(h, proc, snap, rules.NoRule(p.Name), "proxy", "system DNS")
		return e.startTCP(pkt, h, meta, proc, p, snap, "", nil, "", true, false, packet.Addr{})
	}
	if h.Frag {
		e.dropFragment(h)
		return Result{Action: ActionDrop}
	}
	if name, _, _, ok := question(payloadOf(pkt, h)); ok && snap.isBypassDomain(name) {
		e.logDNSRoute(logging.EventDNSSystemRoute, "DNS query took the system path", h, proc, "", "bypass name")
		e.logDNSRoute(logging.EventDNSQueryDirect, "DNS query sent directly", h, proc, "direct", "bypass name")
		e.logDecision(h, proc, snap, rules.NoRule(""), "direct", "system DNS: bypass name")
		return Result{Action: ActionPass}
	}
	e.logDNSRoute(logging.EventDNSQueryProxy, "DNS query sent through the tunnel", h, proc, p.Name, "system dns")
	e.logDecision(h, proc, snap, rules.NoRule(p.Name), "proxy", "system DNS")
	return e.startUDP(pkt, h, meta, proc, p, snap, "", nil, "", false, true, false, packet.Addr{})
}

// logDNSRoute records one DNS routing decision. Only metadata is logged: the
// query payload never is. Repeats of the same (event, process, destination,
// proxy, reason) are rate-limited; the routing summary does not cover them.
// It is safe under e.mu, and dnsRL is safe from the UDP goroutines too.
func (e *Engine) logDNSRoute(event, msg string, h *packet.Header, proc rules.Process, proxy, reason string) {
	if logging.Default() == nil {
		return
	}
	if e.dnsRL == nil {
		e.dnsRL = logging.NewRateLimiter(logRateWindow, logRateKeys)
	}
	key := event + "|" + display(proc) + "|" + strconv.FormatUint(uint64(proc.PID), 10) + "|" +
		h.Dst.String() + "|" + proxy + "|" + reason
	if !e.dnsRL.Record(key) {
		return
	}
	logging.Debug(context.Background(), "dns", event, msg,
		"proto", protoName(h.Proto), "dest", h.Dst.String(), "proxy", proxy,
		"reason", reason, "process", display(proc), "process_pid", proc.PID)
}

// logDNSRedirected records an INFO event when a proxied app's DNS query to a
// Russian resolver is rewritten to a foreign resolver inside the tunnel.
// Domain names are never logged at INFO level.
func (e *Engine) logDNSRedirected(h *packet.Header, proc rules.Process, newDst packet.Addr, proxy, reason string) {
	if logging.Default() == nil {
		return
	}
	if e.dnsRL == nil {
		e.dnsRL = logging.NewRateLimiter(logRateWindow, logRateKeys)
	}
	procName := display(proc)
	proto := protoName(h.Proto)
	origDest := h.Dst.String()
	newDest := newDst.String()
	key := logging.EventDNSRedirected + "|" + proto + "|" + procName + "|" + strconv.FormatUint(uint64(proc.PID), 10) + "|" +
		origDest + "|" + newDest + "|" + proxy + "|" + reason
	if !e.dnsRL.Record(key) {
		return
	}
	logging.Info(context.Background(), "dns", logging.EventDNSRedirected,
		"DNS query to a Russian resolver redirected to a foreign tunnel resolver",
		"orig_dest", origDest, "new_dest", newDest,
		"proto", proto, "proxy", proxy,
		"process", procName, "process_pid", proc.PID, "reason", reason)
}

// dohServers are public resolvers Windows can use with DNS over HTTPS
// (its built-in templates, AdGuard and Yandex). Their port 443 carries
// only DNS.
var dohServers = func() map[packet.Addr]struct{} {
	m := map[packet.Addr]struct{}{}
	for _, ip := range []string{
		"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
		"94.140.14.14", "94.140.15.15", "77.88.8.8", "77.88.8.1",
		"2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888",
		"2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9",
		"2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
		"2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff",
	} {
		m[packet.FromIP(net.ParseIP(ip), 443)] = struct{}{}
	}
	return m
}()

func isDoHServer(a packet.Addr) bool {
	_, ok := dohServers[a]
	return ok
}

// encryptedDNS reports DNS over TLS (TCP 853), DNS over QUIC (UDP 853), or
// over HTTPS (443, TCP or QUIC, to a resolver in dohServers).
func encryptedDNS(h *packet.Header) bool {
	if h.Dst.Port == 853 {
		return h.Proto == packet.ProtoTCP || h.Proto == packet.ProtoUDP
	}
	return isDoHServer(h.Dst)
}

// isRUEncryptedDNS reports encrypted DNS aimed at a Russian resolver: Yandex
// DNS over HTTPS/QUIC (443) or TLS/QUIC (853), or any Russian CIDR over
// DoT/DoQ (853). Ordinary Russian HTTPS websites on 443 are not matched.
func isRUEncryptedDNS(h *packet.Header, dstAddr netip.Addr) bool {
	if h.Dst.Port == 853 && (h.Proto == packet.ProtoTCP || h.Proto == packet.ProtoUDP) {
		return rubypass.IsYandexDNSIP(dstAddr) || rubypass.ContainsAddr(dstAddr)
	}
	return h.Dst.Port == 443 && rubypass.IsYandexDNSIP(dstAddr)
}

func (e *Engine) blockRUEncryptedDNS(h *packet.Header, proc rules.Process, snap *snapshot, dec rules.Decision, proxyName, parent string) Result {
	e.ruStats.noteYandexDoHBlocked()
	e.logYandexDoHBlocked(proc, h.Dst)
	e.logDecision(h, proc, snap, dec, "block", "ru protection: yandex doh blocked")
	e.log(logbuf.Event{
		Process: display(proc),
		Path:    proc.Path,
		PID:     proc.PID,
		Proto:   protoName(h.Proto),
		Dest:    h.Dst.String(),
		Via:     proxyName,
		Status:  "blocked",
		Parent:  parent,
		Error:   "Yandex DoH заблокирован для защиты IP моста (переключение на DNS:53)",
	})
	if h.Proto == packet.ProtoTCP {
		return e.reset(h)
	}
	e.rememberBlock(h)
	e.dropFragment(h)
	return Result{Action: ActionDrop, rejectTransport: true}
}

// systemEncryptedDNS sends the Windows DNS client's DoT and DoH through
// the system DNS proxy, to the resolver Windows chose. The names inside
// are not visible, so none can be let through for the provider's DNS;
// sent direct, the provider would still see every lookup's time and size
// next to a routed program's traffic.
func (e *Engine) systemEncryptedDNS(pkt []byte, h *packet.Header, meta Meta, proc rules.Process, snap *snapshot) Result {
	if snap.sysProxy == nil {
		e.logDNSRoute(logging.EventDNSQueryDirect, "DNS query sent directly", h, proc, "direct", "no system DNS proxy")
		e.logDecision(h, proc, snap, rules.NoRule(""), "direct", "system encrypted DNS: no proxy")
		e.rememberDirect(h, nil)
		return Result{Action: ActionPass}
	}
	p := *snap.sysProxy
	dstAddr := dstNetIP(h.Dst)
	ruEncrypted := rubypass.IsYandexDNSIP(dstAddr) || rubypass.ContainsAddr(dstAddr)
	if ruEncrypted && snap.ruProtection {
		return e.blockRUEncryptedDNS(h, proc, snap, rules.NoRule(p.Name), p.Name, "")
	}
	if h.Proto == packet.ProtoTCP && !(h.SYN && !h.ACK) {
		// Opened before capture: reset, Windows reconnects through the tunnel.
		e.logDNSRoute(logging.EventDNSQueryProxy, "DNS query sent through the tunnel", h, proc, p.Name, "system encrypted dns")
		e.logDecision(h, proc, snap, rules.NoRule(p.Name), "proxy", "system encrypted DNS")
		return e.reset(h)
	}
	ruViaProxy := false
	if ruEncrypted {
		e.recordRUViaProxy(proc, h.Dst, protoName(h.Proto), "", p.Name, "yandex_doh")
		ruViaProxy = true
	}
	e.logDNSRoute(logging.EventDNSQueryProxy, "DNS query sent through the tunnel", h, proc, p.Name, "system encrypted dns")
	e.logDecision(h, proc, snap, rules.NoRule(p.Name), "proxy", "system encrypted DNS")
	if h.Proto == packet.ProtoTCP {
		return e.startTCP(pkt, h, meta, proc, p, snap, "", nil, "", false, ruViaProxy, packet.Addr{})
	}
	// QUIC that the proxy cannot carry is dropped, never sent direct:
	// Windows then uses DoH over TCP.
	return e.startUDP(pkt, h, meta, proc, p, snap, "", nil, "", true, false, ruViaProxy, packet.Addr{})
}

// forwardDNSTCP sends one query as DNS over TCP through the flow's proxy:
// HTTP proxies have no UDP, and system DNS through SOCKS5 must not depend
// on UDP ASSOCIATE, which many servers lack.
func (e *Engine) forwardDNSTCP(ctx context.Context, flow *udpFlow, payload []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	flow.mu.Lock()
	closed := flow.closed
	flow.mu.Unlock()
	if closed {
		return nil
	}
	server := flow.relay.String()
	var resp []byte
	var err error
	if flow.proxy.Type == "http" {
		resp, err = httpproxy.DNSQuery(ctx, flow.proxy, server, payload)
	} else {
		resp, err = e.dnsTCP(ctx, flow.proxy, flow.relay, payload)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		flow.stat.fail(err.Error(), e.now())
		e.log(logbuf.Event{Process: display(flow.proc), PID: flow.proc.PID, Proto: "UDP", Dest: flow.orig.String(), Via: flow.proxy.Name, Status: "error", Error: err.Error()})
		logging.Warn(ctx, "dns", logging.EventDNSQueryFailed, "DNS query failed",
			"err", err, "proto", "UDP", "dest", flow.orig.String(),
			"proxy", flow.proxy.Name, "process", display(flow.proc), "process_pid", flow.proc.PID)
		e.failDNSWithError(flow, payload, err)
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if flow.sys {
		e.noteSystemDNSSuccess(flow.proxy)
	}
	n := int64(len(resp))
	flow.down.Add(n)
	e.bytesDown.Add(n)
	if flow.stat != nil {
		flow.stat.down.Add(n)
	}
	if flow.owner != nil {
		flow.owner.down.Add(n)
	}
	if flow.orig.Port == 53 {
		e.noteFlowDNSAnswer(resp, flow)
	}
	return e.injectUDP(flow, resp)
}

// dnsTCP is one DNS-over-TCP exchange with server through p.
func (e *Engine) dnsTCP(ctx context.Context, p config.Proxy, server packet.Addr, query []byte) ([]byte, error) {
	if len(query) == 0 || len(query) > 65535 {
		return nil, errors.New("dns query has an invalid length")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := e.dial.DialTCP(ctx, p, server.NetIP().String(), server.Port)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	msg := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(msg, uint16(len(query)))
	copy(msg[2:], query)
	if _, err := c.Write(msg); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return resp, nil
}

// failDNS answers a DNS query that could not go through the proxy with
// SERVFAIL. Nothing is sent directly instead.
func (e *Engine) failDNS(flow *udpFlow, query []byte) {
	e.failDNSWithError(flow, query, nil)
}

func (e *Engine) failDNSWithError(flow *udpFlow, query []byte, err error) {
	if flow != nil && flow.sys {
		pending := e.sysDNS.takePendingUDPError(flow.proxy.Name)
		if err == nil {
			err = pending
		}
		e.noteSystemDNSFailure(flow.proxy, err)
	}
	if flow != nil && flow.orig.Port == 53 {
		if resp := servfail(query); resp != nil {
			_ = e.injectUDP(flow, resp)
		}
	}
}

// SystemDNSHealth reports whether system DNS queries (systemResolver == "tunnel")
// are succeeding or failing through the configured tunnel proxy.
type SystemDNSHealth struct {
	Enabled             bool      `json:"enabled"`         // systemResolver == "tunnel"
	Proxy               string    `json:"proxy,omitempty"` // resolved sysProxy name
	Degraded            bool      `json:"degraded"`        // true when tunnel system DNS is failing
	ConsecutiveFailures int       `json:"consecutiveFailures"`
	LastError           string    `json:"lastError,omitempty"`
	LastFailureAt       time.Time `json:"lastFailureAt,omitempty"`
	LastSuccessAt       time.Time `json:"lastSuccessAt,omitempty"`
}

const (
	systemDNSDegradedThreshold = 2
	maxSystemDNSErrorLen       = 200
	maxPendingSysDNSQueries    = 256
	maxErroredSysUDPEvents     = 256
)

type sysDNSQueryKey struct {
	id    uint16
	qname string
}

type sysUDPEventKey struct {
	process string
	pid     uint32
	dest    string
	via     string
}

type sysDNSHealthTracker struct {
	mu                  sync.Mutex
	degraded            bool
	consecutiveFailures int
	lastError           string
	lastFailureAt       time.Time
	lastSuccessAt       time.Time
	pendingUDPErr       map[string]string
	erroredUDP          map[sysUDPEventKey]int
	staleCloseUDP       map[sysUDPEventKey]int
	pendingQueries      map[sysDNSQueryKey]struct{}
}

func (t *sysDNSHealthTracker) reset() {
	t.mu.Lock()
	t.degraded = false
	t.consecutiveFailures = 0
	t.lastError = ""
	t.lastFailureAt = time.Time{}
	t.lastSuccessAt = time.Time{}
	clear(t.pendingUDPErr)
	clear(t.erroredUDP)
	clear(t.staleCloseUDP)
	clear(t.pendingQueries)
	t.mu.Unlock()
}

func (t *sysDNSHealthTracker) expectStaleClose(key sysUDPEventKey) {
	t.mu.Lock()
	if t.staleCloseUDP == nil {
		t.staleCloseUDP = make(map[sysUDPEventKey]int, 16)
	} else if _, ok := t.staleCloseUDP[key]; !ok && len(t.staleCloseUDP) >= maxErroredSysUDPEvents {
		clear(t.staleCloseUDP)
	}
	t.staleCloseUDP[key]++
	t.mu.Unlock()
}

func (t *sysDNSHealthTracker) consumeStaleClose(key sysUDPEventKey) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := t.staleCloseUDP[key]
	if n <= 0 {
		return false
	}
	if n == 1 {
		delete(t.staleCloseUDP, key)
	} else {
		t.staleCloseUDP[key] = n - 1
	}
	return true
}

func (t *sysDNSHealthTracker) recordUDPError(key sysUDPEventKey, msg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pendingUDPErr == nil {
		t.pendingUDPErr = make(map[string]string, 4)
	}
	if msg != "" {
		t.pendingUDPErr[key.via] = msg
	}
	if t.erroredUDP == nil {
		t.erroredUDP = make(map[sysUDPEventKey]int, 16)
	} else if _, ok := t.erroredUDP[key]; !ok && len(t.erroredUDP) >= maxErroredSysUDPEvents {
		clear(t.erroredUDP)
	}
	t.erroredUDP[key]++
}

func (t *sysDNSHealthTracker) takePendingUDPError(proxy string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.pendingUDPErr) == 0 {
		return nil
	}
	msg := t.pendingUDPErr[proxy]
	delete(t.pendingUDPErr, proxy)
	if msg == "" {
		return nil
	}
	return errors.New(msg)
}

func (t *sysDNSHealthTracker) consumeUDPError(key sysUDPEventKey) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := t.erroredUDP[key]
	if n <= 0 {
		return false
	}
	if n == 1 {
		delete(t.erroredUDP, key)
	} else {
		t.erroredUDP[key] = n - 1
	}
	return true
}

func (t *sysDNSHealthTracker) clearUDPError(key sysUDPEventKey) {
	t.mu.Lock()
	delete(t.erroredUDP, key)
	t.mu.Unlock()
}

func (t *sysDNSHealthTracker) noteQuery(id uint16, qname string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pendingQueries == nil {
		t.pendingQueries = make(map[sysDNSQueryKey]struct{}, 32)
	} else if len(t.pendingQueries) >= maxPendingSysDNSQueries {
		clear(t.pendingQueries)
	}
	t.pendingQueries[sysDNSQueryKey{id: id, qname: qname}] = struct{}{}
}

func (t *sysDNSHealthTracker) consumePendingQuery(id uint16, qname string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := sysDNSQueryKey{id: id, qname: qname}
	if _, ok := t.pendingQueries[k]; !ok {
		return false
	}
	delete(t.pendingQueries, k)
	return true
}

// SystemDNSHealth returns a thread-safe snapshot of whether system DNS
// queries through the tunnel proxy are succeeding or degraded.
func (e *Engine) SystemDNSHealth() SystemDNSHealth {
	if e == nil {
		return SystemDNSHealth{}
	}
	snap := e.snap.Load()
	if snap == nil || !snap.dns.SystemTunnel() {
		return SystemDNSHealth{}
	}
	proxyName := ""
	if snap.sysProxy != nil {
		proxyName = snap.sysProxy.Name
	}
	e.sysDNS.mu.Lock()
	defer e.sysDNS.mu.Unlock()
	return SystemDNSHealth{
		Enabled:             true,
		Proxy:               proxyName,
		Degraded:            e.sysDNS.degraded,
		ConsecutiveFailures: e.sysDNS.consecutiveFailures,
		LastError:           e.sysDNS.lastError,
		LastFailureAt:       e.sysDNS.lastFailureAt,
		LastSuccessAt:       e.sysDNS.lastSuccessAt,
	}
}

func (e *Engine) noteSystemDNSQuery(query []byte) {
	if e == nil || len(query) < 12 {
		return
	}
	qname, _, _, ok := question(query)
	if !ok {
		return
	}
	qname = strings.TrimSuffix(strings.ToLower(qname), ".")
	if qname == "" {
		return
	}
	id := binary.BigEndian.Uint16(query[:2])
	e.sysDNS.noteQuery(id, qname)
}

func (e *Engine) noteSystemDNSFailure(p config.Proxy, err error) {
	if e == nil || e.logClosed.Load() {
		return
	}
	snap := e.snap.Load()
	if snap == nil || !snap.dns.SystemTunnel() || snap.sysProxy == nil {
		return
	}
	if snap.sysProxy.Name != p.Name || !sameProxyTransport(*snap.sysProxy, p) {
		return
	}
	bridgeDown := (p.Type == "vless" && p.Local == "") ||
		errors.Is(err, vless.ErrBridgeNotRunning) ||
		(err != nil && strings.Contains(err.Error(), vless.ErrBridgeNotRunning.Error()))
	if err == nil && bridgeDown {
		err = vless.ErrBridgeNotRunning
	}
	now := e.now()
	e.sysDNS.mu.Lock()
	e.sysDNS.consecutiveFailures++
	if msg := sanitizeSystemDNSError(p, err); msg != "" {
		e.sysDNS.lastError = msg
	} else if e.sysDNS.lastError == "" {
		e.sysDNS.lastError = "system DNS proxy failed"
	}
	e.sysDNS.lastFailureAt = now
	if e.sysDNS.consecutiveFailures >= systemDNSDegradedThreshold || bridgeDown {
		e.sysDNS.degraded = true
	}
	e.sysDNS.mu.Unlock()
}

func (e *Engine) noteSystemDNSSuccess(p config.Proxy) {
	if e == nil || e.logClosed.Load() {
		return
	}
	snap := e.snap.Load()
	if snap == nil || !snap.dns.SystemTunnel() || snap.sysProxy == nil {
		return
	}
	if snap.sysProxy.Name != p.Name || !sameProxyTransport(*snap.sysProxy, p) {
		return
	}
	now := e.now()
	e.sysDNS.mu.Lock()
	e.sysDNS.consecutiveFailures = 0
	e.sysDNS.lastError = ""
	e.sysDNS.lastSuccessAt = now
	e.sysDNS.degraded = false
	e.sysDNS.mu.Unlock()
}

func (e *Engine) noteSystemDNSLogEvent(ev logbuf.Event) {
	if e == nil || e.logClosed.Load() {
		return
	}
	if (ev.Status != "error" && ev.Status != "closed") || !strings.HasSuffix(ev.Dest, ":53") {
		return
	}
	if !isSystemDNSProcessEvent(ev.Process, ev.PID) {
		return
	}
	snap := e.snap.Load()
	if snap == nil || !snap.dns.SystemTunnel() || snap.sysProxy == nil || ev.Via != snap.sysProxy.Name {
		return
	}
	p := *snap.sysProxy
	switch ev.Proto {
	case "UDP":
		key := sysUDPEventKey{process: ev.Process, pid: ev.PID, dest: ev.Dest, via: ev.Via}
		switch ev.Status {
		case "error":
			e.sysDNS.recordUDPError(key, ev.Error)
		case "closed":
			if e.sysDNS.consumeStaleClose(key) {
				e.sysDNS.consumeUDPError(key)
				return
			}
			if ev.BytesDown > 0 {
				e.sysDNS.clearUDPError(key)
				return
			}
			if e.sysDNS.consumeUDPError(key) {
				return
			}
			if ev.BytesUp > 0 {
				e.noteSystemDNSFailure(p, errors.New("system DNS UDP closed without response"))
			}
		}
	case "TCP":
		switch ev.Status {
		case "error":
			e.noteSystemDNSFailure(p, errors.New(ev.Error))
		case "closed":
			if ev.BytesDown > 0 {
				e.noteSystemDNSSuccess(p)
			} else if ev.BytesUp > 0 {
				e.noteSystemDNSFailure(p, errors.New("system DNS TCP closed without response"))
			}
		}
	}
}

func isSystemDNSProcessEvent(procName string, pid uint32) bool {
	if procName == "" || pid == 4 || rules.IsSystemDNS(procName) {
		return true
	}
	return pid != 0 && procName == "PID "+strconv.FormatUint(uint64(pid), 10)
}

func sanitizeSystemDNSError(p config.Proxy, err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	if msg == "" {
		return ""
	}
	msg = strings.NewReplacer("\r", " ", "\n", " ").Replace(msg)
	msg = logging.MaskKnownSecrets(msg, []string{p.Username, p.Password, p.LocalAuthUser, p.LocalAuthPass, p.Link})
	msg = logging.SanitizeText(msg)
	msg = logging.MaskHostsInText(msg)
	if runes := []rune(msg); len(runes) > maxSystemDNSErrorLen {
		msg = string(runes[:maxSystemDNSErrorLen-1]) + "…"
	}
	return msg
}

func systemDNSConfigChanged(prev, next *snapshot) bool {
	if prev == nil {
		return false
	}
	if next == nil || !next.dns.SystemTunnel() {
		return true
	}
	if prev.dns.SystemTunnel() != next.dns.SystemTunnel() {
		return true
	}
	if prev.sysProxy == nil && next.sysProxy == nil {
		return false
	}
	if prev.sysProxy == nil || next.sysProxy == nil {
		return true
	}
	return prev.sysProxy.Name != next.sysProxy.Name || !sameProxyTransport(*prev.sysProxy, *next.sysProxy)
}

func parseDNSServer(s string) (packet.Addr, bool) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return packet.Addr{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return packet.Addr{}, false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return packet.Addr{}, false
	}
	return packet.FromIP(ip, uint16(port)), true
}

// isRussianAddr reports whether a's IP belongs to a Russian range or Yandex.DNS.
func isRussianAddr(a packet.Addr) bool {
	ip := dstNetIP(a)
	return rubypass.ContainsAddr(ip) || rubypass.IsYandexDNSIP(ip)
}

// dnsRelay picks the server a proxied query is sent to, as host:port.
func dnsRelay(servers []string, n uint64) (packet.Addr, bool) {
	if len(servers) == 0 {
		return packet.Addr{}, false
	}
	return parseDNSServer(servers[int(n%uint64(len(servers)))])
}

func pickForeignFromList(servers []string, n uint64) (packet.Addr, bool) {
	count := 0
	for _, s := range servers {
		if addr, ok := parseDNSServer(s); ok && !isRussianAddr(addr) {
			count++
		}
	}
	if count == 0 {
		return packet.Addr{}, false
	}
	target := int(n % uint64(count))
	seen := 0
	for _, s := range servers {
		if addr, ok := parseDNSServer(s); ok && !isRussianAddr(addr) {
			if seen == target {
				return addr, true
			}
			seen++
		}
	}
	return packet.Addr{}, false
}

// pickForeignDNS picks a non-Russian DNS resolver via round-robin from
// snap.dnsServers, falling back to config.DefaultDNSServers if every configured
// entry is Russian or invalid.
func (e *Engine) pickForeignDNS(snap *snapshot) (packet.Addr, bool) {
	n := e.dnsRR.Add(1)
	if snap != nil {
		if addr, ok := pickForeignFromList(snap.dnsServers, n); ok {
			return addr, true
		}
	}
	return pickForeignFromList(config.DefaultDNSServers, n)
}

// noteDNSAnswer records A and AAAA answer records with their DNS TTL:
//   - excluded domains go into e.excludedIPs so subsequent flows stay on proxy;
//   - RU/bypass and non-RU domains go into e.ruResolved so non-CIDR RU IPs
//     (for example wbbasket.net on 185.53.*.*) bypass direct unless the same IP
//     also resolves for a non-RU domain (shared CDN edge conflict).
func (e *Engine) noteDNSAnswer(msg []byte) {
	e.noteFlowDNSAnswer(msg, nil)
}

func (e *Engine) noteFlowDNSAnswer(msg []byte, flow *udpFlow) {
	scope := ""
	if flow != nil && !flow.sys {
		scope = ruProcessScope(flow.proc)
	}
	snap := e.snap.Load()
	if snap != nil && snap.dns.SystemTunnel() && snap.sysProxy != nil && len(msg) >= 12 && msg[2]&0x80 != 0 && binary.BigEndian.Uint16(msg[4:6]) > 0 {
		if qname, _, ok := readDNSName(msg, 12); ok {
			id := binary.BigEndian.Uint16(msg[:2])
			if e.sysDNS.consumePendingQuery(id, strings.TrimSuffix(strings.ToLower(qname), ".")) {
				e.noteSystemDNSSuccess(*snap.sysProxy)
			}
		}
	}
	if len(msg) < 12 || msg[2]&0x80 == 0 || msg[3]&0x0f != 0 {
		return
	}
	if snap == nil {
		return
	}
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	if qdcount == 0 || ancount == 0 {
		return
	}
	qname, off, ok := readDNSName(msg, 12)
	if !ok {
		return
	}
	qname = strings.TrimSuffix(strings.ToLower(qname), ".")
	if qname == "" {
		return
	}
	isExcluded := snap.excludeNames.matches(qname)
	localName := rubypass.IsLocalOrPrivateDNSName(qname)
	if !isExcluded && localName {
		return
	}
	isRU := false
	if !isExcluded {
		if snap.ruProtection {
			isRU = snap.ruBypassNames.matches(qname)
		} else {
			isRU = rubypass.IsRussianDomain(qname)
		}
	}
	if off+4 > len(msg) {
		return
	}
	off += 4
	for i := 1; i < qdcount; i++ {
		off, ok = skipDNSName(msg, off)
		if !ok || off+4 > len(msg) {
			return
		}
		off += 4
	}
	now := e.now()
	for i := 0; i < ancount && off < len(msg); i++ {
		off, ok = skipDNSName(msg, off)
		if !ok || off+10 > len(msg) {
			return
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		ttlSec := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return
		}
		if rclass == 1 {
			var addr netip.Addr
			switch {
			case rtype == 1 && rdlen == 4:
				addr = netip.AddrFrom4([4]byte{msg[off], msg[off+1], msg[off+2], msg[off+3]})
			case rtype == 28 && rdlen == 16:
				var b [16]byte
				copy(b[:], msg[off:off+16])
				addr = netip.AddrFrom16(b).Unmap()
			}
			if addr.IsValid() {
				ttl := time.Duration(ttlSec) * time.Second
				cacheable := rubypass.IsCacheableResolvedIP(addr)
				if isExcluded {
					e.excludedIPs.add(addr, now)
				}
				if cacheable {
					if conflict, other := e.ruResolved.NoteScopedAt(addr, qname, isRU, ttl, now, scope); conflict {
						e.logRUIPConflict(addr, qname, other, isRU)
					}
				}
			}
		}
		off += rdlen
	}
}

func readDNSName(msg []byte, off int) (string, int, bool) {
	var b strings.Builder
	cur := off
	next := 0
	jumped := false
	jumps := 0
	for steps := 0; steps <= len(msg); steps++ {
		if cur >= len(msg) {
			return "", 0, false
		}
		l := int(msg[cur])
		if l == 0 {
			if !jumped {
				next = cur + 1
			}
			return b.String(), next, true
		}
		if l&0xc0 == 0xc0 {
			if cur+1 >= len(msg) || jumps >= 16 {
				return "", 0, false
			}
			if !jumped {
				next = cur + 2
				jumped = true
			}
			jumps++
			cur = int(l&0x3f)<<8 | int(msg[cur+1])
			continue
		}
		if l&0xc0 != 0 {
			return "", 0, false
		}
		cur++
		if cur+l > len(msg) || b.Len()+l > 254 {
			return "", 0, false
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.Write(msg[cur : cur+l])
		cur += l
	}
	return "", 0, false
}

func skipDNSName(msg []byte, off int) (int, bool) {
	cur := off
	for step := 0; step <= len(msg); step++ {
		if cur >= len(msg) {
			return 0, false
		}
		l := int(msg[cur])
		if l == 0 {
			return cur + 1, true
		}
		if l&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				return 0, false
			}
			return cur + 2, true
		}
		if l&0xc0 != 0 {
			return 0, false
		}
		cur += 1 + l
		if cur > len(msg) {
			return 0, false
		}
	}
	return 0, false
}
