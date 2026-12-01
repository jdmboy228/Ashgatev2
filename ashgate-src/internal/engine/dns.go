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
	"time"

	"ashgate/internal/config"
	"ashgate/internal/httpproxy"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rubypass"
	"ashgate/internal/rules"
)

// System DNS. The Windows DNS client (svchost.exe) resolves for every
// program that calls getaddrinfo, and browsers fall back to it when their
// own lookup fails. A DNS packet whose program is still unknown after the
// hold may come from any program too. Either can carry the name a routed
// program asked for, so neither goes to the provider's DNS unless the name
// is a bypass name; everything else goes through one tunnel proxy.

// localNames are the suffixes Xray's DNS always gives to the system
// resolver (its "localhost" server), on top of dotless names. Passing them
// here as well keeps such a lookup from looping svchost → Ashgate → Xray →
// svchost, and keeps LAN names such as router.lan on the LAN.
var localNames = []string{"local", "localdomain", "localhost", "lan", "home.arpa", "example", "invalid", "test"}

// nameSet holds bypass suffixes.
type nameSet map[string]struct{}

func newNameSet(domains []string) nameSet {
	s := nameSet{}
	for _, d := range append(append([]string(nil), localNames...), domains...) {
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
	if !strings.Contains(name, ".") || privatePTR(name) {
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
	return s.bypassNames.bypass(name) && !s.excludeNames.matches(name)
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

// privatePTR reports a reverse lookup of a loopback, private or link-local
// address: only the LAN can answer it.
func privatePTR(name string) bool {
	if rest, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		labels := strings.Split(rest, ".")
		n := len(labels)
		a, err := strconv.Atoi(labels[n-1])
		if err != nil {
			return false
		}
		b := -1
		if n >= 2 {
			if v, err := strconv.Atoi(labels[n-2]); err == nil {
				b = v
			}
		}
		switch {
		case a == 10, a == 127:
			return true
		case a == 192 && b == 168, a == 169 && b == 254:
			return true
		case a == 172 && b >= 16 && b <= 31:
			return true
		}
		return false
	}
	if rest, ok := strings.CutSuffix(name, ".ip6.arpa"); ok {
		// Nibbles, lowest first: the last ones are the top of the address.
		nib := strings.Split(rest, ".")
		n := len(nib)
		if n == 32 && nib[0] == "1" && strings.Trim(strings.Join(nib[1:], ""), "0") == "" {
			return true // ::1
		}
		if n < 3 || nib[n-1] != "f" {
			return false
		}
		switch nib[n-2] {
		case "c", "d": // fc00::/7
			return true
		case "e": // fe80::/10
			return strings.Contains("89ab", nib[n-3]) && len(nib[n-3]) == 1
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
		e.ruStats.noteYandexDoHBlocked()
		e.logYandexDoHBlocked(proc, h.Dst)
		e.logDecision(h, proc, snap, rules.NoRule(p.Name), "block", "ru protection: yandex doh blocked")
		e.log(logbuf.Event{
			Process: display(proc),
			Path:    proc.Path,
			PID:     proc.PID,
			Proto:   protoName(h.Proto),
			Dest:    h.Dst.String(),
			Via:     p.Name,
			Status:  "blocked",
			Error:   "Yandex DoH заблокирован для защиты IP моста (Windows переключится на DNS:53)",
		})
		if h.Proto == packet.ProtoTCP {
			return e.reset(h)
		}
		e.rememberBlock(h)
		e.dropFragment(h)
		return Result{Action: ActionDrop}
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
		e.failDNS(flow, payload)
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	n := int64(len(resp))
	flow.down.Add(n)
	e.bytesDown.Add(n)
	if flow.stat != nil {
		flow.stat.down.Add(n)
	}
	if flow.orig.Port == 53 {
		e.noteDNSAnswer(resp)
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
	if flow.orig.Port != 53 {
		return
	}
	if resp := servfail(query); resp != nil {
		_ = e.injectUDP(flow, resp)
	}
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

func isLocalOrPrivateDNSName(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" || !strings.Contains(name, ".") || privatePTR(name) {
		return true
	}
	for _, suf := range localNames {
		if name == suf || strings.HasSuffix(name, "."+suf) {
			return true
		}
	}
	return false
}

// noteDNSAnswer records A and AAAA answer records with their DNS TTL:
//   - excluded domains go into e.excludedIPs so subsequent flows stay on proxy;
//   - RU/bypass and non-RU domains go into e.ruResolved so non-CIDR RU IPs
//     (for example wbbasket.net on 185.53.*.*) bypass direct unless the same IP
//     also resolves for a non-RU domain (shared CDN edge conflict).
func (e *Engine) noteDNSAnswer(msg []byte) {
	if len(msg) < 12 || msg[2]&0x80 == 0 || msg[3]&0x0f != 0 {
		return
	}
	snap := e.snap.Load()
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
	localName := isLocalOrPrivateDNSName(qname)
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
				cacheable := addr.IsGlobalUnicast() && !addr.IsPrivate() && !rubypass.ContainsAddr(addr) && !rubypass.IsYandexDNSIP(addr)
				if isExcluded {
					e.excludedIPs.add(addr, now)
					if cacheable {
						e.ruResolved.note(addr, qname, false, ttl, now)
					}
				} else if cacheable {
					if conflict, other := e.ruResolved.note(addr, qname, isRU, ttl, now); conflict {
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
