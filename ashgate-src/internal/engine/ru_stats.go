package engine

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rules"
)

// RULeakSample describes one Russian-destination connection routed through a
// proxy tunnel.
type RULeakSample struct {
	Process string    `json:"process"`
	Dest    string    `json:"dest"`
	Domain  string    `json:"domain,omitempty"`
	Proxy   string    `json:"proxy"`
	Reason  string    `json:"reason,omitempty"`
	Time    time.Time `json:"time"`
}

// RUStats summarizes RU-traffic protection and proxy-leak counters for the
// engine lifetime.
type RUStats struct {
	ProtectedCount   int64            `json:"protectedCount"`
	ViaProxyTotal    int64            `json:"ruViaProxy"`
	ViaProxyByProc   map[string]int64 `json:"ruViaProxyByProcess,omitempty"`
	ViaProxyByProxy  map[string]int64 `json:"ruViaProxyByProxy,omitempty"`
	LastLeak         *RULeakSample    `json:"lastLeak,omitempty"`
	YandexDoHBlocked bool             `json:"yandexDoHBlocked,omitempty"`
}

const maxRUStatsKeys = 512

type ruStatsTracker struct {
	mu               sync.Mutex
	protectedCount   int64
	viaProxyTotal    int64
	viaProxyByProc   map[string]int64
	viaProxyByProxy  map[string]int64
	lastLeak         *RULeakSample
	yandexDoHBlocked bool
}

func (s *ruStatsTracker) noteProtected() {
	s.mu.Lock()
	s.protectedCount++
	s.mu.Unlock()
}

func (s *ruStatsTracker) noteYandexDoHBlocked() {
	s.mu.Lock()
	s.yandexDoHBlocked = true
	s.mu.Unlock()
}

func (s *ruStatsTracker) noteViaProxy(process, dest, domain, proxy, reason string, now time.Time) {
	s.mu.Lock()
	s.viaProxyTotal++
	if process != "" {
		if s.viaProxyByProc == nil {
			s.viaProxyByProc = make(map[string]int64, 8)
		}
		if _, exists := s.viaProxyByProc[process]; exists || len(s.viaProxyByProc) < maxRUStatsKeys {
			s.viaProxyByProc[process]++
		}
	}
	if proxy != "" {
		if s.viaProxyByProxy == nil {
			s.viaProxyByProxy = make(map[string]int64, 4)
		}
		if _, exists := s.viaProxyByProxy[proxy]; exists || len(s.viaProxyByProxy) < maxRUStatsKeys {
			s.viaProxyByProxy[proxy]++
		}
	}
	s.lastLeak = &RULeakSample{
		Process: process,
		Dest:    dest,
		Domain:  domain,
		Proxy:   proxy,
		Reason:  reason,
		Time:    now,
	}
	s.mu.Unlock()
}

func (s *ruStatsTracker) snapshot() RUStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := RUStats{
		ProtectedCount:   s.protectedCount,
		ViaProxyTotal:    s.viaProxyTotal,
		YandexDoHBlocked: s.yandexDoHBlocked,
	}
	if len(s.viaProxyByProc) > 0 {
		out.ViaProxyByProc = make(map[string]int64, len(s.viaProxyByProc))
		for k, v := range s.viaProxyByProc {
			out.ViaProxyByProc[k] = v
		}
	}
	if len(s.viaProxyByProxy) > 0 {
		out.ViaProxyByProxy = make(map[string]int64, len(s.viaProxyByProxy))
		for k, v := range s.viaProxyByProxy {
			out.ViaProxyByProxy[k] = v
		}
	}
	if s.lastLeak != nil {
		cp := *s.lastLeak
		out.LastLeak = &cp
	}
	return out
}

// RUStats returns a thread-safe snapshot of RU protection and leak counters.
func (e *Engine) RUStats() RUStats {
	if e == nil {
		return RUStats{}
	}
	return e.ruStats.snapshot()
}

// RecordExternalRUTraffic feeds externally observed RU traffic (for example
// VLESS published-port or sniffed-domain connections from runtime.Session)
// into RUStats, structured logging, and logbuf.
func (e *Engine) RecordExternalRUTraffic(process, dest, domain, proxy, reason string, viaProxy bool) {
	if e == nil {
		return
	}
	if viaProxy {
		e.recordRUViaProxyNames(process, dest, domain, proxy, reason)
		e.log(logbuf.Event{
			Process:    process,
			Dest:       dest,
			Domain:     domain,
			Via:        proxy,
			Status:     "open",
			RUViaProxy: true,
		})
		return
	}
	e.ruStats.noteProtected()
	e.logRUBypassed(process, dest, domain, reason)
	e.log(logbuf.Event{
		Process:    process,
		Dest:       dest,
		Domain:     domain,
		Via:        "direct",
		Status:     "direct",
		RUBypassed: true,
	})
}

func (e *Engine) recordRUViaProxy(proc rules.Process, dst packet.Addr, proto, domain, proxyName, reason string) {
	e.recordRUViaProxyDetail(display(proc), proc.PID, dst.String(), proto, domain, proxyName, reason)
}

func (e *Engine) recordRUViaProxyNames(procName, destStr, domain, proxyName, reason string) {
	e.recordRUViaProxyDetail(procName, 0, destStr, "", domain, proxyName, reason)
}

func (e *Engine) recordRUViaProxyDetail(procName string, procPID uint32, destStr, proto, domain, proxyName, reason string) {
	e.ruStats.noteViaProxy(procName, destStr, domain, proxyName, reason, e.now())
	if logging.Default() == nil {
		return
	}
	key := "ru_via_proxy|" + procName + "|" + destStr + "|" + domain + "|" + proxyName + "|" + reason
	if e.ruRL != nil && !e.ruRL.Record(key) {
		return
	}
	logging.Warn(context.Background(), "routing", logging.EventRoutingRUViaProxy,
		"Russian IP or domain routed through a proxy",
		"process", procName,
		"process_pid", procPID,
		"proto", proto,
		"dest", destStr,
		"domain_if_known", domain,
		"proxy", proxyName,
		"reason", reason)
}

func (e *Engine) logRUBypassed(procName, dest, domain, reason string) {
	if logging.Default() == nil {
		return
	}
	key := "ru_bypassed|" + procName + "|" + dest + "|" + domain + "|" + reason
	if e.ruRL != nil && !e.ruRL.Record(key) {
		return
	}
	logging.Debug(context.Background(), "routing", logging.EventRoutingRUBypassed,
		"Russian IP or domain bypassed directly by RU protection",
		"process", procName,
		"dest", dest,
		"domain_if_known", domain,
		"reason", reason)
}

func (e *Engine) logYandexDoHBlocked(proc rules.Process, dst packet.Addr) {
	if logging.Default() == nil {
		return
	}
	procName := display(proc)
	dest := dst.String()
	key := "yandex_doh_blocked|" + procName + "|" + dest
	if e.ruRL != nil && !e.ruRL.Record(key) {
		return
	}
	logging.Warn(context.Background(), "dns", logging.EventDNSQueryFailed,
		"Yandex DoH blocked by RU protection",
		"reason", "yandex_doh_ru_protection",
		"dest", dest,
		"process", procName,
		"process_pid", proc.PID)
}

func (e *Engine) logChildDownloadSkipped(proc rules.Process, parent string) {
	if logging.Default() == nil {
		return
	}
	procName := display(proc)
	key := "child_download_skip|" + procName + "|" + proc.Path + "|" + parent
	if e.ruRL != nil && !e.ruRL.Record(key) {
		return
	}
	logging.Info(context.Background(), "routing", logging.EventRoutingChildDownloadBlock,
		"process from Downloads/Temp skipped browser proxy inheritance",
		"process", procName,
		"path", proc.Path,
		"parent", parent,
		"rule", parent)
}

// dstNetIP converts a packet.Addr to netip.Addr without heap allocation.
func dstNetIP(a packet.Addr) netip.Addr {
	switch a.Len {
	case 4:
		return netip.AddrFrom4([4]byte{a.IP[0], a.IP[1], a.IP[2], a.IP[3]})
	case 16:
		return netip.AddrFrom16(a.IP).Unmap()
	default:
		return netip.Addr{}
	}
}

const (
	excludedIPTTL   = 15 * time.Minute
	maxExcludedIPs  = 2048
)

// excludedIPCache stores A/AAAA addresses resolved for domains in
// ruBypassExclude with a bounded size and TTL.
type excludedIPCache struct {
	mu      sync.Mutex
	entries map[netip.Addr]time.Time
}

func (c *excludedIPCache) add(addr netip.Addr, now time.Time) {
	if !addr.IsValid() {
		return
	}
	addr = addr.Unmap()
	exp := now.Add(excludedIPTTL)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[netip.Addr]time.Time, 32)
	}
	if _, exists := c.entries[addr]; !exists && len(c.entries) >= maxExcludedIPs {
		for k, t := range c.entries {
			if now.After(t) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxExcludedIPs {
			var oldestKey netip.Addr
			var oldestTime time.Time
			first := true
			for k, t := range c.entries {
				if first || t.Before(oldestTime) {
					oldestKey, oldestTime, first = k, t, false
				}
			}
			if !first {
				delete(c.entries, oldestKey)
			}
		}
	}
	c.entries[addr] = exp
}

func (c *excludedIPCache) has(addr netip.Addr, now time.Time) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) == 0 {
		return false
	}
	exp, ok := c.entries[addr]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(c.entries, addr)
		return false
	}
	return true
}

func (c *excludedIPCache) clear() {
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

func (e *Engine) isExcludedResolvedIP(addr netip.Addr) bool {
	return e.excludedIPs.has(addr, e.now())
}

const (
	ruResolvedMinTTL = 30 * time.Second
	ruResolvedMaxTTL = 15 * time.Minute
	maxRUResolvedIPs = 2048
)

type ruResolvedEntry struct {
	ruDomain     string
	ruExpires    time.Time
	nonRUDomain  string
	nonRUExpires time.Time
}

func (ent ruResolvedEntry) latestExpiry() time.Time {
	if ent.nonRUExpires.After(ent.ruExpires) {
		return ent.nonRUExpires
	}
	return ent.ruExpires
}

// ruResolvedIPCache tracks IP addresses resolved from DNS A/AAAA answers with
// bounded size and per-record DNS TTL (clamped to <= 15m). If the same IP
// resolves for both an RU/bypass domain and a non-RU domain within active TTLs
// (shared CDN edge IP), lookup refuses to bypass it direct.
type ruResolvedIPCache struct {
	mu      sync.Mutex
	entries map[netip.Addr]ruResolvedEntry
}

func clampRUResolvedTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return ruResolvedMinTTL
	}
	if ttl > ruResolvedMaxTTL {
		return ruResolvedMaxTTL
	}
	return ttl
}

// note records that domain (isRU or non-RU) resolved to addr with the given
// DNS TTL. It returns conflict=true and the conflicting domain name when the
// opposite class is already active for addr within its TTL.
func (c *ruResolvedIPCache) note(addr netip.Addr, domain string, isRU bool, ttl time.Duration, now time.Time) (conflict bool, otherDomain string) {
	if !addr.IsValid() || domain == "" {
		return false, ""
	}
	addr = addr.Unmap()
	exp := now.Add(clampRUResolvedTTL(ttl))

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[netip.Addr]ruResolvedEntry, 64)
	}
	ent, exists := c.entries[addr]
	if exists {
		if !ent.ruExpires.IsZero() && now.After(ent.ruExpires) {
			ent.ruDomain = ""
			ent.ruExpires = time.Time{}
		}
		if !ent.nonRUExpires.IsZero() && now.After(ent.nonRUExpires) {
			ent.nonRUDomain = ""
			ent.nonRUExpires = time.Time{}
		}
	} else if len(c.entries) >= maxRUResolvedIPs {
		for k, v := range c.entries {
			if now.After(v.latestExpiry()) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxRUResolvedIPs {
			var oldestKey netip.Addr
			var oldestTime time.Time
			first := true
			for k, v := range c.entries {
				t := v.latestExpiry()
				if first || t.Before(oldestTime) {
					oldestKey, oldestTime, first = k, t, false
				}
			}
			if !first {
				delete(c.entries, oldestKey)
			}
		}
	}

	if isRU {
		ent.ruDomain = domain
		ent.ruExpires = exp
		if ent.nonRUDomain != "" && !now.After(ent.nonRUExpires) {
			conflict = true
			otherDomain = ent.nonRUDomain
		}
	} else {
		ent.nonRUDomain = domain
		ent.nonRUExpires = exp
		if ent.ruDomain != "" && !now.After(ent.ruExpires) {
			conflict = true
			otherDomain = ent.ruDomain
		}
	}
	c.entries[addr] = ent
	return conflict, otherDomain
}

// lookup returns the active RU domain for addr when addr was resolved for an
// RU/bypass domain within TTL and has NO active non-RU domain conflict.
func (c *ruResolvedIPCache) lookup(addr netip.Addr, now time.Time) (string, bool) {
	if !addr.IsValid() {
		return "", false
	}
	addr = addr.Unmap()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) == 0 {
		return "", false
	}
	ent, ok := c.entries[addr]
	if !ok {
		return "", false
	}
	ruActive := ent.ruDomain != "" && !now.After(ent.ruExpires)
	nonRUActive := ent.nonRUDomain != "" && !now.After(ent.nonRUExpires)
	if !ruActive && !nonRUActive {
		delete(c.entries, addr)
		return "", false
	}
	if !ruActive || nonRUActive {
		return "", false
	}
	return ent.ruDomain, true
}

func (c *ruResolvedIPCache) clear() {
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

func (e *Engine) lookupRUResolvedIP(addr netip.Addr) (string, bool) {
	return e.ruResolved.lookup(addr, e.now())
}

func (e *Engine) logRUIPConflict(addr netip.Addr, domain, other string, domainIsRU bool) {
	if logging.Default() == nil {
		return
	}
	ruDom, nonRUDom := other, domain
	if domainIsRU {
		ruDom, nonRUDom = domain, other
	}
	ipStr := addr.String()
	key := "ru_ip_conflict|" + ipStr + "|" + ruDom + "|" + nonRUDom
	if e.ruRL != nil && !e.ruRL.Record(key) {
		return
	}
	logging.Debug(context.Background(), "routing", logging.EventRoutingRUIPConflict,
		"IP resolved for both Russian and non-Russian domains; skipping RU IP cache bypass",
		"ip", ipStr,
		"ru_domain", ruDom,
		"non_ru_domain", nonRUDom)
}
