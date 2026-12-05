package rubypass

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// ResolvedIPMinTTL is the lower bound applied to cached DNS resolution TTLs.
	ResolvedIPMinTTL = 30 * time.Second
	// ResolvedIPMaxTTL is the upper bound applied to cached DNS resolution TTLs.
	ResolvedIPMaxTTL = 15 * time.Minute
	// ResolvedIPDefaultTTL is used when the DNS source (such as Xray's DNSLog)
	// does not expose a per-record RR TTL.
	ResolvedIPDefaultTTL = 5 * time.Minute
	// MaxResolvedIPs bounds the number of entries retained in ResolvedIPCache.
	MaxResolvedIPs = 2048
)

type resolvedIPEntry struct {
	ruDomain     string
	ruExpires    time.Time
	nonRUDomain  string
	nonRUExpires time.Time
}

func (ent resolvedIPEntry) latestExpiry() time.Time {
	if ent.nonRUExpires.After(ent.ruExpires) {
		return ent.nonRUExpires
	}
	return ent.ruExpires
}

// ResolvedIPCacheOptions configures a ResolvedIPCache.
type ResolvedIPCacheOptions struct {
	MaxEntries int
	MinTTL     time.Duration
	ZeroTTL    time.Duration
	MaxTTL     time.Duration
	Now        func() time.Time
}

// ResolvedIPCache tracks IP addresses resolved from DNS A/AAAA answers with
// bounded size and per-record TTL clamping.
// If the same IP resolves for both an RU/bypass domain and a non-RU domain
// within active TTLs (shared CDN edge IP), lookup refuses to bypass it direct.
//
// A zero-value ResolvedIPCache is ready to use with the default Android bounds
// (MaxResolvedIPs, [ResolvedIPMinTTL, ResolvedIPMaxTTL]).
type ResolvedIPCache struct {
	// Now overrides time.Now in tests when non-nil.
	Now func() time.Time

	configured bool
	maxEntries int
	minTTL     time.Duration
	zeroTTL    time.Duration
	maxTTL     time.Duration

	mu      sync.Mutex
	entries map[netip.Addr]resolvedIPEntry
}

// NewResolvedIPCache returns an initialized ResolvedIPCache with the default
// Android options (MaxResolvedIPs, TTL clamped to [30s, 15m]).
func NewResolvedIPCache() *ResolvedIPCache {
	return NewResolvedIPCacheWithOptions(ResolvedIPCacheOptions{
		MaxEntries: MaxResolvedIPs,
		MinTTL:     ResolvedIPMinTTL,
		ZeroTTL:    ResolvedIPMinTTL,
		MaxTTL:     ResolvedIPMaxTTL,
	})
}

// NewResolvedIPCacheWithOptions returns an initialized ResolvedIPCache with
// custom capacity and TTL bounds. Zero MaxEntries, ZeroTTL, or MaxTTL fall back
// to defaults (MaxResolvedIPs, ResolvedIPMinTTL, ResolvedIPMaxTTL); MinTTL is
// preserved as provided (0 disables the positive-TTL floor).
func NewResolvedIPCacheWithOptions(opts ResolvedIPCacheOptions) *ResolvedIPCache {
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = MaxResolvedIPs
	}
	zeroTTL := opts.ZeroTTL
	if zeroTTL <= 0 {
		zeroTTL = ResolvedIPMinTTL
	}
	maxTTL := opts.MaxTTL
	if maxTTL <= 0 {
		maxTTL = ResolvedIPMaxTTL
	}
	minTTL := opts.MinTTL
	if minTTL < 0 {
		minTTL = 0
	}
	return &ResolvedIPCache{
		Now:        opts.Now,
		configured: true,
		maxEntries: maxEntries,
		minTTL:     minTTL,
		zeroTTL:    zeroTTL,
		maxTTL:     maxTTL,
		entries:    make(map[netip.Addr]resolvedIPEntry, 64),
	}
}

func (c *ResolvedIPCache) limits() (maxEntries int, minTTL, zeroTTL, maxTTL time.Duration) {
	if c != nil && c.configured {
		return c.maxEntries, c.minTTL, c.zeroTTL, c.maxTTL
	}
	return MaxResolvedIPs, ResolvedIPMinTTL, ResolvedIPMinTTL, ResolvedIPMaxTTL
}

func (c *ResolvedIPCache) clampTTL(ttl time.Duration) time.Duration {
	_, minTTL, zeroTTL, maxTTL := c.limits()
	if ttl <= 0 {
		return zeroTTL
	}
	if minTTL > 0 && ttl < minTTL {
		return minTTL
	}
	if ttl > maxTTL {
		return maxTTL
	}
	return ttl
}

func (c *ResolvedIPCache) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// ClampResolvedTTL clamps ttl to [ResolvedIPMinTTL, ResolvedIPMaxTTL].
func ClampResolvedTTL(ttl time.Duration) time.Duration {
	if ttl < ResolvedIPMinTTL {
		return ResolvedIPMinTTL
	}
	if ttl > ResolvedIPMaxTTL {
		return ResolvedIPMaxTTL
	}
	return ttl
}

// Note records that domain (isRU or non-RU) resolved to addr with ttl using the
// cache's clock. It returns conflict=true and the conflicting domain name when
// the opposite class is already active for addr within its TTL.
func (c *ResolvedIPCache) Note(addr netip.Addr, domain string, isRU bool, ttl time.Duration) (conflict bool, otherDomain string) {
	return c.NoteAt(addr, domain, isRU, ttl, c.now())
}

// NoteAt records that domain (isRU or non-RU) resolved to addr at now with ttl.
func (c *ResolvedIPCache) NoteAt(addr netip.Addr, domain string, isRU bool, ttl time.Duration, now time.Time) (conflict bool, otherDomain string) {
	if c == nil || !addr.IsValid() || domain == "" {
		return false, ""
	}
	addr = addr.Unmap()
	maxEntries, _, _, _ := c.limits()
	exp := now.Add(c.clampTTL(ttl))

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[netip.Addr]resolvedIPEntry, 64)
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
	} else if len(c.entries) >= maxEntries {
		for k, v := range c.entries {
			if now.After(v.latestExpiry()) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxEntries {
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

// Lookup returns the active RU domain for addr when addr was resolved for an
// RU/bypass domain within TTL and has no active non-RU domain conflict.
func (c *ResolvedIPCache) Lookup(addr netip.Addr) (string, bool) {
	return c.LookupAt(addr, c.now())
}

// LookupAt checks the cache at now using the same conflict and expiry rules as Lookup.
func (c *ResolvedIPCache) LookupAt(addr netip.Addr, now time.Time) (string, bool) {
	if c == nil || !addr.IsValid() {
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

// IsDirectRU reports whether addr is eligible for direct RU bypass according to
// the cached DNS answers (resolved to an RU domain within TTL with no active
// non-RU conflict).
func (c *ResolvedIPCache) IsDirectRU(addr netip.Addr) bool {
	_, ok := c.Lookup(addr)
	return ok
}

// Len returns the number of entries currently stored in the cache.
func (c *ResolvedIPCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	return n
}

// Clear removes all entries from the cache.
func (c *ResolvedIPCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

var localDNSZones = []string{"local", "localdomain", "localhost", "lan", "home.arpa", "example", "invalid", "test"}

// IsLocalOrPrivateDNSName reports whether name is empty, dotless, a local/mDNS
// zone, or a reverse PTR lookup for a loopback, private, or link-local address.
func IsLocalOrPrivateDNSName(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" || !strings.Contains(name, ".") || isPrivatePTR(name) {
		return true
	}
	for _, suf := range localDNSZones {
		if name == suf || strings.HasSuffix(name, "."+suf) {
			return true
		}
	}
	return false
}

// IsCacheableResolvedIP reports whether addr should be tracked in
// ResolvedIPCache: global unicast, non-private, and not already covered by the
// static RU CIDR tables or Yandex.DNS addresses.
func IsCacheableResolvedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !ContainsAddr(addr) && !IsYandexDNSIP(addr)
}

func isPrivatePTR(name string) bool {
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
		case "e":
			switch nib[n-3] {
			case "8", "9", "a", "b": // fe80::/10
				return true
			}
		}
	}
	return false
}
