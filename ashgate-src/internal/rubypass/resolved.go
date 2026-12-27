package rubypass

import (
	"container/heap"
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
	maxRUScopes    = 16
)

type ruAnswer struct {
	domain  string
	expires time.Time
}

type resolvedIPEntry struct {
	addr         netip.Addr
	index        int
	expires      time.Time           // Latest expiry across all grants and conflicts.
	ru           map[string]ruAnswer // Empty scope is shared system DNS.
	nonRUDomain  string
	nonRUExpires time.Time
}

type expiryHeap []*resolvedIPEntry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expires.Before(h[j].expires) }
func (h expiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *expiryHeap) Push(x any) {
	ent := x.(*resolvedIPEntry)
	ent.index = len(*h)
	*h = append(*h, ent)
}
func (h *expiryHeap) Pop() any {
	last := len(*h) - 1
	ent := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	return ent
}

func (ent *resolvedIPEntry) latestExpiry() time.Time {
	latest := ent.nonRUExpires
	for _, answer := range ent.ru {
		if answer.expires.After(latest) {
			latest = answer.expires
		}
	}
	return latest
}

func (ent *resolvedIPEntry) pruneRU(now time.Time) {
	for scope, answer := range ent.ru {
		if now.After(answer.expires) {
			delete(ent.ru, scope)
		}
	}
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

	mu       sync.Mutex
	entries  map[netip.Addr]*resolvedIPEntry
	expiries expiryHeap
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
		entries:    make(map[netip.Addr]*resolvedIPEntry, 64),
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
	return c.NoteScopedAt(addr, domain, isRU, ttl, now, "")
}

// NoteScopedAt scopes only RU grants. Non-RU conflicts apply to every process.
func (c *ResolvedIPCache) NoteScopedAt(addr netip.Addr, domain string, isRU bool, ttl time.Duration, now time.Time, scope string) (conflict bool, otherDomain string) {
	if c == nil || !addr.IsValid() || domain == "" {
		return false, ""
	}
	addr = addr.Unmap()
	maxEntries, _, _, _ := c.limits()
	exp := now.Add(c.clampTTL(ttl))

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[netip.Addr]*resolvedIPEntry, 64)
	}
	ent, exists := c.entries[addr]
	if exists {
		ent.pruneRU(now)
		if !ent.nonRUExpires.IsZero() && now.After(ent.nonRUExpires) {
			ent.nonRUDomain = ""
			ent.nonRUExpires = time.Time{}
		}
	} else {
		if len(c.entries) >= maxEntries {
			oldest := heap.Pop(&c.expiries).(*resolvedIPEntry)
			delete(c.entries, oldest.addr)
		}
		ent = &resolvedIPEntry{addr: addr}
	}

	if isRU {
		if ent.ru == nil {
			ent.ru = make(map[string]ruAnswer)
		}
		// Reserve one slot for system DNS. At capacity refuse new private grants.
		limit := maxRUScopes
		if _, shared := ent.ru[""]; shared {
			limit++
		}
		if _, exists := ent.ru[scope]; exists || scope == "" || len(ent.ru) < limit {
			ent.ru[scope] = ruAnswer{domain, exp}
		}
		if ent.nonRUDomain != "" && !now.After(ent.nonRUExpires) {
			conflict = true
			otherDomain = ent.nonRUDomain
		}
	} else {
		if exp.After(ent.nonRUExpires) {
			ent.nonRUDomain = domain
			ent.nonRUExpires = exp
		}
		for _, answer := range ent.ru {
			conflict, otherDomain = true, answer.domain
			break
		}
	}
	ent.expires = ent.latestExpiry()
	if exists {
		heap.Fix(&c.expiries, ent.index)
	} else {
		c.entries[addr] = ent
		heap.Push(&c.expiries, ent)
	}
	return conflict, otherDomain
}

// Lookup returns the active RU domain for addr when addr was resolved for an
// RU/bypass domain within TTL and has no active non-RU domain conflict.
func (c *ResolvedIPCache) Lookup(addr netip.Addr) (string, bool) {
	return c.LookupAt(addr, c.now())
}

// LookupAt checks the cache at now using the same conflict and expiry rules as Lookup.
func (c *ResolvedIPCache) LookupAt(addr netip.Addr, now time.Time) (string, bool) {
	return c.LookupScopedAt(addr, now, "")
}

// LookupScopedAt accepts only the caller's own or a system DNS grant.
func (c *ResolvedIPCache) LookupScopedAt(addr netip.Addr, now time.Time, scope string) (string, bool) {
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
	ent.pruneRU(now)
	if ent.nonRUDomain != "" && !now.After(ent.nonRUExpires) {
		return "", false
	}
	if len(ent.ru) == 0 {
		heap.Remove(&c.expiries, ent.index)
		delete(c.entries, addr)
		return "", false
	}
	answer, ok := ent.ru[scope]
	if !ok {
		answer, ok = ent.ru[""]
	}
	return answer.domain, ok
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
	c.expiries = nil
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

// Shared anycast edges cannot establish an IP-only RU bypass.
// https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
// https://api.fastly.com/public-ip-list
var sharedCDNPrefixes = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, cidr := range strings.Fields(`
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32

23.235.32.0/20 43.249.72.0/22 90.98.0.0/17 90.98.128.0/18 103.244.50.0/24
103.245.222.0/23 103.245.224.0/24 104.156.80.0/20 140.248.64.0/18 140.248.128.0/17
146.75.0.0/17 151.101.0.0/16 157.52.64.0/18 167.82.0.0/17 167.82.128.0/20
167.82.160.0/20 167.82.224.0/20 172.111.64.0/18 185.31.16.0/22 199.27.72.0/21 199.232.0.0/16
2a04:4e40::/32 2a04:4e42::/31 2a04:4e44::/32
`) {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	return prefixes
}()

// IsCacheableResolvedIP reports whether addr should be tracked in
// ResolvedIPCache: global unicast, non-private, and not already covered by the
// static RU CIDR tables, Yandex.DNS addresses or shared CDN prefixes.
func IsCacheableResolvedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range sharedCDNPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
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
