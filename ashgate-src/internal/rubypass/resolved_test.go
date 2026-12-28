package rubypass

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestResolvedIPCacheTTLAndConflict(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	c := &ResolvedIPCache{
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	// 1. Non-CIDR RU domain resolved with 5m TTL -> IsDirectRU true.
	wbIP := netip.MustParseAddr("185.53.177.10")
	if conflict, other := c.Note(wbIP, "wbbasket.net", true, 5*time.Minute); conflict || other != "" {
		t.Fatalf("unexpected conflict on first note: conflict=%v other=%q", conflict, other)
	}
	if !c.IsDirectRU(wbIP) {
		t.Fatal("IsDirectRU = false, want true")
	}
	if dom, ok := c.Lookup(wbIP); !ok || dom != "wbbasket.net" {
		t.Fatalf("Lookup = (%q, %v), want (wbbasket.net, true)", dom, ok)
	}
	// IPv4-mapped IPv6 unmaps to the same entry.
	mapped := netip.AddrFrom16(wbIP.As16())
	if !mapped.Is4() {
		mapped = netip.MustParseAddr("::ffff:185.53.177.10")
	}
	if !c.IsDirectRU(mapped) {
		t.Fatal("IsDirectRU(mapped) = false, want true")
	}

	// 2. Shared CDN conflict (RU -> non-RU): refuses bypass and reports conflict.
	cdn1 := netip.MustParseAddr("185.53.177.20")
	c.Note(cdn1, "wbbasket.net", true, 5*time.Minute)
	conflict, other := c.Note(cdn1, "example.com", false, 5*time.Minute)
	if !conflict || other != "wbbasket.net" {
		t.Fatalf("RU->non-RU conflict = (%v, %q), want (true, wbbasket.net)", conflict, other)
	}
	if c.IsDirectRU(cdn1) {
		t.Fatal("conflicted IP (RU->non-RU) still bypassed direct")
	}

	// 3. Shared CDN conflict (non-RU -> RU): reverse order also refuses bypass.
	cdn2 := netip.MustParseAddr("185.53.177.21")
	c.Note(cdn2, "cdn.example.org", false, 5*time.Minute)
	conflict, other = c.Note(cdn2, "wbbasket.net", true, 5*time.Minute)
	if !conflict || other != "cdn.example.org" {
		t.Fatalf("non-RU->RU conflict = (%v, %q), want (true, cdn.example.org)", conflict, other)
	}
	if c.IsDirectRU(cdn2) {
		t.Fatal("conflicted IP (non-RU->RU) still bypassed direct")
	}

	// 4. TTL clamping: 0 and 10s clamp up to 30s; 1h clamps down to 15m.
	shortIP := netip.MustParseAddr("185.53.177.12")
	c.Note(shortIP, "wbbasket.net", true, 0)
	tinyIP := netip.MustParseAddr("185.53.177.13")
	c.Note(tinyIP, "wbbasket.net", true, 5*time.Second)
	longIP := netip.MustParseAddr("185.53.177.14")
	c.Note(longIP, "wbbasket.net", true, time.Hour)

	advance(20 * time.Second)
	if !c.IsDirectRU(shortIP) || !c.IsDirectRU(tinyIP) {
		t.Fatal("clamped 30s floor expired before 30s")
	}

	advance(11 * time.Second) // +31s total
	if c.IsDirectRU(shortIP) || c.IsDirectRU(tinyIP) {
		t.Fatal("clamped 30s floor did not expire after 31s")
	}
	if !c.IsDirectRU(wbIP) {
		t.Fatal("5m entry expired at 31s")
	}
	if !c.IsDirectRU(longIP) {
		t.Fatal("clamped 15m entry expired at 31s")
	}

	// Once non-RU entry on cdn1 expires, a fresh RU note without active non-RU does not conflict.
	advance(5 * time.Minute) // +5m31s total: 5m entries expired; 15m longIP still alive
	if c.IsDirectRU(wbIP) {
		t.Fatal("5m entry did not expire")
	}
	if !c.IsDirectRU(longIP) {
		t.Fatal("15m clamped entry expired too early")
	}
	if conflict, _ := c.Note(cdn1, "wbbasket.net", true, 5*time.Minute); conflict {
		t.Fatal("expired non-RU entry caused false conflict")
	}
	if !c.IsDirectRU(cdn1) {
		t.Fatal("cdn1 after non-RU expiry should allow direct bypass")
	}

	advance(10 * time.Minute) // +15m31s total: longIP must expire (15m cap)
	if c.IsDirectRU(longIP) {
		t.Fatal("1h TTL was not clamped to 15m")
	}
}

func TestResolvedIPCacheBoundedEviction(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	c := NewResolvedIPCache()

	for i := 0; i < MaxResolvedIPs+100; i++ {
		b2 := byte(i >> 8)
		b3 := byte(i)
		addr := netip.AddrFrom4([4]byte{198, 51, b2, b3})
		c.NoteAt(addr, fmt.Sprintf("dom-%d.ru", i), true, time.Minute, base.Add(time.Duration(i)*time.Millisecond))
	}
	if got := c.Len(); got != MaxResolvedIPs {
		t.Fatalf("Len() = %d, want %d", got, MaxResolvedIPs)
	}
	// Oldest entries (0..99) should have been evicted; newest remain.
	if _, ok := c.LookupAt(netip.AddrFrom4([4]byte{198, 51, 0, 0}), base.Add(time.Second)); ok {
		t.Fatal("oldest entry was not evicted")
	}
	newest := netip.AddrFrom4([4]byte{198, 51, byte((MaxResolvedIPs + 99) >> 8), byte((MaxResolvedIPs + 99) & 0xff)})
	if _, ok := c.LookupAt(newest, base.Add(time.Second)); !ok {
		t.Fatal("newest entry missing after eviction")
	}

	c.Clear()
	if c.Len() != 0 {
		t.Fatalf("Len() after Clear = %d, want 0", c.Len())
	}
}

func TestResolvedHelpers(t *testing.T) {
	for _, local := range []string{
		"", "localhost", "router.lan", "printer.local", "foo.home.arpa",
		"1.0.168.192.in-addr.arpa", "1.0.0.10.in-addr.arpa",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
	} {
		if !IsLocalOrPrivateDNSName(local) {
			t.Errorf("IsLocalOrPrivateDNSName(%q) = false, want true", local)
		}
	}
	for _, pub := range []string{"example.com", "wbbasket.net", "api.vk.com", "8.8.8.8.in-addr.arpa"} {
		if IsLocalOrPrivateDNSName(pub) {
			t.Errorf("IsLocalOrPrivateDNSName(%q) = true, want false", pub)
		}
	}

	// Non-RU global IP is cacheable; private, loopback, RU CIDR, Yandex DNS are not.
	if !IsCacheableResolvedIP(netip.MustParseAddr("185.53.177.10")) {
		t.Fatal("185.53.177.10 should be cacheable")
	}
	for _, skip := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "fe80::1", "fd00::1", "77.88.8.8", "87.250.250.242", "2a02:6b8::feed:0ff"} {
		if IsCacheableResolvedIP(netip.MustParseAddr(skip)) {
			t.Errorf("IsCacheableResolvedIP(%s) = true, want false", skip)
		}
	}
}

func TestResolvedIPCacheOptions(t *testing.T) {
	t.Run("desktop MinTTL=0 preserves short positive TTL", func(t *testing.T) {
		now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		var mu sync.Mutex
		c := NewResolvedIPCacheWithOptions(ResolvedIPCacheOptions{
			MaxEntries: MaxResolvedIPs,
			MinTTL:     0,
			ZeroTTL:    ResolvedIPMinTTL,
			MaxTTL:     ResolvedIPMaxTTL,
			Now: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			},
		})
		advance := func(d time.Duration) {
			mu.Lock()
			now = now.Add(d)
			mu.Unlock()
		}

		shortIP := netip.MustParseAddr("185.53.177.30")
		zeroIP := netip.MustParseAddr("185.53.177.31")
		longIP := netip.MustParseAddr("185.53.177.32")

		c.Note(shortIP, "wbbasket.net", true, 10*time.Second)
		c.Note(zeroIP, "wbbasket.net", true, 0)
		c.Note(longIP, "wbbasket.net", true, 20*time.Minute)

		advance(5 * time.Second)
		if !c.IsDirectRU(shortIP) || !c.IsDirectRU(zeroIP) || !c.IsDirectRU(longIP) {
			t.Fatal("entries expired before 10s")
		}

		// 10s positive TTL must NOT be stretched to 30s when MinTTL==0.
		advance(6 * time.Second) // +11s total
		if c.IsDirectRU(shortIP) {
			t.Fatal("10s entry survived past 10s under MinTTL=0")
		}
		if !c.IsDirectRU(zeroIP) {
			t.Fatal("0s entry did not use ZeroTTL=30s")
		}

		advance(20 * time.Second) // +31s total
		if c.IsDirectRU(zeroIP) {
			t.Fatal("ZeroTTL=30s entry did not expire after 31s")
		}
		if !c.IsDirectRU(longIP) {
			t.Fatal("MaxTTL=15m entry expired at 31s")
		}

		advance(15 * time.Minute) // +15m31s total
		if c.IsDirectRU(longIP) {
			t.Fatal("20m TTL was not clamped to MaxTTL=15m")
		}
	})

	t.Run("Android MinTTL=30s clamps short positive TTL up to 30s", func(t *testing.T) {
		base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		c := NewResolvedIPCache()
		ip := netip.MustParseAddr("185.53.177.33")
		c.NoteAt(ip, "wbbasket.net", true, 10*time.Second, base)
		if _, ok := c.LookupAt(ip, base.Add(25*time.Second)); !ok {
			t.Fatal("Android MinTTL=30s did not clamp 10s up to 30s")
		}
		if _, ok := c.LookupAt(ip, base.Add(31*time.Second)); ok {
			t.Fatal("Android MinTTL=30s did not expire after 31s")
		}
	})

	t.Run("custom MaxEntries and shared-CDN conflict", func(t *testing.T) {
		base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		c := NewResolvedIPCacheWithOptions(ResolvedIPCacheOptions{
			MaxEntries: 3,
			MinTTL:     0,
			ZeroTTL:    ResolvedIPMinTTL,
			MaxTTL:     ResolvedIPMaxTTL,
		})
		for i := 0; i < 5; i++ {
			ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
			c.NoteAt(ip, fmt.Sprintf("dom-%d.ru", i), true, time.Minute, base.Add(time.Duration(i)*time.Second))
		}
		if got := c.Len(); got != 3 {
			t.Fatalf("Len() = %d, want 3", got)
		}
		if _, ok := c.LookupAt(netip.MustParseAddr("198.51.100.1"), base.Add(10*time.Second)); ok {
			t.Fatal("oldest entry was not evicted under MaxEntries=3")
		}
		if _, ok := c.LookupAt(netip.MustParseAddr("198.51.100.5"), base.Add(10*time.Second)); !ok {
			t.Fatal("newest entry missing under MaxEntries=3")
		}

		// Shared CDN conflict still blocks bypass under custom options.
		cdn := netip.MustParseAddr("198.51.100.5")
		if conflict, other := c.NoteAt(cdn, "cdn.example.com", false, 10*time.Second, base.Add(10*time.Second)); !conflict || other != "dom-4.ru" {
			t.Fatalf("conflict = (%v, %q), want (true, dom-4.ru)", conflict, other)
		}
		if _, ok := c.LookupAt(cdn, base.Add(11*time.Second)); ok {
			t.Fatal("conflicted CDN IP was still bypassed")
		}
	})
}

func TestKS06SharedForeignCDNNotCacheable(t *testing.T) {
	sharedCDNAddrs := []string{
		"104.16.10.10",         // Cloudflare IPv4
		"172.64.32.5",          // Cloudflare IPv4
		"162.158.10.10",        // Cloudflare IPv4
		"2606:4700::6810:1010", // Cloudflare IPv6
		"151.101.1.69",         // Fastly IPv4
		"199.232.10.5",         // Fastly IPv4
		"2a04:4e42::69",        // Fastly IPv6
	}
	for _, raw := range sharedCDNAddrs {
		addr := netip.MustParseAddr(raw)
		if IsCacheableResolvedIP(addr) {
			t.Errorf("IsCacheableResolvedIP(%s) = true, want false for shared foreign multi-tenant CDN", raw)
		}
	}

	nonCDN := netip.MustParseAddr("185.53.177.10")
	if !IsCacheableResolvedIP(nonCDN) {
		t.Fatalf("IsCacheableResolvedIP(%s) = false, want true for non-CIDR non-CDN IP", nonCDN)
	}
}

func TestCapacityEvictsEarliestAfterRefresh(t *testing.T) {
	now := time.Unix(1000, 0)
	c := NewResolvedIPCacheWithOptions(ResolvedIPCacheOptions{MaxEntries: 2, Now: func() time.Time { return now }})
	a := netip.MustParseAddr("192.0.2.1")
	b, d := a.Next(), a.Next().Next()
	c.Note(a, "a.ru", true, time.Minute)
	c.Note(b, "b.ru", true, 2*time.Minute)
	c.Note(a, "a.ru", true, 3*time.Minute)
	c.Note(d, "d.ru", true, 4*time.Minute)
	if c.Len() != 2 || len(c.expiries) != 2 || !c.IsDirectRU(a) || c.IsDirectRU(b) || !c.IsDirectRU(d) {
		t.Fatal("refresh did not move the earliest expiry")
	}
	c.Note(a, "foreign.com", false, 6*time.Minute)
	c.Note(b, "b.ru", true, 5*time.Minute)
	if c.IsDirectRU(d) || c.IsDirectRU(a) || !c.IsDirectRU(b) {
		t.Fatal("eviction ignored non-RU expiry")
	}
	now = now.Add(7 * time.Minute)
	if c.IsDirectRU(a) || c.IsDirectRU(b) || len(c.expiries) != 0 {
		t.Fatal("expired entries retained")
	}
}
