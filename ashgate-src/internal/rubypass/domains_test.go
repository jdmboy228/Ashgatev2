package rubypass

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestBuiltinDomainsImmutable(t *testing.T) {
	orig := BuiltinDomains()
	if len(orig) == 0 {
		t.Fatal("BuiltinDomains() returned empty slice")
	}
	mut := BuiltinDomains()
	mut[0] = "mutated.invalid"

	again := BuiltinDomains()
	if again[0] == "mutated.invalid" {
		t.Fatal("BuiltinDomains() did not return a fresh copy")
	}
	if !IsRussianDomain("example.ru") {
		t.Fatal("mutating BuiltinDomains() result affected IsRussianDomain")
	}

	ascii1 := BuiltinDomainsASCII()
	ascii1[0] = "mutated.invalid"
	ascii2 := BuiltinDomainsASCII()
	if ascii2[0] == "mutated.invalid" {
		t.Fatal("BuiltinDomainsASCII() did not return a fresh copy")
	}
	foundPunycode := false
	for _, d := range ascii2 {
		if d == "xn--p1ai" {
			foundPunycode = true
			break
		}
	}
	if !foundPunycode {
		t.Errorf("BuiltinDomainsASCII() missing xn--p1ai: %v", ascii2)
	}
}

func TestIsRussianDomain(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"ru", true},
		{"example.ru", true},
		{"EXAMPLE.RU.", true},
		{"sub.domain.su.", true},
		{"рф", true},
		{"госуслуги.рф", true},
		{"Госуслуги.РФ.", true},
		{"xn--p1ai", true},
		{"xn--c1aapkosapc.xn--p1ai", true},
		{"mc.yandex.com", true},
		{"cdn.yastatic.net", true},
		{"vk.me", true},
		{"api.vk.me.", true},
		{"guru", false},
		{"notru", false},
		{"notyandex.net", false},
		{"google.com", false},
		{"", false},
		{".", false},
		{".ru", false},
	}

	for _, tc := range cases {
		if got := IsRussianDomain(tc.name); got != tc.want {
			t.Errorf("IsRussianDomain(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMatchDomain(t *testing.T) {
	list := []string{"example.com", "*.Wild.Org", ".leading.net", "яндекс.рф."}
	cases := []struct {
		name string
		want bool
	}{
		{"example.com", true},
		{"sub.example.com.", true},
		{"notexample.com", false},
		{"wild.org", true},
		{"a.b.wild.org", true},
		{"leading.net", true},
		{"sub.leading.net", true},
		{"яндекс.рф", true},
		{"sub.xn--d1acpjx3f.xn--p1ai", true},
		{"", false},
	}
	for _, tc := range cases {
		if got := MatchDomain(tc.name, list); got != tc.want {
			t.Errorf("MatchDomain(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
	if MatchDomain("example.com", nil) {
		t.Error("MatchDomain with nil list = true, want false")
	}
}

// Every domain the RU preset must cover explicitly resolves as Russian.
func TestBuiltinRequiredDomains(t *testing.T) {
	required := []string{
		"yastatic.net", "yandex.net", "yandex.com", "mc.yandex.com", "dzen.net",
		"userapi.com", "vk-cdn.net", "vk.me", "vk.cc", "mycdn.me", "ok.me",
		"wbstatic.net", "ozon.com", "avito.st", "t-static.net", "sberdevices.net",
		"sbercloud.tech", "2gis.com", "rutube.tv", "habr.com", "kaspersky.com",
		"aviasales.com", "x5.tech",
	}
	for _, d := range required {
		if !IsRussianDomain(d) {
			t.Errorf("IsRussianDomain(%q) = false, want true", d)
		}
		// Subdomains match by suffix as well.
		if !IsRussianDomain("cdn." + d) {
			t.Errorf("IsRussianDomain(%q) = false, want true", "cdn."+d)
		}
	}
}

// Foreign lookalikes must never be treated as Russian just because a similar
// Russian service exists.
func TestBuiltinForeignLookalikes(t *testing.T) {
	foreign := []string{
		"mail.com",
		"google.com",
		"github.com",
		"cloudflare.com",
		"rbc.com",
		"tele2.com",
		"mts.com",
		"beeline.com",
		"open.com",
		"sports.com",
		"forbes.com",
		"auto.com",
		"reg.com",
		"headhunter.com",
	}
	for _, d := range foreign {
		if IsRussianDomain(d) {
			t.Errorf("IsRussianDomain(%q) = true, want false", d)
		}
	}
}

func TestBuiltinDomainsHealthy(t *testing.T) {
	domains := BuiltinDomains()
	if len(domains) < 90 {
		t.Fatalf("BuiltinDomains() has %d entries, want at least 90", len(domains))
	}
	if len(domains) > 140 {
		t.Fatalf("BuiltinDomains() has %d entries, want at most 140", len(domains))
	}
	seen := make(map[string]int, len(domains))
	for i, d := range domains {
		if _, ok := seen[d]; ok {
			t.Errorf("duplicate builtin domain %q at %d and %d", d, seen[d], i)
		}
		seen[d] = i
	}
	// The ASCII form must be valid DNS spelling and deduplicate too.
	asciiSeen := make(map[string]bool, len(domains))
	for _, d := range BuiltinDomainsASCII() {
		if d == "" {
			t.Error("empty ASCII domain in builtin list")
		}
		if asciiSeen[d] {
			t.Errorf("duplicate ASCII builtin domain %q", d)
		}
		asciiSeen[d] = true
	}
	if len(asciiSeen) != len(domains) {
		t.Errorf("ASCII normalization collapsed entries: %d raw, %d ASCII", len(domains), len(asciiSeen))
	}
}

func TestSplitExcludesAndIsExcludedDomain(t *testing.T) {
	excludes := []string{
		"  ",
		"example.ru",
		"*.Sub.VK.ME.",
		"госуслуги.рф",
		"77.88.8.8",
		"77.88.8.0/24",
		"2a02:6b8::feed:0ff",
		"2a02:6b8::/32",
		"::ffff:77.88.8.1",
	}

	domains, prefixes := SplitExcludes(excludes)
	wantDomains := []string{"example.ru", "sub.vk.me", "xn--c1aapkosapc.xn--p1ai"}
	if !reflect.DeepEqual(domains, wantDomains) {
		t.Errorf("SplitExcludes domains = %v, want %v", domains, wantDomains)
	}

	wantPrefixes := []netip.Prefix{
		netip.MustParsePrefix("77.88.8.8/32"),
		netip.MustParsePrefix("77.88.8.0/24"),
		netip.MustParsePrefix("2a02:6b8::feed:0ff/128"),
		netip.MustParsePrefix("2a02:6b8::/32"),
		netip.MustParsePrefix("77.88.8.1/32"),
	}
	if !reflect.DeepEqual(prefixes, wantPrefixes) {
		t.Errorf("SplitExcludes prefixes = %v, want %v", prefixes, wantPrefixes)
	}

	if !IsExcludedDomain("api.example.ru", excludes) {
		t.Error("expected api.example.ru to be excluded")
	}
	if !IsExcludedDomain("sub.vk.me", excludes) {
		t.Error("expected sub.vk.me to be excluded")
	}
	if !IsExcludedDomain("xn--c1aapkosapc.xn--p1ai", excludes) {
		t.Error("expected punycode госуслуги.рф to be excluded")
	}
	if IsExcludedDomain("vk.me", excludes) {
		t.Error("vk.me should not match sub.vk.me exclusion")
	}
	if IsExcludedDomain("77.88.8.8", excludes) {
		t.Error("IP entry in excludes must not match as a domain")
	}
	if IsExcludedDomain("example.ru", nil) {
		t.Error("nil excludes should return false")
	}
}

func TestDomainMatcherParity(t *testing.T) {
	patterns := []string{" *.RU.com. ", ".пример.рф", "xn--p1ai", " . ", "", "..invalid", "Example.NET"}
	for _, list := range [][]string{nil, patterns, {"пример.рф"}, BuiltinDomains()} {
		m := NewDomainMatcher(list)
		for _, name := range []string{"", ".", ".ru.com", "RU.COM.", " a.B.ru.com. ", "notru.com", "ru.com.evil", "пример.РФ.", "xn--e1afmkfd.xn--p1ai", "a.пример.рф", "непример.рф", "example.net", "x.example.NET.", "notexample.net", "a..ru.com", "vk.com", "192.0.2.1"} {
			if got, want := m.Match(name), MatchDomain(name, list); got != want {
				t.Fatalf("Match(%q) = %v, want %v", name, got, want)
			}
		}
	}
	m := NewDomainMatcher(patterns)
	patterns[0] = "changed.com"
	if !m.Match("ru.com") || m.Match("changed.com") {
		t.Fatal("matcher retained caller slice")
	}
}
