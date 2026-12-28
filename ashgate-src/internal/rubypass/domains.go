package rubypass

import (
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
)

// builtinDomains is the curated default set of Russian TLDs and the
// non-.ru CDN/API/auth/tracker domains of the major Russian ecosystems that
// should bypass the proxy tunnel when RU bypass is enabled. Genuine
// Russian-company domains only: foreign lookalikes such as mail.com,
// tele2.com, rbc.com, mts.com and beeline.com are deliberately absent.
var builtinDomains = []string{
	// Zones.
	"ru",
	"рф",
	"su",

	// Yandex.
	"yandex.net",
	"yandex.com",
	"yandex.by",
	"yandex.kz",
	"yastatic.net",
	"mc.yandex.com",
	"dzen.net",
	"ya.cc",
	"yandexcloud.net",
	"yadi.sk",
	"beru.me",
	"praktikum.tech",

	// VK / Mail / OK / MAX.
	"vk.com",
	"vk.me",
	"vk.cc",
	"vk-cdn.net",
	"vk-portal.net",
	"vkuserlive.net",
	"vkuseraudio.net",
	"vkuservideo.net",
	"userapi.com",
	"mycdn.me",
	"ok.me",
	"mradx.net",
	"vkplay.live",
	"rustore.dev",
	"skillbox.pro",
	"geekbrains.pro",

	// Marketplaces and classifieds.
	"ozon.com",
	"ozon.by",
	"ozon.kz",
	"ozonusercontent.com",
	"wbstatic.net",
	"wildberries.by",
	"wildberries.kz",
	"wbbasket.net",
	"avito.st",
	"lamoda.net",
	"dns-shop.com",
	"mvideo.com",
	"citilink.com",
	"cian.tech",
	"youla.io",
	"sdek.com",
	"cdek.com",
	"boxberry.com",
	"magnit.com",
	"lenta.com",
	"x5.tech",
	"x5static.net",
	"samokat.tech",
	"kuper.tech",
	"sbermarket.tech",
	"megamarket.tech",
	"detmir.com",
	"sportmaster.com",
	"letu.com",
	"goldapple.com",
	"vseinstrumenti.com",

	// Banks, fintech, government and transport.
	"sberdevices.net",
	"sbercloud.tech",
	"sberbank.com",
	"sber.tech",
	"sberid.com",
	"t-static.net",
	"tinkoff.com",
	"tbank.com",
	"tcdn.me",
	"tinkoffjournal.com",
	"alfabank.com",
	"vtb.com",
	"gazprombank.com",
	"yoomoney.com",
	"yookassa.com",
	"cloudpayments.com",
	"nspk.com",
	"mirpay.com",
	"gosuslugi.com",
	"pochta.com",
	"rzd.com",
	"aeroflot.com",
	"s7.aero",
	"pobeda.aero",
	"utair.com",

	// Telecom, security, media, travel, maps and IT.
	"2gis.com",
	"2gis.tech",
	"2gis.kz",
	"2gis.by",
	"rutube.tv",
	"habr.com",
	"habrastorage.org",
	"vc.io",
	"championat.com",
	"kinopoisk.com",
	"ivi.tv",
	"okko.tv",
	"wink.tv",
	"start.film",
	"more.tv",
	"kion.tv",
	"litres.com",
	"kaspersky.com",
	"kaspersky-labs.com",
	"kasperskycontenthub.com",
	"drweb.com",
	"cryptopro.com",
	"ptsecurity.com",
	"aviasales.com",
	"aviasales.kz",
	"aviasales.by",
	"ostrovok.com",
	"tutu.travel",
	"rostelecom.com",
	"selectel.com",
	"timeweb.com",
	"beget.com",
	"hh.kz",
	"superjob.com",
	"1c.com",
	"1c-bitrix.com",
	"bitrix24.com",
	"bitrix24.net",
	"kontur.com",
	"skbkontur.com",
	"sbis.com",
	"myoffice.com",
	"r7-office.com",
	"astralinux.com",
	"gismeteo.com",
	"gismeteo.net",
	"gismeteo.by",
	"gismeteo.kz",
	"rambler.com",
	"rt.com",
	"tass.com",
	"kommersant.com",
	"vedomosti.com",
}

var builtinDomainsASCII []string
var builtinMatcher = &DomainMatcher{suffixes: make(map[string]struct{}, len(builtinDomains))}

func init() {
	builtinDomainsASCII = make([]string, 0, len(builtinDomains))
	for _, d := range builtinDomains {
		if norm := normalizeDomainPattern(d); norm != "" {
			builtinDomainsASCII = append(builtinDomainsASCII, norm)
			builtinMatcher.suffixes[norm] = struct{}{}
		}
	}
}

// BuiltinDomains returns a fresh copy of the built-in Russian domain list.
func BuiltinDomains() []string {
	out := make([]string, len(builtinDomains))
	copy(out, builtinDomains)
	return out
}

// BuiltinDomainsCount returns the number of built-in Russian domains without
// allocating a copy.
func BuiltinDomainsCount() int {
	return len(builtinDomains)
}

// BuiltinDomainsASCII returns a fresh copy of the built-in Russian domains
// normalized to lower-case ASCII / punycode.
func BuiltinDomainsASCII() []string {
	out := make([]string, len(builtinDomainsASCII))
	copy(out, builtinDomainsASCII)
	return out
}

// IsRussianDomain reports whether name matches one of the built-in Russian
// TLDs or domains by DNS label suffix (case-insensitive, trailing dot ignored,
// Unicode IDNs converted to punycode).
func IsRussianDomain(name string) bool {
	return builtinMatcher.Match(name)
}

// DomainMatcher is an immutable set of normalized DNS label suffixes.
type DomainMatcher struct {
	suffixes map[string]struct{}
}

// NewDomainMatcher compiles the same patterns as MatchDomain. Xray rule
// prefixes are removed by parseRUGuardConfig before compilation.
func NewDomainMatcher(patterns []string) *DomainMatcher {
	m := &DomainMatcher{suffixes: make(map[string]struct{}, len(patterns))}
	for _, raw := range patterns {
		if pat := normalizeDomainPattern(raw); pat != "" {
			m.suffixes[pat] = struct{}{}
		}
	}
	return m
}

// Match tests the full name and each suffix starting after a label boundary.
func (m *DomainMatcher) Match(domain string) bool {
	if m == nil || len(m.suffixes) == 0 {
		return false
	}
	for name := normalizeDomainName(domain); name != ""; {
		if _, ok := m.suffixes[name]; ok {
			return true
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return false
}

// MatchDomain reports whether name matches any domain in domains by exact
// match or DNS label suffix (e.g. "sub.example.ru" matches "example.ru",
// while "notexample.ru" does not).
func MatchDomain(name string, domains []string) bool {
	norm := normalizeDomainName(name)
	if norm == "" || len(domains) == 0 {
		return false
	}
	for _, raw := range domains {
		pat := normalizeDomainPattern(raw)
		if pat == "" {
			continue
		}
		if norm == pat || strings.HasSuffix(norm, "."+pat) {
			return true
		}
	}
	return false
}

// IsExcludedDomain reports whether name matches any domain entry in excludes,
// ignoring IP addresses and CIDR prefixes in excludes.
func IsExcludedDomain(name string, excludes []string) bool {
	if len(excludes) == 0 {
		return false
	}
	domains, _ := SplitExcludes(excludes)
	return MatchDomain(name, domains)
}

// SplitExcludes splits a mixed exclusion list containing domains, IPs, and
// CIDR prefixes into normalized ASCII domains and masked netip.Prefix slices.
func SplitExcludes(excludes []string) (domains []string, prefixes []netip.Prefix) {
	for _, raw := range excludes {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, p.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		if dom := normalizeDomainPattern(s); dom != "" {
			domains = append(domains, dom)
		}
	}
	return domains, prefixes
}

func normalizeDomainName(name string) string {
	s := strings.TrimSpace(name)
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.HasPrefix(s, ".") {
		return ""
	}
	return toASCIILower(s)
}

func normalizeDomainPattern(pat string) string {
	s := strings.TrimSpace(pat)
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.HasPrefix(s, ".") {
		return ""
	}
	return toASCIILower(s)
}

func toASCIILower(s string) string {
	if isASCII(s) {
		return strings.ToLower(s)
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil || ascii == "" {
		return strings.ToLower(s)
	}
	return strings.ToLower(ascii)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
