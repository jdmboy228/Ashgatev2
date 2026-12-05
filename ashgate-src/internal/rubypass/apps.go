package rubypass

import (
	"net/netip"
	"strings"
	"unicode"
)

var russianPublisherTokens = map[string]bool{
	"yandex":      true,
	"vk":          true,
	"vkontakte":   true,
	"mailru":      true,
	"sber":        true,
	"sberbank":    true,
	"sberdevices": true,
	"sbercloud":   true,
	"tinkoff":     true,
	"tbank":       true,
	"kaspersky":   true,
	"drweb":       true,
	"cryptopro":   true,
	"2gis":        true,
	"doublegis":   true,
	"ozon":        true,
	"wildberries": true,
	"avito":       true,
	"alfabank":    true,
	"vtb":         true,
	"gosuslugi":   true,
	"rostelecom":  true,
	"mts":         true,
	"vimpelcom":   true,
	"beeline":     true,
	"megafon":     true,
	"1c":          true,
	"moyoffice":   true,
	"myoffice":    true,
	"rustore":     true,
	// Cyrillic equivalents
	"яндекс":      true,
	"вконтакте":   true,
	"сбер":        true,
	"сбербанк":    true,
	"тинькофф":    true,
	"касперский":  true,
	"криптопро":   true,
	"озон":        true,
	"вайлдберриз": true,
	"авито":       true,
	"втб":         true,
	"госуслуги":   true,
	"ростелеком":  true,
	"мтс":         true,
	"вымпелком":   true,
	"билайн":      true,
	"мегафон":     true,
	"1с":          true,
	"мойофис":     true,
}

var russianPublisherPhrases = [][]string{
	{"v", "kontakte"},
	{"mail", "ru"},
	{"t", "bank"},
	{"doctor", "web"},
	{"dr", "web"},
	{"crypto", "pro"},
	{"double", "gis"},
	{"alfa", "bank"},
	{"positive", "technologies"},
	{"moy", "office"},
	{"my", "office"},
	{"лаборатория", "касперского"},
	{"доктор", "веб"},
	{"альфа", "банк"},
}

// IsRussianPublisher reports whether signer matches a known Russian software
// publisher by whole token or consecutive token phrase.
func IsRussianPublisher(signer string) bool {
	if strings.TrimSpace(signer) == "" {
		return false
	}
	tokens := strings.FieldsFunc(strings.ToLower(signer), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for _, t := range tokens {
		if russianPublisherTokens[t] {
			return true
		}
	}
	for _, phrase := range russianPublisherPhrases {
		if hasTokenSeq(tokens, phrase) {
			return true
		}
	}
	return false
}

func hasTokenSeq(tokens, seq []string) bool {
	if len(seq) == 0 || len(seq) > len(tokens) {
		return false
	}
	for i := 0; i+len(seq) <= len(tokens); i++ {
		ok := true
		for j, s := range seq {
			if tokens[i+j] != s {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

var russianExactApps = map[string]bool{
	"avp.exe":            true,
	"avpui.exe":          true,
	"dwservice.exe":      true,
	"msedgewebview2.exe": true,
}

var russianAppPrefixes = []string{
	"yandex",
	"vk",
	"sber",
	"tbank",
	"tinkoff",
	"cryptopro",
	"cpverify",
	"cades",
	"gosuslugi",
	"kaspersky",
	"drweb",
	"2gis",
	"ozon",
	"wildberries",
	"mailru",
	"mygames",
}

// IsWebView2 reports whether exeOrPath names Microsoft Edge WebView2
// (msedgewebview2.exe), which Russian desktop apps commonly embed.
func IsWebView2(exeOrPath string) bool {
	return baseFromNorm(normalizeWindowsPath(exeOrPath)) == "msedgewebview2.exe"
}

// IsRussianApp reports whether exeOrPath matches a known Russian desktop
// application or embedded WebView2 runtime.
func IsRussianApp(exeOrPath string) bool {
	norm := normalizeWindowsPath(exeOrPath)
	base := baseFromNorm(norm)
	if !strings.HasSuffix(base, ".exe") {
		return false
	}
	if russianExactApps[base] {
		return true
	}
	switch base {
	case "browser.exe":
		return strings.Contains(norm, `\yandex\`)
	case "max.exe":
		return strings.Contains(norm, `\vk\`) || strings.Contains(norm, `\max\`)
	}
	for _, prefix := range russianAppPrefixes {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return false
}

var browserApps = map[string]bool{
	"chrome.exe":    true,
	"msedge.exe":    true,
	"firefox.exe":   true,
	"brave.exe":     true,
	"opera.exe":     true,
	"opera_gx.exe":  true,
	"vivaldi.exe":   true,
	"chromium.exe":  true,
	"waterfox.exe":  true,
	"librewolf.exe": true,
	"zen.exe":       true,
	"yandex.exe":    true,
}

// IsBrowserApp reports whether exeOrPath is a recognized web browser
// executable.
func IsBrowserApp(exeOrPath string) bool {
	norm := normalizeWindowsPath(exeOrPath)
	base := baseFromNorm(norm)
	if browserApps[base] {
		return true
	}
	return base == "browser.exe" && strings.Contains(norm, `\yandex\`)
}

var downloadOrTempFolders = []string{
	`\appdata\local\temp`,
	`\windows\temp`,
	`\downloads`,
	`\temp`,
	`\inetcache`,
}

// IsDownloadOrTempPath reports whether path lies inside a standard Windows
// download, temporary, or IE/WinINet cache directory.
func IsDownloadOrTempPath(path string) bool {
	norm := normalizeWindowsPath(path)
	if norm == "" {
		return false
	}
	for _, dir := range downloadOrTempFolders {
		if strings.Contains(norm, dir+`\`) || strings.HasSuffix(norm, dir) {
			return true
		}
	}
	return false
}

var yandexDNSIPs = [4]netip.Addr{
	netip.MustParseAddr("77.88.8.8"),
	netip.MustParseAddr("77.88.8.1"),
	netip.MustParseAddr("2a02:6b8::feed:0ff"),
	netip.MustParseAddr("2a02:6b8:0:1::feed:0ff"),
}

// IsYandexDNSIP reports whether addr is one of Yandex.DNS's public resolver
// addresses (IPv4, IPv6, or IPv4-mapped IPv6).
func IsYandexDNSIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, ip := range yandexDNSIPs {
		if addr == ip {
			return true
		}
	}
	return false
}

func normalizeWindowsPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, `"`)
	p = strings.ReplaceAll(p, "/", `\`)
	p = strings.ToLower(p)
	p = strings.TrimPrefix(p, `\??\`)
	p = strings.TrimPrefix(p, `\\?\`)
	return p
}

func baseFromNorm(norm string) string {
	if i := strings.LastIndexByte(norm, '\\'); i >= 0 {
		return norm[i+1:]
	}
	return norm
}
