// Package logging holds Ashgate's structured logging. This file is the single
// authoritative set of secret-redaction helpers: every log path, config dump
// and diagnostic export goes through SanitizeText, SanitizeValue or
// SanitizeConfigJSON so no credential reaches a log file, a crash report or a
// ZIP exported for support.
package logging

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// Replacement markers. They are deliberately stable strings so tests and log
// readers can tell a redacted value from a truncated one.
const (
	Redacted          = "[REDACTED]"
	RedactedProxyLink = "[REDACTED_PROXY_LINK]"
	RedactedUUID      = "[REDACTED_UUID]"
	RedactedSubURL    = "[REDACTED_SUB_URL]"
)

// ---------------------------------------------------------------------------
// Runtime secret registry
// ---------------------------------------------------------------------------

var (
	runtimeSecretsMu   sync.Mutex
	runtimeSecrets     = map[string]struct{}{}
	runtimeSecretsSnap atomic.Pointer[[]string]
)

// RegisterRuntimeSecret records a secret made up while the program runs, such
// as the GUI's ephemeral X-Ashgate-Token. Every later SanitizeText call
// removes it. Values shorter than four bytes are ignored: redacting every
// "a" or "key" would destroy ordinary logs.
func RegisterRuntimeSecret(secret string) {
	secret = strings.TrimSpace(secret)
	if len(secret) < 4 {
		return
	}
	runtimeSecretsMu.Lock()
	if _, ok := runtimeSecrets[secret]; !ok {
		runtimeSecrets[secret] = struct{}{}
		snap := make([]string, 0, len(runtimeSecrets))
		for sec := range runtimeSecrets {
			snap = append(snap, sec)
		}
		runtimeSecretsSnap.Store(&snap)
	}
	runtimeSecretsMu.Unlock()
}

// ClearRuntimeSecrets forgets every registered runtime secret. Tests use it;
// the application calls it when a token is rotated.
func ClearRuntimeSecrets() {
	runtimeSecretsMu.Lock()
	runtimeSecrets = map[string]struct{}{}
	runtimeSecretsSnap.Store(nil)
	runtimeSecretsMu.Unlock()
}

func maskRuntimeSecrets(s string) string {
	snapPtr := runtimeSecretsSnap.Load()
	if snapPtr == nil {
		return s
	}
	for _, sec := range *snapPtr {
		if sec != "" && strings.Contains(s, sec) {
			s = strings.ReplaceAll(s, sec, Redacted)
		}
	}
	return s
}

// MaskKnownSecrets replaces dynamic values the caller knows about and the
// registered runtime secrets. Values shorter than four bytes are skipped.
func MaskKnownSecrets(s string, extra []string) string {
	if s == "" {
		return s
	}
	for _, sec := range extra {
		if len(sec) >= 4 {
			s = strings.ReplaceAll(s, sec, Redacted)
		}
	}
	return maskRuntimeSecrets(s)
}

// ---------------------------------------------------------------------------
// MaskServerAddr
// ---------------------------------------------------------------------------

// MaskServerAddr partially masks a proxy or VPN server address so a log still
// shows the provider and port while the exact host stays private:
//
//	127.0.0.1:34010           -> unchanged (local relay debugging)
//	10.1.2.3:1080             -> unchanged (private network)
//	203.0.113.10:443          -> 203.0.*.*:443
//	[2001:db8:85a3::1]:443    -> [2001:db8:*:*]:443
//	vpn-node1.example.com:443 -> v***.example.com:443
//	myvps.ru:443              -> m***.ru:443
//	myhost:443                -> m***:443
//
// A whole URL keeps its scheme and masks its authority; userinfo is dropped
// and any path, query or fragment collapses to "/…" because it may carry a
// subscription token. A URL-shaped string that url.Parse rejects, or whose
// host is empty but which carries a path, query or fragment, keeps only its
// scheme and becomes "scheme://…" so no part of it is logged verbatim.
// Masking is idempotent, so masking a masked value leaves it unchanged.
//
// A host is taken as already masked only when it has this function's mask
// shape. A crafted host that merely contains "*" is masked afresh: otherwise
// "203.0.113.5*:443" would be returned with a real address in it.
func MaskServerAddr(addr string) string {
	if addr == "" {
		return ""
	}
	isHexGroup := func(s string) bool {
		if len(s) < 1 || len(s) > 4 {
			return false
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		return true
	}
	isDecimal := func(s string) bool {
		if s == "" {
			return false
		}
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
	// isMaskedHost reports whether h (no port, brackets allowed) is one of
	// the shapes maskHost and this function produce.
	isMaskedHost := func(h string) bool {
		h = strings.Trim(h, "[]")
		if h == "*" || h == "…" {
			return true
		}
		if strings.Contains(h, ":") {
			parts := strings.Split(h, ":")
			if len(parts) != 4 || parts[2] != "*" || parts[3] != "*" {
				return false
			}
			return isHexGroup(parts[0]) && isHexGroup(parts[1])
		}
		parts := strings.Split(h, ".")
		if len(parts) == 4 && parts[2] == "*" && parts[3] == "*" {
			return isDecimal(parts[0]) && isDecimal(parts[1])
		}
		// A first label of exactly "***" is maskLabel's degenerate output for
		// U+FFFD or invalid UTF-8; without it, masking such a host twice turns
		// "***.example.com" into "*".
		if parts[0] != "*" && !(len(parts[0]) >= 3 && strings.HasSuffix(parts[0], "***")) {
			return false
		}
		for _, p := range parts[1:] {
			if strings.Contains(p, "*") {
				return false
			}
		}
		return true
	}
	if i := strings.Index(addr, "://"); i > 0 {
		scheme := addr[:i]
		u, err := url.Parse(addr)
		if err != nil {
			// Something follows the scheme but url.Parse cannot see what it
			// is; hide it rather than return a URL-shaped string verbatim.
			// The exception is this function's own masked output, which can
			// be unparseable (a masked IPv6 host is not a valid IP): keep
			// the masked authority so masking stays idempotent.
			rest := addr[i+3:]
			authority := rest
			for j, c := range rest {
				if c == '/' || c == '?' || c == '#' {
					authority = rest[:j]
					break
				}
			}
			if !strings.Contains(authority, "@") {
				host, _ := splitHostPortLoose(authority)
				if isMaskedHost(host) {
					if len(authority) < len(rest) {
						return scheme + "://" + authority + "/…"
					}
					return scheme + "://" + authority
				}
			}
			return scheme + "://…"
		}
		if u.Host == "" {
			if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
				// "http://?token=xyz": the token sits where the host should be.
				return scheme + "://…"
			}
			return addr
		}
		if u.Host == "…" {
			// Already masked by this function; masking the marker again would
			// turn "…" into "…***" and break idempotency.
			if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
				return scheme + "://…/…"
			}
			return scheme + "://…"
		}
		authority := MaskServerAddr(u.Host)
		if strings.HasPrefix(u.Host, "[") && !strings.Contains(authority, "[") {
			// A bracketed IPv6 host without a port lost its brackets in the
			// recursive host:port call; put them back so the URL stays clear.
			authority = "[" + authority + "]"
		}
		masked := u.Scheme + "://" + authority
		if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			masked += "/…"
		}
		return masked
	}
	host, port := splitHostPortLoose(addr)
	if host == "" {
		return addr
	}
	if strings.Contains(host, "*") {
		// Already masked: masking again would eat the visible octets. A
		// crafted host that merely contains "*" is not a mask, though, and
		// must not be returned with the address still in it.
		if isMaskedHost(host) {
			return addr
		}
		if port != "" {
			return net.JoinHostPort("*", port)
		}
		return "*"
	}
	if readableHost(host) {
		return addr
	}
	masked := maskHost(host)
	if masked == host {
		return addr
	}
	if port != "" {
		return net.JoinHostPort(masked, port)
	}
	return masked
}

// splitHostPortLoose splits "host:port" and "[v6]:port", and returns the whole
// string as the host when there is no port (net.SplitHostPort's error).
func splitHostPortLoose(addr string) (host, port string) {
	if h, p, err := net.SplitHostPort(addr); err == nil {
		return h, p
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		return addr[1 : len(addr)-1], ""
	}
	return addr, ""
}

// readableHost reports hosts whose exact value carries no privacy risk:
// loopback, RFC1918/ULA and the unspecified address.
func readableHost(host string) bool {
	h := strings.Trim(host, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified()
}

// maskHost masks one bare host (no port).
func maskHost(host string) string {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return host
	}
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return strconv.Itoa(int(v4[0])) + "." + strconv.Itoa(int(v4[1])) + ".*.*"
		}
		if groups := ipv6Hextets(ip); len(groups) >= 2 {
			return groups[0] + ":" + groups[1] + ":*:*"
		}
		return "*"
	}
	labels := strings.Split(h, ".")
	if first := labels[0]; first != "" {
		maskedFirst := maskLabel(first)
		if len(labels) == 1 {
			return maskedFirst
		}
		return maskedFirst + "." + strings.Join(labels[1:], ".")
	}
	if len(labels) > 1 {
		return "*." + strings.Join(labels[1:], ".")
	}
	return "*"
}

// maskLabel keeps the first character of one host name label.
func maskLabel(label string) string {
	r, size := utf8.DecodeRuneInString(label)
	if size <= 0 || r == utf8.RuneError {
		return "***"
	}
	return string(r) + "***"
}

// ipv6Hextets renders an IPv6 address as its eight groups, lower-case.
func ipv6Hextets(ip net.IP) []string {
	b := ip.To16()
	if b == nil {
		return nil
	}
	out := make([]string, 8)
	for i := 0; i < 8; i++ {
		out[i] = strconv.FormatUint(uint64(b[i*2])<<8|uint64(b[i*2+1]), 16)
	}
	return out
}

// ---------------------------------------------------------------------------
// SanitizeText
// ---------------------------------------------------------------------------

var (
	// Whole proxy/VPN share links.
	reProxyLink = regexp.MustCompile(`(?i)\b(?:vless|vmess|trojan|ssr|ss|hysteria2|hy2|tuic)://[^\s"'<>()\[\]{},;]+`)

	// Any URL, so embedded credentials and subscription secrets can be
	// rewritten without touching the surrounding text.
	reURL = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://[^\s"'<>\\]+`)

	reUUID  = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reHex32 = regexp.MustCompile(`(?i)\b[0-9a-f]{32}\b`)

	reAuthHeader   = regexp.MustCompile(`(?i)(authorization\s*:\s*)(?:(?:bearer|basic|digest|negotiate)\s+)?[^\s,;]+`)
	reCookieHeader = regexp.MustCompile(`(?i)((?:set-)?cookie\s*:\s*)[^\r\n"'<]+`)
	reTokenHeader  = regexp.MustCompile(`(?i)(x-ashgate-token\s*:\s*)[^\s"',;]+`)
	reDPAPIBlob    = regexp.MustCompile(`(?i)\b(?:(dpapi(?:-lm)?|plain-lm):[a-z0-9+/=_\-]{4,}|(plain):[a-z0-9+/=_\-]{8,})`)

	// key=value and `"key":"value"` pairs. Quoted values are handled before
	// unquoted ones so JSON keeps its quotes.
	kvKey = `password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|` +
		`refresh[_-]?token|private[_-]?key|public[_-]?key|pbk|short[_-]?id|sid|` +
		`local[_-]?pass|local[_-]?auth[_-]?pass|pub[_-]?pass|spider[_-]?x|spx|` +
		`pcs|sealed|uuid|credentials|credential|auth|pass`
	reKVQuotedDouble = regexp.MustCompile(`(?i)\b(` + kvKey + `)\b("?\s*[:=]\s*)"[^"]*"`)
	reKVQuotedSingle = regexp.MustCompile(`(?i)\b(` + kvKey + `)\b("?\s*[:=]\s*)'[^']*'`)
	reKVPlain        = regexp.MustCompile(`(?i)\b(` + kvKey + `)\b("?\s*[:=]\s*)[^\s,;&}\]"']+`)
)

// SanitizeText scans free-form text and redacts every known secret form while
// leaving ordinary messages, paths and rule names untouched:
//
//   - vless:// vmess:// trojan:// ss:// ssr:// hysteria2:// hy2:// tuic:// links
//   - URL userinfo (scheme://user:pass@host) and subscription URLs/secrets
//   - UUIDs, Authorization/Cookie/X-Ashgate-Token headers, DPAPI blobs
//   - key=value and JSON key/value password, token, pbk, sid, sealed, ...
//   - runtime secrets registered with RegisterRuntimeSecret
//
// It never panics: invalid UTF-8 is repaired and matching is linear (RE2).
func SanitizeText(s string) string {
	if s == "" {
		return s
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	s = maskRuntimeSecrets(s)
	if strings.Contains(s, "://") {
		s = reProxyLink.ReplaceAllString(s, RedactedProxyLink)
		if strings.Contains(s, "://") {
			s = reURL.ReplaceAllStringFunc(s, sanitizeURL)
		}
	}
	hasColon := strings.IndexByte(s, ':') >= 0
	if hasColon {
		s = reAuthHeader.ReplaceAllString(s, "${1}"+Redacted)
		s = reCookieHeader.ReplaceAllString(s, "${1}"+Redacted)
		s = reTokenHeader.ReplaceAllString(s, "${1}"+Redacted)
		s = reDPAPIBlob.ReplaceAllString(s, "${1}${2}:"+Redacted)
	}
	if hasColon || strings.IndexByte(s, '=') >= 0 {
		if strings.IndexByte(s, '"') >= 0 {
			s = reKVQuotedDouble.ReplaceAllString(s, "${1}${2}"+`"[REDACTED]"`)
		}
		if strings.IndexByte(s, '\'') >= 0 {
			s = reKVQuotedSingle.ReplaceAllString(s, "${1}${2}'[REDACTED]'")
		}
		s = reKVPlain.ReplaceAllString(s, "${1}${2}"+Redacted)
	}
	if strings.IndexByte(s, 0xe2) >= 0 && strings.Contains(s, "••••••••") {
		s = strings.ReplaceAll(s, "••••••••", Redacted)
	}
	if len(s) >= 32 {
		hasUUID, hasHex32 := scanHexCandidates(s)
		if hasUUID {
			s = reUUID.ReplaceAllString(s, RedactedUUID)
		}
		if hasHex32 {
			s = reHex32.ReplaceAllStringFunc(s, func(m string) string {
				// A bare 32-digit decimal is a number, not a dashless UUID.
				if strings.ContainsAny(m, "abcdefABCDEF") {
					return RedactedUUID
				}
				return m
			})
		}
	}
	return s
}

// scanHexCandidates does one linear pass over s to detect whether s could
// possibly match reUUID (8 hex bytes followed by '-') or reHex32 (32 contiguous
// hex bytes with at least one a-f/A-F letter). Returns false positives only,
// never false negatives.
func scanHexCandidates(s string) (maybeUUID, maybeHex32 bool) {
	hexRun := 0
	hasAlpha := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			hexRun++
			if hexRun >= 32 && hasAlpha {
				maybeHex32 = true
			}
			continue
		}
		if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			hexRun++
			hasAlpha = true
			if hexRun >= 32 {
				maybeHex32 = true
			}
			continue
		}
		if c == '-' && hexRun >= 8 && len(s)-(i-8) >= 36 {
			maybeUUID = true
		}
		hexRun = 0
		hasAlpha = false
	}
	return maybeUUID, maybeHex32
}

// secretQueryKey reports a query parameter whose value is a credential.
func secretQueryKey(k string) bool {
	switch normalizeKeyName(k) {
	case "token", "key", "secret", "pass", "password", "pwd", "auth", "uuid",
		"pbk", "sid", "spx", "pcs", "accesstoken", "apikey", "bearer":
		return true
	}
	return false
}

// sanitizeURL rewrites one parsed URL. A URL with no credentials, no secret
// query parameter and no subscription path is returned unchanged so ordinary
// links in log messages stay readable.
func sanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return sanitizeURLFallback(raw)
	}
	host := u.Hostname()
	if host == "" {
		return raw
	}
	hasUser := u.User != nil
	q := u.Query()
	secretQuery := false
	for k := range q {
		if secretQueryKey(k) {
			secretQuery = true
			break
		}
	}
	path := strings.ToLower(u.Path)
	isSub := strings.Contains(path, "/sub/") || strings.Contains(path, "/subscription/") ||
		path == "/sub" || path == "/subscription"
	if !hasUser && !secretQuery && !isSub {
		return raw
	}
	hostPort := host
	if port := u.Port(); port != "" {
		hostPort = net.JoinHostPort(host, port)
	}
	var b strings.Builder
	b.WriteString(u.Scheme)
	b.WriteString("://")
	if hasUser {
		b.WriteString(Redacted)
		b.WriteByte('@')
	}
	b.WriteString(MaskServerAddr(hostPort))
	if isSub {
		b.WriteByte('/')
		b.WriteString(RedactedSubURL)
	} else {
		b.WriteString(u.EscapedPath())
		if len(q) > 0 {
			safe := make(url.Values, len(q))
			for k, vals := range q {
				if secretQueryKey(k) {
					safe[k] = []string{Redacted}
					continue
				}
				safe[k] = vals
			}
			b.WriteByte('?')
			enc := safe.Encode()
			enc = strings.ReplaceAll(enc, url.QueryEscape(Redacted), Redacted)
			b.WriteString(enc)
		}
	}
	if u.Fragment != "" {
		b.WriteByte('#')
		b.WriteString(u.Fragment)
	}
	return b.String()
}

// sanitizeURLFallback handles text url.Parse rejects: it still strips
// userinfo and masks the host.
func sanitizeURLFallback(raw string) string {
	i := strings.Index(raw, "://")
	if i <= 0 {
		return raw
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		authority, suffix = rest[:j], rest[j:]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		return raw[:i+3] + Redacted + "@" + MaskServerAddr(authority[at+1:]) + suffix
	}
	return raw
}

// ---------------------------------------------------------------------------
// SanitizeValue
// ---------------------------------------------------------------------------

var sensitiveNames = map[string]bool{
	"password": true, "pass": true, "passwd": true, "pwd": true,
	"localpass": true, "localauthpass": true, "pubpass": true,
	"secret": true, "token": true, "apikey": true, "accesstoken": true,
	"refreshtoken": true, "authorization": true, "cookie": true, "setcookie": true,
	"xashgatetoken": true, "uuid": true, "pbk": true, "publickey": true,
	"privatekey": true, "sid": true, "shortid": true, "spx": true, "spiderx": true,
	"sealed": true, "link": true, "suburl": true, "subscriptionurl": true,
	"pcs": true, "pinnedpeercertsha256": true, "pinnedsha256": true,
	"credential": true, "credentials": true, "auth": true, "key": true,
}

// sanitizeMaxDepth bounds recursion so a cyclic structure cannot hang a log
// call.
const sanitizeMaxDepth = 32

// SanitizeValue sanitizes one structured log attribute using its key:
// sensitive keys become [REDACTED], address keys are masked with
// MaskServerAddr, other strings pass through SanitizeText, and maps/slices
// are walked recursively. Primitives of other types are returned unchanged.
func SanitizeValue(key string, val any) any {
	return sanitizeValueDepth(key, val, 0)
}

func sanitizeValueDepth(key string, val any, depth int) any {
	if val == nil {
		return nil
	}
	if depth > sanitizeMaxDepth {
		return Redacted
	}
	n := normalizeKeyName(key)
	if sensitiveKey(n) || userKey(n) {
		return redactValue(val)
	}
	if addressKey(n) {
		if s, ok := val.(string); ok {
			if s == "" || strings.Contains(s, "://") {
				return SanitizeText(s)
			}
			return MaskServerAddr(s)
		}
	}
	switch v := val.(type) {
	case string:
		return SanitizeText(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, child := range v {
			out[k] = sanitizeValueDepth(k, child, depth+1)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(v))
		for k, child := range v {
			san := sanitizeValueDepth(k, child, depth+1)
			if str, ok := san.(string); ok {
				out[k] = str
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = sanitizeValueDepth(key, child, depth+1)
		}
		return out
	case []string:
		out := make([]string, len(v))
		for i, child := range v {
			out[i] = sanitizeStringForKey(n, child)
		}
		return out
	default:
		return val
	}
}

func sanitizeStringForKey(n, s string) string {
	if s == "" {
		return s
	}
	if sensitiveKey(n) || userKey(n) {
		return Redacted
	}
	if addressKey(n) {
		if strings.Contains(s, "://") {
			return SanitizeText(s)
		}
		return MaskServerAddr(s)
	}
	return SanitizeText(s)
}

// redactValue is the value a sensitive key turns into. Empty strings stay
// empty so absent credentials do not look present.
func redactValue(val any) any {
	if s, ok := val.(string); ok && s == "" {
		return s
	}
	return Redacted
}

// normalizeKeyName lower-cases a key and drops '_' and '-' so localPass,
// local_pass and LOCAL-PASS are the same key.
func normalizeKeyName(key string) string {
	clean := true
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == ' ' {
			clean = false
			break
		}
	}
	if clean {
		return key
	}
	var b strings.Builder
	b.Grow(len(key))
	for _, r := range key {
		switch {
		case r >= 'A' && r <= 'Z':
			b.WriteByte(byte(r - 'A' + 'a'))
		case r == '_' || r == '-' || r == ' ':
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sensitiveKey reports credential-bearing key names, including compounds such
// as public_key while leaving rule_key, ruleKey, hotkey and key_name alone.
func sensitiveKey(n string) bool {
	if n == "" {
		return false
	}
	if sensitiveNames[n] {
		return true
	}
	switch {
	case strings.HasSuffix(n, "password"), strings.HasSuffix(n, "passwd"):
		return true
	case strings.HasSuffix(n, "pass") && !strings.HasSuffix(n, "bypass"):
		return true
	case strings.HasSuffix(n, "token"):
		return true
	case strings.HasSuffix(n, "secret"):
		return true
	case strings.HasSuffix(n, "apikey"), strings.HasSuffix(n, "publickey"),
		strings.HasSuffix(n, "privatekey"), strings.HasSuffix(n, "secretkey"),
		strings.HasSuffix(n, "accesskey"), strings.HasSuffix(n, "masterkey"):
		return true
	case strings.HasSuffix(n, "auth") && !strings.HasSuffix(n, "oauth"):
		return true
	}
	return false
}

// userKey reports account names, which are personal even without a password.
func userKey(n string) bool {
	switch n {
	case "username", "user", "localuser", "localauthuser", "pubuser":
		return true
	}
	return false
}

// addressKey reports keys whose value is a server address to mask.
func addressKey(n string) bool {
	switch n {
	case "server", "serveraddr", "proxyaddr", "proxyaddress", "remoteserver",
		"upstreamaddr", "endpoint", "address":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Config masking
// ---------------------------------------------------------------------------

// SanitizeConfigJSON is the one function every config dump passes through: the
// load/save log, config diffing and the diagnostic ZIP. It knows Ashgate's
// config.json layout: proxy credentials and links, the VLESS secrets and the
// 3x-ui subscription's sealed links and host are redacted or masked, while
// everything useful for debugging (rules, dns, network, security, count,
// revision, unknown keys) is preserved.
func SanitizeConfigJSON(raw []byte) ([]byte, error) {
	doc, err := parseConfigDoc(raw)
	if err != nil {
		return nil, err
	}
	sanitizeConfigDoc(doc)
	return json.MarshalIndent(doc, "", "  ")
}

// SanitizeConfigMap is SanitizeConfigJSON for structured log attributes.
func SanitizeConfigMap(raw []byte) (map[string]any, error) {
	doc, err := parseConfigDoc(raw)
	if err != nil {
		return nil, err
	}
	sanitizeConfigDoc(doc)
	return doc, nil
}

// parseConfigDoc decodes JSON into maps without losing integer precision.
func parseConfigDoc(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, fmt.Errorf("config root is not a JSON object")
	}
	return doc, nil
}

// sanitizeConfigDoc walks a whole config document. Unknown top-level keys are
// sanitized generically so a newer file cannot smuggle a secret through.
func sanitizeConfigDoc(doc map[string]any) {
	for k, v := range doc {
		if k == "proxies" {
			doc[k] = sanitizeProxiesValue(v)
			continue
		}
		doc[k] = sanitizeValueDepth(k, v, 0)
	}
}

func sanitizeProxiesValue(v any) any {
	arr, ok := v.([]any)
	if !ok {
		return sanitizeValueDepth("proxies", v, 0)
	}
	out := make([]any, len(arr))
	for i, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out[i] = sanitizeProxyMap(m)
			continue
		}
		out[i] = sanitizeValueDepth("proxy", item, 0)
	}
	return out
}

func sanitizeProxyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch k {
		case "username", "password", "link", "localUser", "localPass",
			"localAuthUser", "localAuthPass":
			out[k] = redactIfPresent(v)
		case "address":
			if s, ok := v.(string); ok {
				out[k] = MaskServerAddr(s)
			} else {
				out[k] = sanitizeValueDepth(k, v, 1)
			}
		case "vless":
			out[k] = sanitizeVlessValue(v)
		case "subscription":
			out[k] = sanitizeSubscriptionValue(v)
		default:
			out[k] = sanitizeValueDepth(k, v, 1)
		}
	}
	return out
}

// sanitizeVlessValue keeps transport/security fields readable for debugging
// and redacts the REALITY/TLS secrets.
func sanitizeVlessValue(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return sanitizeValueDepth("vless", v, 1)
	}
	out := make(map[string]any, len(m))
	for k, child := range m {
		switch k {
		case "uuid", "pbk", "sid", "spx", "pcs":
			out[k] = redactIfPresent(child)
		default:
			// network, security, flow, fp, mode, alpn, allowInsecure, sni,
			// host and the tuning blob are sanitized generically.
			out[k] = sanitizeValueDepth(k, child, 2)
		}
	}
	return out
}

// sanitizeSubscriptionValue redacts the sealed links, masks the host and
// keeps count/updatedAt/checkedAt for diagnostics.
func sanitizeSubscriptionValue(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return sanitizeValueDepth("subscription", v, 1)
	}
	out := make(map[string]any, len(m))
	for k, child := range m {
		switch k {
		case "sealed":
			out[k] = redactIfPresent(child)
		case "host":
			if s, ok := child.(string); ok {
				out[k] = MaskServerAddr(s)
			} else {
				out[k] = sanitizeValueDepth(k, child, 2)
			}
		case "error":
			if s, ok := child.(string); ok {
				out[k] = SanitizeText(s)
			} else {
				out[k] = sanitizeValueDepth(k, child, 2)
			}
		default:
			out[k] = sanitizeValueDepth(k, child, 2)
		}
	}
	return out
}

func redactIfPresent(v any) any {
	switch s := v.(type) {
	case nil:
		return nil
	case string:
		if s == "" {
			return s
		}
		return Redacted
	default:
		return Redacted
	}
}
