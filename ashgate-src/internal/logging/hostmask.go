package logging

import (
	"net"
	"regexp"
	"strings"
)

// deniedDomainTLDs lists file extensions that look like a domain's top-level
// label but are not. They keep xray.go:123, sanitize.go, foo.json, bar.log,
// baz.md, config.conf, lib.so and private.key readable in error text; a
// ".go:" suffix is covered by "go".
var deniedDomainTLDs = map[string]struct{}{
	"go": {}, "mod": {}, "sum": {}, "json": {}, "log": {}, "txt": {},
	"kt": {}, "java": {}, "sh": {}, "ps1": {}, "exe": {}, "dll": {},
	"so": {}, "bin": {}, "yml": {}, "yaml": {}, "md": {}, "html": {}, "zip": {},
	"conf": {}, "ini": {}, "php": {}, "py": {}, "rs": {}, "js": {}, "ts": {},
	"pem": {}, "crt": {}, "key": {},
}

var (
	// reBracketedIPv6 matches [2001:db8::1] and [2001:db8::1]:443.
	reBracketedIPv6 = regexp.MustCompile(`(\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?)`)

	// reBareIPv6 matches an unbracketed IPv6 token. The candidate is greedy
	// and net.ParseIP validates the whole token, so a prefix of a longer
	// token never passes: "2001:db8::1" is taken whole, while "12:34:56"
	// and MAC-address-shaped text are not addresses. ':' is allowed before
	// the candidate so "tcp:2001:db8::1" is still masked.
	reBareIPv6 = regexp.MustCompile(`(?:^|[^0-9A-Fa-f.])((?:[0-9A-Fa-f][0-9A-Fa-f:.]*|::[0-9A-Fa-f:.]+))`)

	// reIPv4 matches 203.0.113.10 and 203.0.113.10:443.
	reIPv4 = regexp.MustCompile(`(?:^|[^0-9.])(\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?)`)

	// reDomain matches a DNS name with an optional port. The TLD is limited
	// to lower-case letters, so Go identifiers (context.Canceled,
	// net.OpError, io.EOF) and numeric version tails (1.8.24, v1.260327.1)
	// never match, and package tokens without a dot (app/dns,
	// proxy/freedom) are left alone. The leading boundary excludes letters,
	// digits, '_', '.' and '-', so an already masked h***.example.com is not
	// matched again from its readable suffix.
	reDomain = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[a-z]{2,24}(?::[0-9]{1,5})?)`)
)

// MaskHostsInText partially masks server addresses that appear in free-form
// log text, following the same rules as MaskServerAddr: IPv4 keeps its first
// two octets, IPv6 its first two groups and a domain name the first letter of
// its first label, while the port stays readable:
//
//	dial tcp 203.0.113.10:443: i/o timeout -> dial tcp 203.0.*.*:443: i/o timeout
//	[2001:db8:85a3::1]:443                 -> [2001:db8:*:*]:443
//	vpn-node.example.com failed            -> v***.example.com failed
//
// Four RE2 passes run in this order: bracketed IPv6, bare IPv6, IPv4,
// domain. Candidates are validated (net.ParseIP for addresses, label and TLD
// rules for domains) so Go identifiers, source locations, file names, route
// tokens and version numbers are not masked. The function is idempotent: an
// already masked value does not match any pass again.
//
// Deliberate choices:
//   - a domain TLD must be lower-case letters only, otherwise Go type names
//     such as context.Canceled, net.OpError and io.EOF would be masked;
//   - real TLDs that collide with file extensions (.sh, .so, .md, .zip, .js,
//     .ts, .py, .key, ...) are treated as files and stay readable, because a
//     diagnostic log usually means a source or archive file there.
//
// Known limitations: an unbracketed "v6:port" is ambiguous and only a bare
// IPv6 address is masked; a bare IPv6 directly preceded by a hex digit or a
// dot is not matched; a four-part version that is itself a valid IPv4
// address (203.0.113.4) is masked; a domain whose real TLD doubles as a file
// extension is left alone; and the domain pass also masks import-style
// tokens such as github.com.
//
// Call it after SanitizeText: MaskHostsInText handles addresses, SanitizeText
// handles credentials.
func MaskHostsInText(s string) string {
	if s == "" {
		return s
	}
	s = maskBracketedIPv6(s)
	s = maskBareIPv6(s)
	s = maskIPv4(s)
	s = maskDomain(s)
	return s
}

// maskMatches rewrites group 1 of every match and keeps the rest of s,
// including an optional leading boundary character captured by group 0.
func maskMatches(re *regexp.Regexp, s string, fn func(host string, next byte) string) string {
	locs := re.FindAllStringSubmatchIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, loc := range locs {
		start, end := loc[2], loc[3]
		if start < 0 || end < 0 || start < last {
			continue
		}
		b.WriteString(s[last:start])
		var next byte
		if end < len(s) {
			next = s[end]
		}
		b.WriteString(fn(s[start:end], next))
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

// maskBracketedIPv6 masks [v6] and [v6]:port, preserving the brackets so a
// bracketed address stays bracketed after masking.
func maskBracketedIPv6(s string) string {
	return maskMatches(reBracketedIPv6, s, func(host string, _ byte) string {
		inner := host
		if i := strings.LastIndexByte(inner, ']'); i > 0 {
			inner = inner[1:i]
		}
		ip := net.ParseIP(inner)
		if ip == nil || ip.To4() != nil {
			return host
		}
		masked := MaskServerAddr(host)
		if !strings.Contains(host, "]:") && !strings.HasPrefix(masked, "[") {
			masked = "[" + masked + "]"
		}
		return masked
	})
}

// maskBareIPv6 masks an unbracketed IPv6 address (no port: an unbracketed
// "v6:port" is ambiguous).
func maskBareIPv6(s string) string {
	return maskMatches(reBareIPv6, s, func(host string, _ byte) string {
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() != nil {
			return host
		}
		return MaskServerAddr(host)
	})
}

// maskIPv4 masks dotted-quad addresses, with a port when present.
func maskIPv4(s string) string {
	return maskMatches(reIPv4, s, func(host string, _ byte) string {
		raw := host
		if h, _, err := net.SplitHostPort(host); err == nil {
			raw = h
		}
		ip := net.ParseIP(raw)
		if ip == nil || ip.To4() == nil {
			return host
		}
		return MaskServerAddr(host)
	})
}

// maskDomain masks a domain name, with a port when present. A candidate
// followed by "(" is a function-call token (fn.call) and stays as it is.
func maskDomain(s string) string {
	return maskMatches(reDomain, s, func(host string, next byte) string {
		if next == '(' {
			return host
		}
		raw := host
		if h, _, err := net.SplitHostPort(host); err == nil {
			raw = h
		}
		if !validLogDomain(raw) {
			return host
		}
		return MaskServerAddr(host)
	})
}

// validLogDomain applies the label and TLD rules to a domain candidate.
func validLogDomain(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z',
				c >= '0' && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || len(tld) > 24 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	_, denied := deniedDomainTLDs[tld]
	return !denied
}
