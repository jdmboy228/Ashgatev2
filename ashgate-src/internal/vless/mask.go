package vless

import (
	"net"
	"strconv"
	"strings"
)

// This file holds the address helpers shared by xray.go and the tests. It
// deliberately does not import Xray, so it builds with the overlay stubs that
// keep Xray out of local builds and tests.

// maskedHostPort renders host and port as "host:port" for
// logging.MaskServerAddr, stripping IPv6 brackets first so JoinHostPort adds
// exactly one pair. Xray's net.Address.String() already returns an IPv6
// address bracketed ("[2a00:1450:...]:443" used to become "[[...]]:443").
//
//	maskedHostPort("2a00:1450:4001:80f::200e", 443)
//	  -> "[2a00:1450:4001:80f::200e]:443"
//	maskedHostPort("[2a00:1450:4001:80f::200e]", 443) -> the same
//	maskedHostPort("203.0.113.10", 0) -> "203.0.113.10"
func maskedHostPort(host string, port uint16) string {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return ""
	}
	if port == 0 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// hostFromServerName extracts the host from an Xray DNS server address, so a
// resolver URL or scheme never reaches the log and never turns into a bogus
// masked label such as "D***":
//
//	DOH//dns.example.com          -> dns.example.com
//	DOHL//dns.example.com:443     -> dns.example.com
//	TCP//198.51.100.53:53         -> 198.51.100.53
//	TCPL//[2001:db8::1]:53        -> 2001:db8::1
//	UDP:100.64.1.2:53             -> 100.64.1.2
//	udp://100.64.1.2:53           -> 100.64.1.2
//	https://dns.example.com/q     -> dns.example.com
//	localhost                     -> localhost
//	[2001:db8::1]:53              -> 2001:db8::1
func hostFromServerName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	low := strings.ToLower(s)
	for _, prefix := range []string{"dohl//", "doh//", "tcpl//", "tcp//", "udp://", "udp//", "udp:"} {
		if strings.HasPrefix(low, prefix) {
			s = s[len(prefix):]
			break
		}
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return s
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(s, "[]")
}
