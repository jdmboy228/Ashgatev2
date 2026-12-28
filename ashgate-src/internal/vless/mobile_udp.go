package vless

import (
	"context"
	"net/netip"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"

	"ashgate/internal/rubypass"
)

// Shared with mobilecfg so the TUN routing rules and per-packet checks agree.
var RussianResolverIPs = []string{
	"77.88.8.0/24",
	"2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff",
	"2a02:6b8::feed:bad", "2a02:6b8:0:1::feed:bad",
	"2a02:6b8::feed:a11", "2a02:6b8:0:1::feed:a11",
}
var LANRanges = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
	"127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32",
	"fc00::/7", "fe80::/10", "::1/128", "ff00::/8",
}

var resolverPrefixes = mobilePrefixes(RussianResolverIPs)
var lanPrefixes = mobilePrefixes(LANRanges)

func mobilePrefixes(ranges []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(ranges))
	for _, s := range ranges {
		if ip, err := netip.ParseAddr(s); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(ip, ip.BitLen()))
		} else {
			prefixes = append(prefixes, netip.MustParsePrefix(s))
		}
	}
	return prefixes
}

func inMobileRanges(ip netip.Addr, ranges []netip.Prefix) bool {
	for _, p := range ranges {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

type mobileDirectOutbound struct {
	xoutbound.Handler
	ru *ruGuard
}

func (h *mobileDirectOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	h.Handler.Dispatch(ctx, h.ru.guardUDP(ctx, link, true))
}

// The TUN queue is keyed by source. Every later destination needs its own
// authorization, even when compact RU routing selected direct via the proxy.
func (g *ruGuard) guardUDP(ctx context.Context, link *transport.Link, direct bool) *transport.Link {
	if g == nil || g.desktopMode || link == nil {
		return link
	}
	obs := session.OutboundsFromContext(ctx)
	if len(obs) == 0 {
		return link
	}
	ob := obs[len(obs)-1]
	dest := ob.OriginalTarget
	if !dest.IsValid() {
		dest = ob.Target
	}
	if dest.Network != xnet.Network_UDP {
		return link
	}
	guarded := *link
	guarded.Reader = &mobileUDPReader{link.Reader, g, dest, direct}
	return &guarded
}

type mobileUDPReader struct {
	buf.Reader
	ru      *ruGuard
	initial xnet.Destination
	direct  bool
}

func (r *mobileUDPReader) Close() error { return common.Close(r.Reader) }
func (r *mobileUDPReader) Interrupt()   { _ = common.Interrupt(r.Reader) }

func (r *mobileUDPReader) allows(d xnet.Destination) bool {
	if d == r.initial {
		return true
	}
	if d.Network != xnet.Network_UDP || d.Address == nil || !d.Address.Family().IsIP() {
		return false
	}
	ip, ok := netip.AddrFromSlice(d.Address.IP())
	ip = ip.Unmap()
	if !ok || inMobileRanges(ip, resolverPrefixes) {
		return false
	}
	if !r.direct {
		return true
	}
	if d.Port == 53 || d.Port == 853 {
		return false
	}
	if inMobileRanges(ip, lanPrefixes) {
		return true
	}
	if ip.Is6() && !r.ru.allowDirectIPv6 {
		return false
	}
	return rubypass.ContainsAddr(ip) || (ip.IsGlobalUnicast() && !ip.IsPrivate() && r.ru.cache != nil && r.ru.cache.IsDirectRU(ip))
}

func (r *mobileUDPReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		mb, err := r.Reader.ReadMultiBuffer()
		kept := mb[:0]
		for _, b := range mb {
			if b.UDP == nil || r.allows(*b.UDP) {
				kept = append(kept, b)
				continue
			}
			b.Release()
			r.warnBlocked()
		}
		clear(mb[len(kept):])
		if len(kept) > 0 || err != nil {
			return kept, err
		}
	}
}

func (r *mobileUDPReader) warnBlocked() {
	obs := getLogObserver()
	if obs == nil || r.ru.rl == nil {
		return
	}
	event := "routing.udp_direct_blocked"
	if !r.direct {
		event = "routing.udp_proxy_blocked"
	}
	if emit, n := r.ru.rl.Allow(event); emit {
		fields := map[string]any{}
		putSuppressed(fields, int(n))
		callObserver(obs, "WARN", "routing", event, "blocked UDP destination change", fields)
	}
}
