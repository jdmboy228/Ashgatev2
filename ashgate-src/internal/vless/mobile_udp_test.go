package vless

import (
	"context"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

func packetDest(host string, port xnet.Port) xnet.Destination {
	return xnet.UDPDestination(xnet.ParseAddress(host), port)
}

func TestMobileUDPPivots(t *testing.T) {
	g := newRUGuard(nil)
	g.allowDirectIPv6 = false
	r := mobileUDPReader{ru: g, initial: packetDest("203.0.113.8", 443), direct: true}
	for _, tc := range []struct {
		host  string
		port  xnet.Port
		allow bool
	}{
		{"203.0.113.8", 443, true}, {"203.0.113.8", 444, false},
		{"192.168.1.1", 123, true}, {"fe80::1", 123, true}, {"fd00::1", 123, true},
		{"87.250.250.242", 443, true}, {"2a02:6b8::1", 443, false},
		{"192.168.1.1", 53, false}, {"87.250.250.242", 853, false},
		{"87.250.250.242", 53, false}, {"8.8.8.8", 443, false},
		{"example.org", 443, false}, {"2001:4860:4860::8888", 443, false},
	} {
		if got := r.allows(packetDest(tc.host, tc.port)); got != tc.allow {
			t.Errorf("%s:%d allowed=%v", tc.host, tc.port, got)
		}
	}
	g.allowDirectIPv6 = true
	if !r.allows(packetDest("2a02:6b8::1", 443)) || r.allows(packetDest("2001:4860:4860::8888", 443)) {
		t.Fatal("incorrect IPv6 policy")
	}
	for _, ip := range []string{"185.53.177.10", "2001:db8::8"} {
		addr := netip.MustParseAddr(ip)
		g.cache.Note(addr, "example.ru", true, time.Minute)
		g.allowDirectIPv6 = true
		if !r.allows(packetDest(ip, 443)) {
			t.Errorf("cache missed %s", ip)
		}
		g.allowDirectIPv6 = false
		if r.allows(packetDest(ip, 443)) != addr.Is4() {
			t.Errorf("wrong cached IPv6 policy for %s", ip)
		}
		g.allowDirectIPv6 = true
		g.cache.Note(addr, "example.org", false, time.Minute)
		if r.allows(packetDest(ip, 443)) {
			t.Errorf("conflicted cache accepted %s", ip)
		}
	}
	for _, host := range append([]string{"77.88.8.0", "77.88.8.255", "::ffff:77.88.8.8"}, RussianResolverIPs[1:]...) {
		for _, direct := range []bool{false, true} {
			r.direct = direct
			if r.allows(packetDest(host, 443)) {
				t.Errorf("resolver %s allowed, direct=%t", host, r.direct)
			}
		}
	}
}

type packetBatches []buf.MultiBuffer

func (p *packetBatches) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(*p) == 0 {
		return nil, io.EOF
	}
	mb := (*p)[0]
	*p = (*p)[1:]
	if len(*p) == 0 {
		return mb, io.EOF
	}
	return mb, nil
}

type udpCapture struct {
	stubOutbound
	link *transport.Link
}

func (h *udpCapture) Dispatch(_ context.Context, l *transport.Link) { h.link = l }

func TestMobileUDPDispatchMixedBatch(t *testing.T) {
	for _, route := range []string{"direct", "proxy", "compact-reroute"} {
		t.Run(route, func(t *testing.T) {
			events := captureLogObserver(t)
			g := newRUGuard(nil)
			g.matchRUCIDRs = true
			initial := packetDest("87.250.250.242", 443)
			if route == "proxy" {
				initial = packetDest("203.0.113.8", 443)
			}
			ctx, _ := makeDispatchCtx("tun", initial, "")
			packet := func(d xnet.Destination) *buf.Buffer { b := buf.New(); b.UDP = &d; return b }
			resolver := packetDest("77.88.8.1", 443)
			same, implicit, lan, foreign := packet(initial), buf.New(), packet(packetDest("10.0.0.1", 123)), packet(packetDest("8.8.4.4", 443))
			batches := packetBatches{{packet(resolver)}, {same, packet(resolver), implicit, foreign, lan}}
			link := &transport.Link{Reader: &batches}
			direct, proxy := &udpCapture{}, &udpCapture{}
			h := &mobileDirectOutbound{direct, g}
			if route == "direct" {
				h.Dispatch(ctx, link)
			} else {
				wrapProxyOutbound(proxy, h, nil, g).Dispatch(ctx, link)
			}
			got := direct.link
			want := buf.MultiBuffer{same, implicit, lan}
			if route == "proxy" {
				got = proxy.link
				want = buf.MultiBuffer{same, implicit, foreign, lan}
			}
			if got == nil {
				t.Fatal("wrong outbound")
			}
			mb, err := got.Reader.ReadMultiBuffer()
			defer buf.ReleaseMulti(mb)
			if err != io.EOF || len(mb) != len(want) {
				t.Fatalf("got %d packets, %v", len(mb), err)
			}
			for i, b := range want {
				if mb[i] != b {
					t.Fatal("wrong datagram order")
				}
			}
			if len(*events) != 1 || (*events)[0].level != "WARN" {
				t.Fatalf("expected one rate-limited warning, got %v", *events)
			}
		})
	}
}
