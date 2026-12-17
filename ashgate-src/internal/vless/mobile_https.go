package vless

import (
	"context"
	"net/netip"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	xoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
)

// TagRUHTTPSv4 is selected only for sniffed RU HTTPS over unavailable IPv6.
const TagRUHTTPSv4 = "ru-https-v4"

type ruHTTPSv4 struct {
	xoutbound.Handler // blackhole if no safe IPv4 destination is available
	direct            xoutbound.Handler
	client            dns.Client
	router            routing.Router
}

func installRUHTTPSv4(inst *core.Instance, manager xoutbound.Manager, direct xoutbound.Handler) error {
	block := manager.GetHandler(TagRUHTTPSv4)
	client, _ := inst.GetFeature(dns.ClientType()).(dns.Client)
	router, _ := inst.GetFeature(routing.RouterType()).(routing.Router)
	if block == nil || direct == nil || client == nil || router == nil {
		return nil
	}
	ctx := context.Background()
	if err := manager.RemoveHandler(ctx, TagRUHTTPSv4); err != nil {
		return err
	}
	return manager.AddHandler(ctx, &ruHTTPSv4{block, direct, client, router})
}

func (h *ruHTTPSv4) Dispatch(ctx context.Context, link *transport.Link) {
	obs := session.OutboundsFromContext(ctx)
	if len(obs) == 0 {
		h.Handler.Dispatch(ctx, link)
		return
	}
	ob := obs[len(obs)-1]
	rc := &routingsession.Context{Inbound: session.InboundFromContext(ctx), Content: session.ContentFromContext(ctx)}
	// A plaintext Host header on port 443 must not trigger re-resolution.
	if ctx.Err() != nil || rc.GetProtocol() != "tls" || !ob.RouteTarget.IsValid() || !ob.RouteTarget.Address.Family().IsDomain() {
		h.Handler.Dispatch(ctx, link)
		return
	}
	// Use the same split DNS policy as the TUN. Check the replacement IP
	// against the full router again, including encrypted DNS deny rules.
	ips, _, err := h.client.LookupIP(ob.RouteTarget.Address.Domain(), dns.IPOption{IPv4Enable: true})
	if err == nil && ctx.Err() == nil {
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip.To4())
			if !ok || !addr.IsGlobalUnicast() || addr.IsPrivate() {
				continue
			}
			candidate := *ob
			candidate.Target.Address = xnet.IPAddress(ip.To4())
			rc.Outbound = &candidate
			if route, err := h.router.PickRoute(rc); err == nil && route.GetOutboundTag() == tagDirect {
				ob.Target = candidate.Target
				ob.Tag = tagDirect
				h.direct.Dispatch(ctx, link)
				return
			}
		}
	}
	h.Handler.Dispatch(ctx, link)
}
