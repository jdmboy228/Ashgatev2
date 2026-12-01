package vless

import (
	"bytes"
	"context"
	"net"
	"net/netip"

	"ashgate/internal/rubypass"

	applog "github.com/xtls/xray-core/app/log"
	proxyman_outbound "github.com/xtls/xray-core/app/proxyman/outbound"
	xraylog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport"

	_ "github.com/xtls/xray-core/main/distro/all"
)

// The Xray runtime lives in this file and inproc.go. The rest of the
// package builds Xray's JSON and manages bridges without importing Xray.

// instance is a running Xray core.
type instance = core.Instance

func init() {
	// Xray's console logger is created per instance. Swap that creator for a
	// ring buffer so dial failures can be turned into Russian log lines.
	_ = applog.RegisterHandlerCreator(applog.LogType_Console, func(applog.LogType, applog.HandlerCreatorOptions) (xraylog.Handler, error) {
		return logHook{}, nil
	})
}

type logHook struct{}

func (logHook) Handle(msg xraylog.Message) {
	if msg == nil {
		return
	}
	pushLog(msg.String())
}

func loadAndStart(raw []byte) (*instance, error) {
	return loadAndStartWithObserver(raw, nil)
}

func loadAndStartWithObserver(raw []byte, obs *ruObserver) (*instance, error) {
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	inst, err := core.New(cfg)
	if err != nil {
		return nil, err
	}
	if obs != nil {
		if obm, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager); ok {
			for _, tag := range []string{tagProxy, tagDirect} {
				h := obm.GetHandler(tag)
				if h == nil {
					continue
				}
				if err := obm.RemoveHandler(context.Background(), tag); err != nil {
					_ = inst.Close()
					return nil, err
				}
				if err := obm.AddHandler(context.Background(), wrapObservedOutbound(h, obs)); err != nil {
					_ = inst.Close()
					return nil, err
				}
			}
		}
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return inst, nil
}

type ruObserver struct {
	proxyName        string
	protectPublished bool
	directDomains    []string
	excludeDomains   []string
	excludePrefixes  []netip.Prefix
	onRUTraffic      func(RUTrafficEvent)
}

func newRUObserver(cc ClientConfig) *ruObserver {
	if cc.Routing.OnRUTraffic == nil {
		return nil
	}
	proxyName := cc.ProxyName
	if proxyName == "" {
		proxyName = cc.Routing.ProxyName
	}
	_, excludePrefixes := rubypass.SplitExcludes(cc.Routing.ExcludeIPs)
	return &ruObserver{
		proxyName:        proxyName,
		protectPublished: cc.Routing.ProtectPublished,
		directDomains:    append([]string(nil), cc.Routing.Direct...),
		excludeDomains:   append([]string(nil), cc.Routing.ExcludeDomains...),
		excludePrefixes:  excludePrefixes,
		onRUTraffic:      cc.Routing.OnRUTraffic,
	}
}

func (o *ruObserver) isExcluded(domain string, ip net.IP) bool {
	if domain != "" && rubypass.MatchDomain(domain, o.excludeDomains) {
		return true
	}
	if ip != nil && len(o.excludePrefixes) > 0 {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addr = addr.Unmap()
			for _, p := range o.excludePrefixes {
				if p.Contains(addr) {
					return true
				}
			}
		}
	}
	return false
}

func (o *ruObserver) observe(ctx context.Context, outTag string) {
	if o == nil || o.onRUTraffic == nil {
		return
	}
	if outTag != tagProxy && outTag != tagDirect {
		return
	}
	inb := session.InboundFromContext(ctx)
	var inboundTag string
	if inb != nil {
		inboundTag = inb.Tag
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return
	}
	ob := outbounds[len(outbounds)-1]
	dest := ob.OriginalTarget
	if !dest.IsValid() {
		dest = ob.Target
	}
	if !dest.IsValid() || dest.Port == 53 {
		return
	}
	domain := outboundDomain(ob)
	var ip net.IP
	if dest.Address != nil && dest.Address.Family().IsIP() {
		ip = dest.Address.IP()
	}
	isRUDom := domain != "" && rubypass.IsRussianDomain(domain)
	isRUIP := ip != nil && rubypass.ContainsIP(ip)
	if !isRUDom && !isRUIP {
		return
	}

	ev := RUTrafficEvent{
		Proxy:   o.proxyName,
		Inbound: inboundTag,
		Dest:    dest.NetAddr(),
		Domain:  domain,
	}
	if outTag == tagDirect {
		ev.ViaProxy = false
		if isRUDom && (!isRUIP || rubypass.MatchDomain(domain, o.directDomains)) {
			ev.Reason = "ru_domain"
		} else {
			ev.Reason = "ru_ip"
		}
	} else {
		ev.ViaProxy = true
		switch {
		case (inboundTag == tagPublished || inboundTag == tagPublishedHTTP) && !o.protectPublished:
			ev.Reason = "published_unprotected"
		case o.isExcluded(domain, ip):
			ev.Reason = "excluded"
		default:
			ev.Reason = "protection_disabled"
		}
	}
	o.onRUTraffic(ev)
}

func wrapObservedOutbound(h outbound.Handler, obs *ruObserver) outbound.Handler {
	if ph, ok := h.(*proxyman_outbound.Handler); ok {
		return &observedProxymanOutbound{Handler: ph, obs: obs}
	}
	return &observedGenericOutbound{Handler: h, obs: obs}
}

type observedProxymanOutbound struct {
	*proxyman_outbound.Handler
	obs *ruObserver
}

func (o *observedProxymanOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	o.obs.observe(ctx, o.Tag())
	o.Handler.Dispatch(ctx, link)
}

type observedGenericOutbound struct {
	outbound.Handler
	obs *ruObserver
}

func (o *observedGenericOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	o.obs.observe(ctx, o.Tag())
	o.Handler.Dispatch(ctx, link)
}
