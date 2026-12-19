package vless

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/logging"
	"ashgate/internal/rubypass"
)

// RUTrafficEvent describes a connection whose destination is Russian (by domain
// or IP) dispatched by an embedded Xray bridge.
type RUTrafficEvent struct {
	Proxy    string // Endpoint.Name (optional, set by Bridge/Manager)
	Inbound  string // "ashgate", "published", "published-http"
	Dest     string // host:port
	Domain   string // sniffed or requested domain if known
	ViaProxy bool   // true if sent via VLESS proxy (RU leak), false if redirected direct by RU protection
	Reason   string // "protection_disabled", "excluded", "published_unprotected", "ru_domain", "ru_ip"
}

// Inbound is the published localhost SOCKS5 and HTTP listener of a bridge,
// for other programs. Port 0 publishes nothing. A published port always
// needs a login: an empty User gets random credentials on every start.
type Inbound struct {
	Port int    `json:"port,omitempty"`
	User string `json:"user,omitempty"`
	Pass string `json:"pass,omitempty"`
}

// Routing is what a bridge does with Ashgate's own traffic besides
// proxying it.
type Routing struct {
	// TunnelDNS also resolves Direct names over the tunnel. Only the subsequent
	// connection may bypass the proxy under the RU/domain policy.
	TunnelDNS bool `json:"tunnelDNS,omitempty"`
	// Direct lists domains that leave through Xray's "direct" outbound,
	// so capture and protected published listeners do not tunnel them.
	Direct []string `json:"direct,omitempty"`
	// ExcludeDomains lists ASCII domains that MUST go to the VLESS proxy
	// even if matched by Direct or RU IP.
	ExcludeDomains []string `json:"excludeDomains,omitempty"`
	// ExcludeIPs lists IP/CIDR strings that MUST go to the VLESS proxy
	// even if matched by RU IP.
	ExcludeIPs []string `json:"excludeIPs,omitempty"`
	// RUProtection, when true, routes built-in RU IP ranges through
	// Xray's "direct" outbound (in addition to Direct domains).
	RUProtection bool `json:"ruProtection,omitempty"`
	// ProtectPublished, when true, applies sniffing, Exclude*, Direct,
	// and RU IP routing to published and published-http inbounds as well
	// as ashgate.
	ProtectPublished bool `json:"protectPublished,omitempty"`
	// DNS, when set, answers port-53 queries with Xray's DNS: these
	// servers (DoH) through the tunnel, Direct domains with the system
	// resolver.
	DNS []string `json:"dns,omitempty"`
	// Raw ("1.1.1.1:53") gets the other query types (HTTPS, SRV, TXT, MX)
	// as they are, over TCP through the tunnel. Empty refuses them.
	Raw string `json:"raw,omitempty"`
	// ProxyName identifies the proxy in RUTrafficEvent.Proxy.
	ProxyName string `json:"-"`
	// OnRUTraffic, when set, is called for every connection whose
	// destination is Russian (domain or IP).
	OnRUTraffic func(RUTrafficEvent) `json:"-"`
}

// ResolveServer, when set, looks up a server host name without the system
// resolver, whose queries the provider sees (see internal/bootstrap). The
// bridge then dials the address. Unset, Xray resolves the name itself.
var ResolveServer func(ctx context.Context, host string) ([]net.IP, error)

// byAddress keeps the handshake of a server dialed by host name when it is
// dialed by IP instead: Xray's TLS and REALITY name, and then the HTTP Host
// and gRPC authority, fall back to the address it dials.
func byAddress(p Params, host string) Params {
	switch p.Security {
	case "tls", "reality":
		if p.SNI == "" {
			p.SNI = host
		}
	default:
		switch p.Network {
		case "ws", "httpupgrade", "xhttp":
			if p.Host == "" {
				p.Host = host
			}
		case "grpc":
			if p.Authority == "" {
				p.Authority = host
			}
		}
	}
	return p
}

// dialTarget is what the bridge dials for a server host: its address from
// ResolveServer when host is a name, with params that keep the handshake.
func dialTarget(ctx context.Context, host string, p Params) (string, Params, error) {
	if ResolveServer == nil || net.ParseIP(host) != nil {
		return host, p, nil
	}
	// The manager waits on this; every resolver blocked must not stall it.
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	ips, err := ResolveServer(ctx, host)
	ip := serverIP(ips)
	if err != nil || ip == nil {
		why := "нет адреса"
		if err != nil {
			why = err.Error()
		}
		return "", p, fmt.Errorf("VLESS: не удалось узнать адрес сервера %s без DNS провайдера (%s). Укажите в ссылке IP-адрес сервера", host, why)
	}
	return ip.String(), byAddress(p, host), nil
}

// serverIP prefers IPv4, the family every network has.
func serverIP(ips []net.IP) net.IP {
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip
		}
	}
	if len(ips) > 0 {
		return ips[0]
	}
	return nil
}

// Bridge is one embedded Xray instance with a VLESS outbound. Ashgate uses
// its private SOCKS5 inbound; a published one is optional.
type Bridge struct {
	// Addr is the private SOCKS5 inbound: 127.0.0.1, a random port and
	// random credentials on every start, no UDP ASSOCIATE.
	Addr       string
	User, Pass string
	// Published is the fixed SOCKS5 port for other programs ("" if none),
	// HTTP the HTTP proxy next to it, PubUser/PubPass their login.
	Published        string
	HTTP             string
	PubUser, PubPass string
	// Generated reports that PubUser/PubPass were made up for this start.
	Generated bool

	routing Routing
	server  string
	inst    *instance
	tr      *runTracker
	ctx     context.Context
	cancel  context.CancelFunc
	stop    chan struct{}
	closed  atomic.Bool
	once    sync.Once
	isXHTTP bool
	isProbe bool
}

func (b *Bridge) isClosed() bool {
	return b != nil && b.closed.Load()
}

// parentCtx returns the bridge's lifetime context, cancelled on Close.
func (b *Bridge) parentCtx() context.Context {
	if b != nil && b.ctx != nil {
		return b.ctx
	}
	return context.Background()
}

// Close stops the embedded Xray instance and cancels in-flight in-process
// connections. It is safe to call more than once.
func (b *Bridge) Close() {
	if b == nil {
		return
	}
	b.once.Do(func() {
		b.closed.Store(true)
		close(b.stop)
		if b.cancel != nil {
			b.cancel()
		}
		unregister(b)
		if b.tr != nil {
			b.tr.closeAll()
		}
		if b.inst != nil {
			_ = b.inst.Close()
		}
	})
}

// Listen starts a bridge to serverAddr with no routing exceptions.
func Listen(ctx context.Context, serverAddr string, p Params, in Inbound) (*Bridge, error) {
	return ListenWith(ctx, serverAddr, p, in, Routing{})
}

// ListenWith starts a bridge: a private SOCKS5 inbound on 127.0.0.1, an
// optional published SOCKS5/HTTP pair on in.Port and in.Port+1, and a VLESS
// outbound to serverAddr. It stops when ctx is cancelled or Close is called.
func ListenWith(ctx context.Context, serverAddr string, p Params, in Inbound, rt Routing) (*Bridge, error) {
	b, err := listen(ctx, serverAddr, p, in, rt)
	if err != nil {
		// The error reaches the window and ashgate.log.
		return nil, maskSecrets(err, p)
	}
	return b, nil
}

func listen(ctx context.Context, serverAddr string, p Params, in Inbound, rt Routing) (*Bridge, error) {
	cc, generated, err := prepareListen(ctx, serverAddr, p, in, rt)
	if err != nil {
		return nil, err
	}
	return listenPrepared(ctx, cc, generated)
}

func prepareListen(ctx context.Context, serverAddr string, p Params, in Inbound, rt Routing) (ClientConfig, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ClientConfig{}, false, err
	}
	if err := p.Normalize(); err != nil {
		return ClientConfig{}, false, err
	}
	if in.Port < 0 || in.Port > 65535 {
		return ClientConfig{}, false, errors.New("VLESS: неверный локальный SOCKS5-порт")
	}
	host, portStr, err := net.SplitHostPort(serverAddr)
	if err != nil || host == "" {
		return ClientConfig{}, false, errors.New("VLESS: неверный адрес сервера")
	}
	serverPort, err := net.LookupPort("tcp", portStr)
	if err != nil || serverPort < 1 || serverPort > 65535 {
		return ClientConfig{}, false, errors.New("VLESS: неверный адрес сервера")
	}
	dialHost, p, err := dialTarget(ctx, host, p)
	if err != nil {
		return ClientConfig{}, false, err
	}
	cc := ClientConfig{Server: dialHost, ServerPort: serverPort, Params: p, Published: in, Routing: rt, ProxyName: rt.ProxyName}
	generated := false
	if in.Port != 0 && in.User == "" {
		cc.Published.User, cc.Published.Pass = randomToken(8), randomToken(16)
		generated = true
	}
	return cc, generated, nil
}

func listenPrepared(ctx context.Context, cc ClientConfig, generated bool) (*Bridge, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	in := cc.Published
	if in.Port != 0 {
		if err := portFree(in.Port, false); err != nil {
			return nil, portBusy(in.Port)
		}
		if in.Port < 65535 {
			if err := portFree(in.Port+1, false); err != nil {
				return nil, fmt.Errorf("VLESS: HTTP-порт %d занят. Выберите другой локальный SOCKS5-порт", in.Port+1)
			}
		}
	}
	if isProbeContext(ctx) && in.Port == 0 {
		b, err := startBridge(ctx, cc, false)
		if err != nil {
			return nil, humanizeStart(err)
		}
		b.Generated = generated
		return b, nil
	}
	var last error
	for attempt := 0; attempt < 5; attempt++ {
		port, err := freePort()
		if err != nil {
			return nil, err
		}
		cc.Port, cc.User, cc.Pass = port, randomToken(8), randomToken(16)
		b, err := startBridge(ctx, cc, true)
		if err == nil {
			b.Generated = generated
			return b, nil
		}
		last = err
		if !bindConflict(err) {
			return nil, humanizeStart(err)
		}
		if in.Port != 0 && (portFree(in.Port, false) != nil || (in.Port < 65535 && portFree(in.Port+1, false) != nil)) {
			return nil, portBusy(in.Port)
		}
	}
	if last == nil {
		last = errors.New("VLESS: не удалось запустить локальный мост")
	}
	return nil, humanizeStart(last)
}

var nextBridgeID atomic.Uint64

func startBridge(ctx context.Context, cc ClientConfig, includePrivateSOCKS bool) (*Bridge, error) {
	// RU CIDRs are checked directly in ruGuard via rubypass.ContainsAddr
	// instead of serializing 10,856 CIDR strings into JSON. Short-lived probe
	// bridges (WithProbe) dial in-process and omit the private loopback SOCKS5
	// inbound; normal bridges keep tagAshgate to preserve the private loopback
	// contract (Bridge.Addr/User/Pass and runtime.WireVLESS).
	raw, err := clientJSON(cc, false, includePrivateSOCKS)
	if err != nil {
		return nil, err
	}
	inst, err := loadAndStartWith(raw, newDesktopRUGuard(cc), newRUObserver(cc))
	clear(raw)
	if err != nil {
		return nil, err
	}
	bctx, bcancel := context.WithCancel(context.Background())
	b := &Bridge{
		routing: cc.Routing, server: net.JoinHostPort(cc.Server, fmt.Sprint(cc.ServerPort)),
		inst: inst, tr: newRunTracker(), ctx: bctx, cancel: bcancel, stop: make(chan struct{}),
		isXHTTP: cc.Params.Network == "xhttp",
		isProbe: isProbeContext(ctx),
	}
	if includePrivateSOCKS {
		b.Addr = fmt.Sprintf("127.0.0.1:%d", cc.Port)
		b.User, b.Pass = cc.User, cc.Pass
	} else {
		b.Addr = fmt.Sprintf("inproc:%d", nextBridgeID.Add(1))
	}
	if cc.Published.Port != 0 {
		b.Published = fmt.Sprintf("127.0.0.1:%d", cc.Published.Port)
		b.PubUser, b.PubPass = cc.Published.User, cc.Published.Pass
		if cc.Published.Port < 65535 {
			b.HTTP = fmt.Sprintf("127.0.0.1:%d", cc.Published.Port+1)
		}
	}
	register(b)
	go func() {
		defer logging.Recover(ctx, "vless.bridge_watch")
		select {
		case <-ctx.Done():
			b.Close()
		case <-b.stop:
		}
	}()
	addrs := []string{b.Published, b.HTTP}
	if includePrivateSOCKS {
		addrs = append([]string{b.Addr}, addrs...)
	}
	for _, addr := range addrs {
		if addr == "" {
			continue
		}
		if err := waitPort(ctx, addr, 2*time.Second); err != nil {
			b.Close()
			return nil, fmt.Errorf("VLESS: локальный порт %s не открылся: %w", addr, err)
		}
	}
	return b, nil
}

// Inbound tags and outbound tags.
const (
	tagAshgate       = "ashgate"
	tagPublished     = "published"
	tagPublishedHTTP = "published-http"
	tagProxy         = "proxy"
	tagDirect        = "direct"
	tagDNS           = "dns-out"
)

// ClientConfig describes one bridge's Xray document.
type ClientConfig struct {
	Server     string
	ServerPort int
	Params     Params
	// Port, User and Pass are the private SOCKS5 inbound for Ashgate.
	Port       int
	User, Pass string
	// Published is the optional SOCKS5 (Port) and HTTP (Port+1) pair for
	// other programs. It always has User and Pass here.
	Published Inbound
	Routing   Routing
	// ProxyName identifies the proxy in RUTrafficEvent.Proxy (optional).
	ProxyName string
}

// ClientJSON is the Xray client document for one bridge.
func ClientJSON(c ClientConfig) ([]byte, error) {
	return clientJSON(c, true, true)
}

func clientJSON(c ClientConfig, includeRUCIDRs, includePrivateSOCKS bool) ([]byte, error) {
	p := c.Params
	if err := p.Normalize(); err != nil {
		return nil, err
	}
	if (includePrivateSOCKS && c.User == "") || (c.Published.Port != 0 && c.Published.User == "") {
		return nil, errors.New("VLESS: локальный прокси без логина")
	}
	proxy, err := outbound(c.Server, c.ServerPort, p)
	if err != nil {
		return nil, err
	}
	sniff := map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}
	var inbounds []any
	if includePrivateSOCKS {
		private := map[string]any{
			"tag":      tagAshgate,
			"listen":   "127.0.0.1",
			"port":     c.Port,
			"protocol": "socks",
			"settings": socksSettings(c.User, c.Pass),
		}
		if len(c.Routing.Direct) > 0 || c.Routing.RUProtection || c.Routing.OnRUTraffic != nil {
			// Route by the name the program asked for (TLS SNI, HTTP Host,
			// QUIC); the connection still goes to the IP it chose.
			private["sniffing"] = sniff
		}
		inbounds = append(inbounds, private)
	}
	if pub := c.Published; pub.Port != 0 {
		pubSniff := (c.Routing.ProtectPublished && (len(c.Routing.Direct) > 0 || c.Routing.RUProtection)) || c.Routing.OnRUTraffic != nil
		pubSOCKS := map[string]any{
			"tag": tagPublished, "listen": "127.0.0.1", "port": pub.Port,
			"protocol": "socks", "settings": socksSettings(pub.User, pub.Pass),
		}
		if pubSniff {
			pubSOCKS["sniffing"] = sniff
		}
		inbounds = append(inbounds, pubSOCKS)
		if pub.Port < 65535 {
			pubHTTP := map[string]any{
				"tag": tagPublishedHTTP, "listen": "127.0.0.1", "port": pub.Port + 1,
				"protocol": "http", "settings": httpSettings(pub.User, pub.Pass),
			}
			if pubSniff {
				pubHTTP["sniffing"] = sniff
			}
			inbounds = append(inbounds, pubHTTP)
		}
	}
	outbounds := []any{proxy}
	var rules []any
	targetInbounds := []string{tagAshgate}
	if c.Routing.ProtectPublished && c.Published.Port != 0 {
		targetInbounds = append(targetInbounds, tagPublished)
		if c.Published.Port < 65535 {
			targetInbounds = append(targetInbounds, tagPublishedHTTP)
		}
	}
	doc := map[string]any{
		"log":      map[string]any{"loglevel": "info"},
		"inbounds": inbounds,
		// Xray closes a connection idle for 300 s by default, which drops
		// quiet SSH and IMAP sessions: 30 minutes. After one side finishes,
		// Xray's default gives the other side 1 s of silence, which cuts a
		// slow answer to a half-closed request: 2 s and 5 s, as V2Ray had.
		//
		// bufferSize is left at Xray's 512 KiB default on purpose. Shrinking
		// it to 128 KiB measured a 7-9% load-throughput drop in CI, and 256
		// KiB did not recover it: the per-pipe buffer is what keeps a
		// pipelined download from stalling, so throughput wins over the few
		// MiB it pins. The memory savings we keep are elsewhere (the
		// WinDivert recycle cap and the soft GC limit).
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{
			"connIdle": 1800, "uplinkOnly": 2, "downlinkOnly": 5,
		}}},
	}
	if len(c.Routing.DNS) > 0 {
		dnsOut := map[string]any{"tag": tagDNS, "protocol": "dns"}
		if host, port, err := net.SplitHostPort(c.Routing.Raw); err == nil && net.ParseIP(host) != nil {
			// A and AAAA go to Xray's DNS below. Other types (HTTPS, SRV,
			// TXT, MX) go as they are to Raw, over TCP through the tunnel:
			// to the original server they would reach the provider, and
			// refused they break SRV and TXT lookups of every program
			// once Windows' own DNS goes this way.
			portNum, _ := net.LookupPort("tcp", port)
			dnsRules := []any{
				map[string]any{"action": "hijack", "qType": "1,28"},
			}
			if len(c.Routing.ExcludeDomains) > 0 {
				dnsRules = append(dnsRules, map[string]any{"action": "direct", "domain": domainRules(c.Routing.ExcludeDomains)})
			}
			if !c.Routing.TunnelDNS && len(c.Routing.Direct) > 0 {
				dnsRules = append(dnsRules, map[string]any{"action": "return", "domain": domainRules(c.Routing.Direct)})
			}
			dnsRules = append(dnsRules, map[string]any{"action": "direct"})
			dnsOut["settings"] = map[string]any{
				"rewriteNetwork": "tcp", "rewriteAddress": host, "rewritePort": portNum,
				"rules": dnsRules,
			}
			dnsOut["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": tagProxy}}
		} else {
			// Other query types would otherwise go to the original server
			// outside Xray's DNS.
			dnsOut["settings"] = map[string]any{"nonIPQuery": "reject"}
		}
		outbounds = append(outbounds, dnsOut)
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{tagAshgate}, "port": "53", "outboundTag": tagDNS})
		servers := []any{}
		if len(c.Routing.ExcludeDomains) > 0 {
			servers = append(servers, map[string]any{
				"address":      c.Routing.DNS[0],
				"domains":      domainRules(c.Routing.ExcludeDomains),
				"skipFallback": true,
				"finalQuery":   true,
			})
		}
		if !c.Routing.TunnelDNS && len(c.Routing.Direct) > 0 {
			servers = append(servers, map[string]any{
				"address":      "localhost",
				"domains":      domainRules(c.Routing.Direct),
				"skipFallback": true,
				"finalQuery":   true,
			})
		}
		for _, s := range c.Routing.DNS {
			servers = append(servers, s)
		}
		doc["dns"] = map[string]any{"servers": servers, "queryStrategy": "UseIP"}
	}
	if len(c.Routing.ExcludeDomains) > 0 {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": targetInbounds, "domain": domainRules(c.Routing.ExcludeDomains), "outboundTag": tagProxy})
	}
	if len(c.Routing.ExcludeIPs) > 0 {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": targetInbounds, "ip": c.Routing.ExcludeIPs, "outboundTag": tagProxy})
	}
	if len(c.Routing.Direct) > 0 {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": targetInbounds, "domain": domainRules(c.Routing.Direct), "outboundTag": tagDirect})
	}
	if includeRUCIDRs && c.Routing.RUProtection {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": targetInbounds, "ip": ruCIDRs(), "outboundTag": tagDirect})
	}
	if len(c.Routing.Direct) > 0 || c.Routing.RUProtection {
		outbounds = append(outbounds, map[string]any{"tag": tagDirect, "protocol": "freedom"})
	}
	doc["outbounds"] = outbounds
	if len(rules) > 0 {
		doc["routing"] = map[string]any{"domainStrategy": "AsIs", "rules": rules}
	}
	return json.Marshal(doc)
}

// Outbound is Xray's VLESS outbound for one server, tagged "proxy". The
// desktop bridge and the Android core build their documents around it.
func Outbound(server string, port int, p Params) (map[string]any, error) {
	if err := p.Normalize(); err != nil {
		return nil, err
	}
	return outbound(server, port, p)
}

func outbound(server string, port int, p Params) (map[string]any, error) {
	vuser := map[string]any{
		"id":         p.UUID,
		"encryption": "none",
	}
	if flow := p.DialFlow(); flow != "" {
		vuser["flow"] = flow
	}
	network := p.Network
	if network == "tcp" {
		// Xray calls TCP "raw" since v24.9.30; config.json keeps "tcp".
		network = "raw"
	}
	stream := map[string]any{
		"network":  network,
		"security": p.Security,
	}
	switch p.Security {
	case "reality":
		stream["realitySettings"] = map[string]any{
			"serverName":  p.SNI,
			"fingerprint": p.Fingerprint,
			"publicKey":   p.PublicKey,
			"shortId":     p.ShortID,
			"spiderX":     p.SpiderX,
		}
	case "tls":
		tls := map[string]any{
			"serverName":  p.SNI,
			"fingerprint": p.Fingerprint,
		}
		switch {
		case p.PinnedSHA256 != "":
			tls["pinnedPeerCertSha256"] = p.PinnedSHA256
		case p.AllowInsecure:
			// Xray 26 refuses to start with allowInsecure.
			return nil, errors.New("VLESS: Xray больше не поддерживает allowInsecure (insecure=1). Добавьте в ссылку отпечаток сертификата сервера (pcs) или поставьте на сервер действительный сертификат")
		}
		if p.ALPN != "" {
			tls["alpn"] = splitComma(p.ALPN)
		}
		stream["tlsSettings"] = tls
	}
	switch p.Network {
	case "xhttp":
		xs := map[string]any{}
		if p.Path != "" {
			xs["path"] = p.Path
		}
		if p.Host != "" {
			xs["host"] = p.Host
		}
		if p.Mode != "" {
			xs["mode"] = p.Mode
		}
		extra, err := effectiveXHTTPExtra(server, port, p)
		if err != nil {
			return nil, err
		}
		xs["extra"] = extra
		stream["xhttpSettings"] = xs
	case "ws":
		ws := map[string]any{}
		if p.Path != "" {
			ws["path"] = p.Path
		}
		if p.Host != "" {
			ws["host"] = p.Host
		}
		stream["wsSettings"] = ws
	case "grpc":
		gs := map[string]any{"serviceName": p.ServiceName}
		if p.Authority != "" {
			gs["authority"] = p.Authority
		}
		if p.Mode == "multi" {
			gs["multiMode"] = true
		}
		stream["grpcSettings"] = gs
	case "httpupgrade":
		hs := map[string]any{}
		if p.Path != "" {
			hs["path"] = p.Path
		}
		if p.Host != "" {
			hs["host"] = p.Host
		}
		stream["httpupgradeSettings"] = hs
	default:
		if p.HeaderType != "" && !strings.EqualFold(p.HeaderType, "none") {
			stream["rawSettings"] = map[string]any{
				"header": map[string]any{"type": p.HeaderType},
			}
		}
	}
	return map[string]any{
		"tag":      tagProxy,
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []any{map[string]any{
				"address": server,
				"port":    port,
				"users":   []any{vuser},
			}},
		},
		"streamSettings": stream,
	}, nil
}

var (
	ruCIDRsOnce sync.Once
	ruCIDRsList []string
)

func ruCIDRs() []string {
	ruCIDRsOnce.Do(func() {
		ruCIDRsList = rubypass.AllCIDRs()
	})
	return ruCIDRsList
}

// domainRules turns plain domains into Xray rules that also match
// subdomains: "gosuslugi.ru" covers "www.gosuslugi.ru".
func domainRules(domains []string) []string {
	const prefix = "domain:"
	out := make([]string, 0, len(domains))
	size := 0
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d != "" {
			out = append(out, d)
			size += len(prefix) + len(d)
		}
	}
	var rules strings.Builder
	rules.Grow(size)
	for i, d := range out {
		start := rules.Len()
		rules.WriteString(prefix)
		rules.WriteString(d)
		out[i] = rules.String()[start:]
	}
	return out
}

// socksSettings always asks for a login and never offers UDP ASSOCIATE:
// its UDP relay would take datagrams from any local program. Ashgate sends
// its own UDP through DialUDP instead.
func socksSettings(user, pass string) map[string]any {
	return map[string]any{
		"auth":     "password",
		"udp":      false,
		"accounts": []any{map[string]string{"user": user, "pass": pass}},
	}
}

func httpSettings(user, pass string) map[string]any {
	return map[string]any{
		"accounts": []any{map[string]string{"user": user, "pass": pass}},
	}
}

// randomToken is n random bytes in hex.
func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func portFree(port int, udp bool) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	_ = ln.Close()
	if !udp {
		return nil
	}
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	_ = pc.Close()
	return nil
}

// PortOwner, when set by the Windows host, names the process bound to a local port.
var PortOwner func(port int) (name string, pid uint32, ok bool)

func portBusy(port int) error {
	if PortOwner != nil {
		name, pid, ok := PortOwner(port)
		if ok && name != "" {
			return fmt.Errorf("VLESS: порт %d занят процессом %s (PID %d). Выберите другой локальный SOCKS5-порт", port, name, pid)
		}
		if ok && pid != 0 {
			return fmt.Errorf("VLESS: порт %d занят процессом PID %d. Выберите другой локальный SOCKS5-порт", port, pid)
		}
	}
	return fmt.Errorf("VLESS: порт %d занят. Выберите другой локальный SOCKS5-порт", port)
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func waitPort(ctx context.Context, addr string, d time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := time.Now().Add(d)
	var last error
	dialer := &net.Dialer{Timeout: 200 * time.Millisecond}
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		c, err := dialer.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = c.Close()
			return nil
		}
		last = err
		if err := ctx.Err(); err != nil {
			return err
		}
		t := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	if last == nil {
		last = errors.New("VLESS: локальный мост не открыл порт")
	}
	return last
}

func bindConflict(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "bind") || strings.Contains(low, "address already in use") || strings.Contains(low, "only one usage")
}

func humanizeStart(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "Не удалось разобрать ссылку VLESS") || strings.HasPrefix(msg, "VLESS:") || strings.HasPrefix(msg, "REALITY:") {
		return err
	}
	low := strings.ToLower(msg)
	const unknownFP = `unknown "fingerprint": `
	switch {
	case strings.Contains(msg, unknownFP):
		fp := strings.TrimSpace(msg[strings.Index(msg, unknownFP)+len(unknownFP):])
		return fmt.Errorf("VLESS: Xray не знает отпечаток браузера fp=%s. Подойдут chrome, firefox, safari, edge, ios, android или random", fp)
	case strings.Contains(low, "reality") && (strings.Contains(low, "public") || strings.Contains(low, "key") || strings.Contains(low, "short")):
		return errors.New("REALITY: рукопожатие не удалось. Проверьте публичный ключ, short id и SNI")
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline"):
		return errors.New("VLESS: нет ответа от сервера (таймаут)")
	default:
		return fmt.Errorf("VLESS: не удалось запустить локальный мост: %s", msg)
	}
}

// maskSecrets hides the UUID, public key and short id if an Xray error
// quotes them. A short id under 4 characters could match ordinary words
// and is left alone.
func maskSecrets(err error, p Params) error {
	msg := err.Error()
	out := msg
	for _, v := range []string{p.UUID, strings.ReplaceAll(p.UUID, "-", ""), p.PublicKey, p.ShortID} {
		if len(v) >= 4 {
			out = strings.ReplaceAll(out, v, "***")
		}
	}
	if out == msg {
		return err
	}
	return errors.New(out)
}

func splitComma(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
