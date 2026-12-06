package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/dialer"
	"ashgate/internal/packet"
	"ashgate/internal/process"
	"ashgate/internal/rules"
	"ashgate/internal/vless"
)

func dnsQuery(id uint16, name string, qtype uint16) []byte {
	b := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0, byte(qtype>>8), byte(qtype), 0, 1)
}

var svchost = fixedRes{p: rules.Process{PID: 900, Name: "svchost.exe"}, ok: true}

func udpDNS(t *testing.T, src, dst packet.Addr, name string) []byte {
	t.Helper()
	pkt, err := packet.BuildUDP(src, dst, dnsQuery(7, name, 1))
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func TestBypassNames(t *testing.T) {
	// The starter list: the zones, vk.com and gosuslugi.ru among others.
	s := newNameSet(config.Default().BypassDomains())
	for name, want := range map[string]bool{
		"gosuslugi.ru":             true,
		"WWW.Gosuslugi.RU.":        true,
		"lenta.ru":                 true,
		"xn--c1aapkosapc.xn--p1ai": true, // госуслуги.рф
		"kremlin.su":               true,
		"m.vk.com":                 true,
		"vk.com.evil.org":          false,
		"ru.com":                   false,
		"evil-ru.com":              false,
		"example.com":              false,
		"wpad":                     true, // dotless, as Xray treats it
		"router.lan":               true,
		"printer.local":            true,
		"x.test":                   true,
		"1.1.168.192.in-addr.arpa": true,
		"5.0.20.172.in-addr.arpa":  true,
		"5.0.3.172.in-addr.arpa":   false,
		"8.8.8.8.in-addr.arpa":     false,
		"4.3.2.10.in-addr.arpa":    true,
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa": true,
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa": false,
		"": false,
	} {
		if got := s.bypass(name); got != want {
			t.Errorf("bypass(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestQuestionAndServfail(t *testing.T) {
	q := dnsQuery(0xbeef, "secret.example.com", 28)
	name, qtype, end, ok := question(q)
	if !ok || name != "secret.example.com" || qtype != 28 || end != len(q) {
		t.Fatalf("question = %q %d %d %v", name, qtype, end, ok)
	}
	resp := servfail(q)
	if binary.BigEndian.Uint16(resp) != 0xbeef || resp[2]&0x80 == 0 || resp[2]&0x01 == 0 || resp[3]&0x0f != 2 {
		t.Fatalf("servfail header %x", resp[:12])
	}
	if binary.BigEndian.Uint16(resp[4:]) != 1 || binary.BigEndian.Uint16(resp[6:]) != 0 {
		t.Fatalf("servfail counts %x", resp[:12])
	}
	if _, _, _, ok := question(resp); ok {
		t.Fatal("a response is not a query")
	}
	if _, _, _, ok := question([]byte{1, 2, 3}); ok {
		t.Fatal("short message parsed")
	}
}

// The Windows DNS client resolves for every program. Its lookups go
// through the tunnel, except bypass names, which keep the provider's DNS.
func TestSystemDNSSplitsByName(t *testing.T) {
	e, _ := newEngine(t, testConfig(), svchost, &fakeDial{}, &memInj{})
	src, router := packet.V4(10, 0, 0, 2, 50001), packet.V4(192, 168, 1, 1, 53)
	if r := e.HandlePacket(udpDNS(t, src, router, "www.gosuslugi.ru"), Meta{}, true); r.Action != ActionPass {
		t.Fatalf("bypass name went %v, want the provider's DNS", r.Action)
	}
	if r := e.HandlePacket(udpDNS(t, src, router, "news.lenta.ru"), Meta{}, true); r.Action != ActionPass {
		t.Fatalf(".ru name went %v", r.Action)
	}
	r := e.HandlePacket(udpDNS(t, src, router, "secret.example.com"), Meta{}, true)
	if r.Action != ActionUDP || r.UDP == nil {
		t.Fatalf("other name went %v, want the tunnel", r.Action)
	}
	if r.UDP.ProxyName != "socks" || r.UDP.RelayDst.String() != "1.1.1.1:53" || r.UDP.OrigDst != router {
		t.Fatalf("via %s to %s (orig %s)", r.UDP.ProxyName, r.UDP.RelayDst, r.UDP.OrigDst)
	}
	// The same socket asking for a bypass name next still goes direct, and
	// a tunnel name after that still goes through the tunnel.
	if r := e.HandlePacket(udpDNS(t, src, router, "vk.com"), Meta{}, true); r.Action != ActionPass {
		t.Fatalf("bypass name on a tunnelled socket went %v", r.Action)
	}
	if r := e.HandlePacket(udpDNS(t, src, router, "other.example.com"), Meta{}, true); r.Action != ActionUDP {
		t.Fatalf("tunnel name on the same socket went %v", r.Action)
	}
	// Not a DNS message: it cannot be checked, so it is not sent direct.
	junk, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, 50002), router, []byte{1, 2, 3})
	if r := e.HandlePacket(junk, Meta{}, true); r.Action != ActionUDP {
		t.Fatalf("unparsable query went %v", r.Action)
	}
}

// A DNS packet whose program is unknown after the hold may be a routed
// program's: it gets the same treatment as the Windows DNS client.
func TestUnknownOwnerDNSNeverGoesDirect(t *testing.T) {
	e, _ := newEngine(t, testConfig(), fixedRes{}, &fakeDial{}, &memInj{})
	pkt := udpDNS(t, packet.V4(10, 0, 0, 3, 50010), packet.V4(77, 88, 8, 8, 53), "leak.example.com")
	if r := e.HandlePacket(append([]byte(nil), pkt...), Meta{}, false); r.Action != ActionUnknown {
		t.Fatalf("first try went %v, want a hold", r.Action)
	}
	if r := e.HandlePacket(pkt, Meta{}, true); r.Action != ActionUDP {
		t.Fatalf("unknown owner's DNS went %v, want the tunnel", r.Action)
	}
	ok := udpDNS(t, packet.V4(10, 0, 0, 3, 50011), packet.V4(77, 88, 8, 8, 53), "sber.ru")
	if r := e.HandlePacket(ok, Meta{}, true); r.Action != ActionPass {
		t.Fatalf("unknown owner's bypass name went %v", r.Action)
	}
	syn, _ := packet.BuildTCP(packet.V4(10, 0, 0, 3, 50012), packet.V4(77, 88, 8, 8, 53), 0x02)
	if r := e.HandlePacket(syn, Meta{}, true); r.Action != ActionModified {
		t.Fatalf("unknown owner's DNS over TCP went %v, want the relay", r.Action)
	}
}

func TestSystemDNSLeftAloneWhenOffOrNothingRouted(t *testing.T) {
	off := testConfig()
	off.DNS.SystemResolver = "direct"
	none := testConfig()
	none.Rules = []config.Rule{{Process: "direct.exe", Action: "direct"}}
	for name, cfg := range map[string]*config.Config{"off": off, "no proxy rules": none} {
		e, _ := newEngine(t, cfg, svchost, &fakeDial{}, nil)
		pkt := udpDNS(t, packet.V4(10, 0, 0, 2, 50020), packet.V4(192, 168, 1, 1, 53), "secret.example.com")
		if r := e.HandlePacket(pkt, Meta{}, true); r.Action != ActionPass {
			t.Errorf("%s: svchost DNS went %v, want direct", name, r.Action)
		}
	}
}

// A router that hands out its fe80:: address (or 169.254.x.x) as the DNS
// server is still the provider's resolver.
func TestLinkLocalDNSIsProxied(t *testing.T) {
	e, _ := newEngine(t, testConfig(), fixedRes{p: rules.Process{PID: 1, Name: "curl.exe"}, ok: true}, &fakeDial{}, nil)
	v6, err := packet.BuildUDP(packet.V6(net.ParseIP("fe80::2"), 50030), packet.V6(net.ParseIP("fe80::1"), 53), dnsQuery(1, "a.example.com", 1))
	if err != nil {
		t.Fatal(err)
	}
	if r := e.HandlePacket(v6, Meta{}, true); r.Action != ActionUDP {
		t.Fatalf("DNS to fe80::1 went %v", r.Action)
	}
	v4 := udpDNS(t, packet.V4(169, 254, 0, 2, 50031), packet.V4(169, 254, 0, 1, 53), "a.example.com")
	if r := e.HandlePacket(v4, Meta{}, true); r.Action != ActionUDP {
		t.Fatalf("DNS to 169.254.0.1 went %v", r.Action)
	}
	// Other link-local traffic still bypasses.
	other, _ := packet.BuildUDP(packet.V4(169, 254, 0, 2, 50032), packet.V4(169, 254, 0, 1, 5000), []byte{1})
	if r := e.HandlePacket(other, Meta{}, true); r.Action != ActionPass {
		t.Fatalf("link-local non-DNS went %v", r.Action)
	}
}

// mutRes answers with whatever process the test sets.
type mutRes struct {
	mu sync.Mutex
	p  rules.Process
}

func (m *mutRes) Lookup(uint8, packet.Addr) (rules.Process, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.p, m.p.PID != 0
}

// A direct decision for port 53 is not remembered: the next program on the
// same port may be a routed one.
func TestDirectDNSIsNotCached(t *testing.T) {
	res := &mutRes{p: rules.Process{PID: 2, Name: "direct.exe"}}
	e, _ := newEngine(t, testConfig(), res, &fakeDial{}, nil)
	src, dst := packet.V4(10, 0, 0, 4, 50040), packet.V4(192, 168, 1, 1, 53)
	if r := e.HandlePacket(udpDNS(t, src, dst, "a.example.com"), Meta{}, true); r.Action != ActionPass {
		t.Fatalf("direct app's DNS went %v", r.Action)
	}
	res.mu.Lock()
	res.p = rules.Process{PID: 3, Name: "curl.exe"}
	res.mu.Unlock()
	if r := e.HandlePacket(udpDNS(t, src, dst, "b.example.com"), Meta{}, true); r.Action != ActionUDP {
		t.Fatalf("routed app on the same port went %v", r.Action)
	}
}

// staleRes knows only a closed socket of a program without a rule on the
// port; a new DNS socket of someone else has it now.
type staleRes struct{}

func (staleRes) Lookup(uint8, packet.Addr) (rules.Process, bool) {
	return rules.Process{PID: 2, Name: "direct.exe"}, true
}

func (staleRes) LookupLive(uint8, packet.Addr) (rules.Process, bool) {
	return rules.Process{}, false
}

// Owner answers like process.Resolver for a socket that just closed: the
// last packets and a datagram keep it, a new flow does not.
func (staleRes) Owner(_ uint8, _ packet.Addr, start process.Start, _ bool) (rules.Process, bool) {
	if start == process.NewFlow {
		return rules.Process{}, false
	}
	return rules.Process{PID: 2, Name: "direct.exe"}, true
}

func TestDNSIgnoresClosedSocketOwner(t *testing.T) {
	e, _ := newEngine(t, testConfig(), staleRes{}, &fakeDial{}, nil)
	pkt := udpDNS(t, packet.V4(10, 0, 0, 6, 50090), packet.V4(192, 168, 1, 1, 53), "a.example.com")
	if r := e.HandlePacket(append([]byte(nil), pkt...), Meta{}, false); r.Action != ActionUnknown {
		t.Fatalf("first try went %v, want a hold for the new socket's event", r.Action)
	}
	if r := e.HandlePacket(pkt, Meta{}, true); r.Action != ActionUDP {
		t.Fatalf("query on a reused port went %v, want the tunnel", r.Action)
	}
	// A TCP SYN ignores the closed socket. With a proxy rule the unknown
	// owner's packet is dropped, not sent direct.
	syn, _ := packet.BuildTCP(packet.V4(10, 0, 0, 6, 50092), packet.V4(198, 51, 100, 1, 443), 0x02)
	if r := e.HandlePacket(syn, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("SYN on a reused port went %v", r.Action)
	}
	// The last packets of a connection keep the closed socket's owner.
	ack, _ := packet.BuildTCP(packet.V4(10, 0, 0, 6, 50093), packet.V4(198, 51, 100, 1, 443), 0x11)
	if r := e.HandlePacket(ack, Meta{}, true); r.Action != ActionPass {
		t.Fatalf("FIN of direct.exe went %v", r.Action)
	}
	// So does a UDP datagram that is not DNS: a program that sends once and
	// closes (syslog, NTP) must not lose its packet.
	other, _ := packet.BuildUDP(packet.V4(10, 0, 0, 6, 50091), packet.V4(198, 51, 100, 1, 5000), []byte{1})
	if r := e.HandlePacket(other, Meta{}, true); r.Action != ActionPass {
		t.Fatalf("datagram of a program that closed went %v", r.Action)
	}
}

// With the real resolver: a program without a rule sends one datagram and
// closes at once; DNS and a SYN from the same closed socket are still
// treated as from an unknown owner.
func TestSendThenCloseDatagramIsNotDropped(t *testing.T) {
	r := process.New()
	r.SetImage(func(pid uint32) rules.Process { return rules.Process{PID: pid, Name: "syslogd.exe"} })
	e, _ := newEngine(t, testConfig(), r, &fakeDial{}, nil)
	src := packet.V4(10, 0, 0, 6, 50200)
	r.Observe(packet.ProtoUDP, src, 9, false)
	r.Observe(packet.ProtoUDP, src, 9, true)
	udp, _ := packet.BuildUDP(src, packet.V4(198, 51, 100, 1, 514), []byte("log"))
	if res := e.HandlePacket(udp, Meta{}, true); res.Action != ActionPass {
		t.Fatalf("send-then-close datagram went %v", res.Action)
	}
	dns := udpDNS(t, src, packet.V4(192, 168, 1, 1, 53), "a.example.com")
	if res := e.HandlePacket(dns, Meta{}, true); res.Action == ActionPass {
		t.Fatalf("DNS from a closed socket went %v, want the strict path", res.Action)
	}
	syn, _ := packet.BuildTCP(src, packet.V4(198, 51, 100, 1, 443), 0x02)
	r.Observe(packet.ProtoTCP, src, 9, false)
	r.Observe(packet.ProtoTCP, src, 9, true)
	if res := e.HandlePacket(syn, Meta{}, true); res.Action != ActionDrop {
		t.Fatalf("SYN from a closed socket went %v", res.Action)
	}
}

// A DNS flow is one query and its answer: it goes sooner than other UDP.
func TestIdleDNSFlowsRetireSooner(t *testing.T) {
	e, _ := newEngine(t, testConfig(), fixedRes{p: rules.Process{PID: 5, Name: "curl.exe"}, ok: true}, &fakeDial{}, nil)
	dns := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 5, 50100), packet.V4(1, 1, 1, 1, 53), "a.example.com"), Meta{}, true)
	other, _ := packet.BuildUDP(packet.V4(10, 0, 0, 5, 50101), packet.V4(198, 51, 100, 1, 5000), []byte{1})
	game := e.HandlePacket(other, Meta{}, true)
	if dns.Action != ActionUDP || game.Action != ActionUDP {
		t.Fatalf("flows not opened: %v %v", dns.Action, game.Action)
	}
	e.sweep(time.Now().Add(dnsIdle + time.Second))
	e.mu.Lock()
	_, dnsLeft := e.udp[dns.UDP.Key]
	_, gameLeft := e.udp[game.UDP.Key]
	e.mu.Unlock()
	if dnsLeft || !gameLeft {
		t.Fatalf("after %s idle: dns flow kept %v, other flow kept %v", dnsIdle+time.Second, dnsLeft, gameLeft)
	}
}

func TestSystemProxyChoice(t *testing.T) {
	proxies := map[string]config.Proxy{
		"socks": {Name: "socks", Type: "socks5"},
		"vps":   {Name: "vps", Type: "vless"},
		"web":   {Name: "web", Type: "http"},
	}
	cfg := &config.Config{Rules: []config.Rule{
		{Process: "a.exe", Action: "proxy", Proxy: "socks"},
		{Process: "b.exe", Action: "proxy", Proxy: "vps"},
	}}
	if p, ok := systemProxy(cfg, proxies); !ok || p.Name != "vps" {
		t.Fatalf("auto = %q %v, want the VLESS proxy", p.Name, ok)
	}
	cfg.DNS.SystemResolverProxy = "web"
	if p, _ := systemProxy(cfg, proxies); p.Name != "web" {
		t.Fatalf("explicit = %q", p.Name)
	}
	cfg.DNS.SystemResolver = "direct"
	if _, ok := systemProxy(cfg, proxies); ok {
		t.Fatal("off still picked a proxy")
	}
	off := false
	cfg = &config.Config{Rules: []config.Rule{
		{Process: "a.exe", Action: "proxy", Proxy: "vps", Enabled: &off},
		{Process: "b.exe", Action: "proxy", Proxy: "socks"},
	}}
	if p, _ := systemProxy(cfg, proxies); p.Name != "socks" {
		t.Fatalf("a disabled rule was chosen: %q", p.Name)
	}
}

// tcpDNS answers DNS over TCP by echoing the query as a response.
func tcpDNS(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(hdr[:]))
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				msg[2] |= 0x80
				_, _ = c.Write(append(hdr[:], msg...))
			}()
		}
	}()
	return ln.Addr().String()
}

func waitInjected(inj *memInj, n int) {
	for wait := time.Now().Add(3 * time.Second); inj.count() < n && time.Now().Before(wait); {
		time.Sleep(10 * time.Millisecond)
	}
}

// System DNS through SOCKS5 goes as DNS over TCP to the configured server:
// it must not depend on UDP ASSOCIATE.
func TestSystemDNSOverTCPThroughSOCKS(t *testing.T) {
	fd := &fakeDial{target: tcpDNS(t)}
	inj := &memInj{}
	e, _ := newEngine(t, testConfig(), svchost, fd, inj)
	router := packet.V4(192, 168, 1, 1, 53)
	r := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 50050), router, "secret.example.com"), Meta{}, true)
	if r.Action != ActionUDP {
		t.Fatal(r.Action)
	}
	if err := e.ForwardUDP(context.Background(), *r.UDP); err != nil {
		t.Fatal(err)
	}
	waitInjected(inj, 1)
	if inj.count() != 1 {
		t.Fatalf("injected %d", inj.count())
	}
	if len(fd.got) != 1 || fd.got[0] != "1.1.1.1:53" {
		t.Fatalf("dialed %v, want 1.1.1.1:53 through the proxy", fd.got)
	}
	var h packet.Header
	raw := inj.packet(0)
	if err := packet.Parse(raw, &h); err != nil {
		t.Fatal(err)
	}
	if h.Src != router || raw[h.PayloadOff+2]&0x80 == 0 {
		t.Fatalf("reply from %s, payload %x", h.Src, raw[h.PayloadOff:])
	}
}

func rcodeOf(t *testing.T, raw []byte) byte {
	t.Helper()
	var h packet.Header
	if err := packet.Parse(raw, &h); err != nil {
		t.Fatal(err)
	}
	return raw[h.PayloadOff+3] & 0x0f
}

// When the proxy cannot carry a query, the program gets SERVFAIL at once
// and nothing goes direct.
func TestDNSFailureAnswersServfail(t *testing.T) {
	inj := &memInj{}
	e, _ := newEngine(t, testConfig(), svchost, &fakeDial{fail: errors.New("proxy down")}, inj)
	r := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 50060), packet.V4(192, 168, 1, 1, 53), "secret.example.com"), Meta{}, true)
	_ = e.ForwardUDP(context.Background(), *r.UDP)
	waitInjected(inj, 1)
	if inj.count() != 1 || rcodeOf(t, inj.packet(0)) != 2 {
		t.Fatalf("system DNS with the proxy down: %d replies", inj.count())
	}

	inj2 := &memInj{}
	e2, _ := newEngine(t, testConfig(), fixedRes{p: rules.Process{PID: 5, Name: "curl.exe"}, ok: true}, &failUDP{}, inj2)
	r = e2.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 5, 50061), packet.V4(1, 1, 1, 1, 53), "a.example.com"), Meta{}, true)
	_ = e2.ForwardUDP(context.Background(), *r.UDP)
	if inj2.count() != 1 || rcodeOf(t, inj2.packet(0)) != 2 {
		t.Fatalf("app DNS with UDP ASSOCIATE failing: %d replies", inj2.count())
	}
}

// DNS over TCP of a routed program goes to the configured server, not to
// the provider's resolver it asked.
func TestTCPDNSDialsConfiguredServer(t *testing.T) {
	e, _ := newEngine(t, testConfig(), fixedRes{p: rules.Process{PID: 5, Name: "curl.exe"}, ok: true}, &fakeDial{}, nil)
	src := packet.V4(10, 0, 0, 5, 50070)
	dst := packet.V4(192, 168, 1, 1, 53)
	syn, _ := packet.BuildTCP(src, dst, 0x02)
	if r := e.HandlePacket(syn, Meta{}, true); r.Action != ActionModified {
		t.Fatal(r.Action)
	}
	e.mu.Lock()
	flow := e.byClient[tcpKey{Src: src, Dst: dst}]
	e.mu.Unlock()
	if flow == nil || flow.dial.String() != "1.1.1.1:53" {
		t.Fatalf("flow %+v", flow)
	}
}

func TestSystemDNSOldConnectionDropped(t *testing.T) {
	e, _ := newEngine(t, testConfig(), svchost, &fakeDial{}, nil)
	ack, _ := packet.BuildTCP(packet.V4(10, 0, 0, 2, 50080), packet.V4(192, 168, 1, 1, 53), 0x10)
	if r := e.HandlePacket(ack, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("svchost's open DNS connection went %v", r.Action)
	}
}

func TestForwardDNSTCPCancelsWithContext(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	go func() {
		// Read the query and stay silent until closed.
		buf := make([]byte, 512)
		_, _ = far.Read(buf)
		<-time.After(5 * time.Second)
	}()

	pd := &pipeDial{next: make(chan net.Conn, 1)}
	pd.next <- near
	inj := &memInj{}
	e, logs := newEngine(t, testConfig(), svchost, pd, inj)
	flow := &udpFlow{
		app:   packet.V4(10, 0, 0, 2, 50090),
		orig:  packet.V4(192, 168, 1, 1, 53),
		relay: packet.V4(1, 1, 1, 1, 53),
		proxy: config.Proxy{Name: "socks", Type: "socks5"},
		proc:  svchost.p,
		sys:   true,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- e.forwardDNSTCP(ctx, flow, dnsQuery(1, "slow.example.com", 1))
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("forwardDNSTCP did not unblock on context cancellation")
	}
	if inj.count() != 0 {
		t.Fatalf("injected %d replies on cancelled shutdown, want 0", inj.count())
	}
	if len(logs.Snapshot()) != 0 {
		t.Fatalf("logged %v on cancelled shutdown, want 0 errors", logs.Snapshot())
	}
}

func TestExcludeNameSetDoesNotMatchLocalNames(t *testing.T) {
	ex := newExcludeNameSet([]string{"example.ru"})
	for name, want := range map[string]bool{
		"example.ru":       true,
		"sub.example.ru.":  true,
		"notexample.ru":    false,
		"ru":               false,
		"localhost":        false,
		"router.lan":       false,
		"1.0.168.192.in-addr.arpa": false,
		"":                 false,
	} {
		if got := ex.matches(name); got != want {
			t.Errorf("excludeNameSet.matches(%q) = %v, want %v", name, got, want)
		}
	}
}

type sysSwitchDial struct {
	mu     sync.Mutex
	target string
	fail   error
}

func (d *sysSwitchDial) set(target string, fail error) {
	d.mu.Lock()
	d.target = target
	d.fail = fail
	d.mu.Unlock()
}

func (d *sysSwitchDial) DialTCP(ctx context.Context, _ config.Proxy, _ string, _ uint16) (net.Conn, error) {
	d.mu.Lock()
	target, fail := d.target, d.fail
	d.mu.Unlock()
	if fail != nil {
		return nil, fail
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", target)
}

func (d *sysSwitchDial) DialUDP(context.Context, config.Proxy) (dialer.Session, error) {
	d.mu.Lock()
	fail := d.fail
	d.mu.Unlock()
	if fail != nil {
		return nil, fail
	}
	return nil, dialer.ErrUDPUnsupported
}

type sysUDPSession struct {
	in  chan []byte
	err error
}

func (s *sysUDPSession) Send(_ context.Context, _ *net.UDPAddr, payload []byte) error {
	if s.err != nil {
		return s.err
	}
	// Echo query back as a DNS response with identical ID and question.
	resp := append([]byte(nil), payload...)
	if len(resp) >= 12 {
		resp[2] |= 0x80
		resp[3] |= 0x80
	}
	s.in <- resp
	return nil
}

func (s *sysUDPSession) Recv(ctx context.Context) (*net.UDPAddr, []byte, error) {
	select {
	case msg, ok := <-s.in:
		if !ok {
			return nil, nil, io.EOF
		}
		return &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}, msg, nil
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

func (s *sysUDPSession) Close() error {
	defer func() { _ = recover() }()
	close(s.in)
	return nil
}

type vlessSysUDPDial struct {
	mu   sync.Mutex
	fail error
	sess *sysUDPSession
}

func (d *vlessSysUDPDial) DialTCP(context.Context, config.Proxy, string, uint16) (net.Conn, error) {
	return nil, errors.New("unused")
}

func (d *vlessSysUDPDial) DialUDP(_ context.Context, p config.Proxy) (dialer.Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p.Local == "" {
		return nil, vless.ErrBridgeNotRunning
	}
	if d.fail != nil {
		return nil, d.fail
	}
	s := &sysUDPSession{in: make(chan []byte, 4)}
	d.sess = s
	return s, nil
}

func TestSystemDNSHealthTransitionsAndRecovery(t *testing.T) {
	dnsAddr := tcpDNS(t)
	fd := &sysSwitchDial{fail: errors.New("dial refused")}
	inj := &memInj{}
	res := &mutRes{p: svchost.p}
	e, _ := newEngine(t, testConfig(), res, fd, inj)
	router := packet.V4(192, 168, 1, 1, 53)

	h := e.SystemDNSHealth()
	if !h.Enabled || h.Proxy != "socks" || h.Degraded || h.ConsecutiveFailures != 0 {
		t.Fatalf("initial health = %+v", h)
	}

	// Bypass domain goes direct and must not touch SystemDNSHealth.
	if r := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 51000), router, "www.gosuslugi.ru"), Meta{}, true); r.Action != ActionPass {
		t.Fatalf("bypass action = %v", r.Action)
	}
	if h := e.SystemDNSHealth(); h.ConsecutiveFailures != 0 || h.Degraded {
		t.Fatalf("bypass affected health: %+v", h)
	}

	// Non-system routed app DNS failure must not affect SystemDNSHealth.
	res.mu.Lock()
	res.p = rules.Process{PID: 5, Name: "curl.exe"}
	res.mu.Unlock()
	rApp := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 5, 51001), packet.V4(1, 1, 1, 1, 53), "app.example.com"), Meta{}, true)
	if rApp.Action != ActionUDP {
		t.Fatalf("app action = %v", rApp.Action)
	}
	_ = e.ForwardUDP(context.Background(), *rApp.UDP)
	if h := e.SystemDNSHealth(); h.ConsecutiveFailures != 0 || h.Degraded {
		t.Fatalf("app DNS failure affected SystemDNSHealth: %+v", h)
	}

	// 1st system DNS failure increments counter, not yet degraded.
	res.mu.Lock()
	res.p = svchost.p
	res.mu.Unlock()
	r1 := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 51002), router, "one.example.com"), Meta{}, true)
	if r1.Action != ActionUDP {
		t.Fatalf("r1 action = %v", r1.Action)
	}
	_ = e.ForwardUDP(context.Background(), *r1.UDP)
	waitInjected(inj, 2)
	if inj.count() < 2 || rcodeOf(t, inj.packet(1)) != 2 {
		t.Fatalf("expected fail-closed SERVFAIL on 1st failure, count=%d", inj.count())
	}
	h1 := e.SystemDNSHealth()
	if h1.ConsecutiveFailures != 1 || h1.Degraded || h1.LastError != "dial refused" || h1.LastFailureAt.IsZero() {
		t.Fatalf("after 1st failure = %+v", h1)
	}

	// 2nd consecutive failure marks Degraded = true.
	fd.set("", errors.New("upstream timeout"))
	r2 := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 51003), router, "two.example.com"), Meta{}, true)
	_ = e.ForwardUDP(context.Background(), *r2.UDP)
	waitInjected(inj, 3)
	if inj.count() < 3 || rcodeOf(t, inj.packet(2)) != 2 {
		t.Fatalf("expected fail-closed SERVFAIL on 2nd failure, count=%d", inj.count())
	}
	h2 := e.SystemDNSHealth()
	if h2.ConsecutiveFailures != 2 || !h2.Degraded || h2.LastError != "upstream timeout" || h2.LastFailureAt.IsZero() {
		t.Fatalf("after 2nd failure = %+v", h2)
	}

	// Recovery on success clears failures, LastError, and Degraded, and sets LastSuccessAt.
	fd.set(dnsAddr, nil)
	r3 := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 51004), router, "three.example.com"), Meta{}, true)
	_ = e.ForwardUDP(context.Background(), *r3.UDP)
	waitInjected(inj, 4)
	h3 := e.SystemDNSHealth()
	if h3.ConsecutiveFailures != 0 || h3.Degraded || h3.LastError != "" || h3.LastSuccessAt.IsZero() {
		t.Fatalf("after recovery = %+v", h3)
	}
}

func TestSystemDNSHealthImmediateDegradedWhenVLESSBridgeNotRunning(t *testing.T) {
	const vlessLink = "vless://b7e2c1a0-4f3a-4c2b-9a11-111111111111@203.0.113.10:443?encryption=none&type=tcp#a"
	cfg := &config.Config{
		Proxies: []config.Proxy{
			{Name: "vps", Type: "vless", Link: vlessLink},
		},
		Rules: []config.Rule{
			{Process: "curl.exe", Action: "proxy", Proxy: "vps"},
		},
		DNS: config.DNS{Mode: "proxy", Servers: []string{"1.1.1.1:53"}},
	}
	inj := &memInj{}
	vd := &vlessSysUDPDial{}
	e, _ := newEngine(t, cfg, svchost, vd, inj)
	router := packet.V4(192, 168, 1, 1, 53)

	r := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 51010), router, "bridge.example.com"), Meta{}, true)
	if r.Action != ActionUDP {
		t.Fatalf("action = %v", r.Action)
	}
	_ = e.ForwardUDP(context.Background(), *r.UDP)
	waitInjected(inj, 1)
	if inj.count() != 1 || rcodeOf(t, inj.packet(0)) != 2 {
		t.Fatalf("expected SERVFAIL when bridge not running, injected=%d", inj.count())
	}

	h := e.SystemDNSHealth()
	if !h.Enabled || h.Proxy != "vps" || !h.Degraded || h.ConsecutiveFailures != 1 {
		t.Fatalf("expected immediate degraded on bridge down, got %+v", h)
	}
	if !strings.Contains(h.LastError, vless.ErrBridgeNotRunning.Error()) {
		t.Fatalf("LastError = %q, want bridge not running", h.LastError)
	}

	// Updating VLESS Local via Apply resets degraded state, and answering via VLESS UDP marks success.
	cfg2 := &config.Config{
		Proxies: []config.Proxy{
			{Name: "vps", Type: "vless", Link: vlessLink, Local: "127.0.0.1:50000"},
		},
		Rules: []config.Rule{
			{Process: "curl.exe", Action: "proxy", Proxy: "vps"},
		},
		DNS: config.DNS{Mode: "proxy", Servers: []string{"1.1.1.1:53"}},
	}
	cfg2.ApplyDefaults()
	if err := e.Apply(cfg2); err != nil {
		t.Fatal(err)
	}
	if h := e.SystemDNSHealth(); h.Degraded || h.ConsecutiveFailures != 0 || h.LastError != "" {
		t.Fatalf("expected reset after Local update, got %+v", h)
	}

	// Simulate VLESS UDP failure then recovery via readUDP -> noteDNSAnswer.
	vd.mu.Lock()
	vd.fail = errors.New("vless udp unreachable")
	vd.mu.Unlock()
	rFail1 := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 51011), router, "u1.example.com"), Meta{}, true)
	_ = e.ForwardUDP(context.Background(), *rFail1.UDP)
	rFail2 := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 51012), router, "u2.example.com"), Meta{}, true)
	_ = e.ForwardUDP(context.Background(), *rFail2.UDP)
	if h := e.SystemDNSHealth(); !h.Degraded || h.ConsecutiveFailures != 2 {
		t.Fatalf("expected degraded after 2 VLESS UDP failures, got %+v", h)
	}

	vd.mu.Lock()
	vd.fail = nil
	vd.mu.Unlock()
	rOK := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 51013), router, "u3.example.com"), Meta{}, true)
	if err := e.ForwardUDP(context.Background(), *rOK.UDP); err != nil {
		t.Fatal(err)
	}
	waitInjected(inj, 4)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h := e.SystemDNSHealth(); !h.Degraded && h.ConsecutiveFailures == 0 && !h.LastSuccessAt.IsZero() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("VLESS UDP answer did not recover SystemDNSHealth: %+v", e.SystemDNSHealth())
}

func TestSystemDNSHealthResetsOnApplyAndSanitizesSecrets(t *testing.T) {
	cfg := testConfig()
	cfg.Proxies[0].Username = "user1"
	cfg.Proxies[0].Password = "super-secret-password"
	secretErr := errors.New("auth failed with super-secret-password on vless://11111111-1111-1111-1111-111111111111@203.0.113.55:443")
	fd := &sysSwitchDial{fail: secretErr}
	inj := &memInj{}
	e, _ := newEngine(t, cfg, svchost, fd, inj)
	router := packet.V4(192, 168, 1, 1, 53)

	for i := 0; i < 2; i++ {
		r := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, uint16(51020+i)), router, "sec.example.com"), Meta{}, true)
		_ = e.ForwardUDP(context.Background(), *r.UDP)
	}
	waitInjected(inj, 2)
	h := e.SystemDNSHealth()
	if !h.Degraded || h.ConsecutiveFailures != 2 {
		t.Fatalf("expected degraded=true, got %+v", h)
	}
	if strings.Contains(h.LastError, "super-secret-password") ||
		strings.Contains(h.LastError, "11111111-1111-1111-1111-111111111111") ||
		strings.Contains(h.LastError, "203.0.113.55") {
		t.Fatalf("LastError leaked secret/host: %q", h.LastError)
	}

	// Unrelated rule edit keeping the same sysProxy must preserve degraded state.
	cfgSame := testConfig()
	cfgSame.Proxies[0].Username = "user1"
	cfgSame.Proxies[0].Password = "super-secret-password"
	cfgSame.Rules = append(cfgSame.Rules, config.Rule{Process: "notepad.exe", Action: "direct"})
	cfgSame.ApplyDefaults()
	if err := e.Apply(cfgSame); err != nil {
		t.Fatal(err)
	}
	if h := e.SystemDNSHealth(); !h.Degraded || h.ConsecutiveFailures != 2 {
		t.Fatalf("unrelated Apply should preserve health, got %+v", h)
	}

	// Changing sysProxy resets counters and updates Proxy.
	cfgSwap := testConfig()
	cfgSwap.Proxies = append(cfgSwap.Proxies, config.Proxy{Name: "socks2", Type: "socks5", Address: "127.0.0.1:1081"})
	cfgSwap.DNS.SystemResolverProxy = "socks2"
	cfgSwap.ApplyDefaults()
	if err := e.Apply(cfgSwap); err != nil {
		t.Fatal(err)
	}
	hSwap := e.SystemDNSHealth()
	if !hSwap.Enabled || hSwap.Proxy != "socks2" || hSwap.Degraded || hSwap.ConsecutiveFailures != 0 || hSwap.LastError != "" || !hSwap.LastFailureAt.IsZero() {
		t.Fatalf("expected reset on sysProxy change, got %+v", hSwap)
	}

	// Trigger failure on "socks2", then switch systemResolver to "direct" -> resets and disables.
	r := e.HandlePacket(udpDNS(t, packet.V4(10, 0, 0, 2, 51025), router, "socks2.example.com"), Meta{}, true)
	_ = e.ForwardUDP(context.Background(), *r.UDP)
	waitInjected(inj, 3)
	if h := e.SystemDNSHealth(); h.ConsecutiveFailures != 1 {
		t.Fatalf("expected 1 failure on socks2, got %+v", h)
	}

	cfgDirect := testConfig()
	cfgDirect.DNS.SystemResolver = "direct"
	cfgDirect.ApplyDefaults()
	if err := e.Apply(cfgDirect); err != nil {
		t.Fatal(err)
	}
	hDirect := e.SystemDNSHealth()
	if hDirect.Enabled || hDirect.Proxy != "" || hDirect.Degraded || hDirect.ConsecutiveFailures != 0 || hDirect.LastError != "" {
		t.Fatalf("expected disabled & reset on direct, got %+v", hDirect)
	}
}

func TestSystemDNSHealthTCPPath(t *testing.T) {
	dnsAddr := tcpDNS(t)
	fd := &sysSwitchDial{fail: errors.New("tcp dial error")}
	e, _ := newEngine(t, testConfig(), svchost, fd, nil)
	dst := packet.V4(192, 168, 1, 1, 53)

	serveOneTCP := func(port uint16) {
		src := packet.V4(10, 0, 0, 2, port)
		syn, _ := packet.BuildTCP(src, dst, 0x02)
		res := e.HandlePacket(syn, Meta{}, true)
		if res.Action != ActionModified {
			t.Fatalf("TCP SYN went %v", res.Action)
		}
		e.mu.Lock()
		flow := e.byClient[tcpKey{Src: src, Dst: dst}]
		e.mu.Unlock()
		if flow == nil {
			t.Fatal("missing tcpFlow")
		}
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			q := dnsQuery(1, "tcp.example.com", 1)
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(q)))
			_, _ = far.Write(append(hdr[:], q...))
			buf := make([]byte, 512)
			_, _ = far.Read(buf)
		}()
		e.serveFlow(context.Background(), near, flow)
	}

	serveOneTCP(51030)
	if h := e.SystemDNSHealth(); h.ConsecutiveFailures != 1 || h.Degraded {
		t.Fatalf("after 1st TCP failure = %+v", h)
	}
	serveOneTCP(51031)
	if h := e.SystemDNSHealth(); h.ConsecutiveFailures != 2 || !h.Degraded {
		t.Fatalf("after 2nd TCP failure = %+v", h)
	}

	fd.set(dnsAddr, nil)
	serveOneTCP(51032)
	if h := e.SystemDNSHealth(); h.ConsecutiveFailures != 0 || h.Degraded || h.LastError != "" || h.LastSuccessAt.IsZero() {
		t.Fatalf("after TCP recovery = %+v", h)
	}
}
