package engine

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/dialer"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rules"
)

func ruTestConfig(proxyType, proxyAddr string, ruProt *bool, excludes ...string) *config.Config {
	p := config.Proxy{Name: "p1", Type: proxyType, Address: proxyAddr}
	if proxyType == "vless" {
		p.Address = ""
		p.Link = "vless://b7e2c1a0-4f3a-4c2b-9a11-111111111111@203.0.113.10:443?encryption=none&type=tcp#a"
		p.Local = proxyAddr
	}
	return &config.Config{
		Proxies: []config.Proxy{p},
		Rules: []config.Rule{
			{Process: "curl.exe", Action: "proxy", Proxy: "p1"},
		},
		DNS:             config.DNS{Mode: "proxy", Servers: []string{"1.1.1.1:53"}},
		RUProtection:    ruProt,
		RUBypassExclude: excludes,
	}
}

func TestRUProtectionBypassesRUIPsAcrossAllProxyTypes(t *testing.T) {
	proxyTypes := []struct {
		name      string
		proxyType string
	}{
		{"vless", "vless"},
		{"socks5", "socks5"},
		{"http", "http"},
	}

	ruTargets := []struct {
		name string
		src  packet.Addr
		dst  packet.Addr
	}{
		{"yandex_dns_v4", packet.V4(10, 0, 0, 10, 41001), packet.V4(77, 88, 8, 8, 443)},
		{"yandex_web_v4", packet.V4(10, 0, 0, 10, 41002), packet.V4(87, 250, 250, 242, 443)},
		{"yandex_v6", packet.V6(net.ParseIP("2001:db8:1::10"), 41003), packet.V6(net.ParseIP("2a02:6b8::feed:0ff"), 443)},
	}

	for _, pt := range proxyTypes {
		t.Run(pt.name, func(t *testing.T) {
			dir := initTestLogging(t, slog.LevelDebug)
			cfg := ruTestConfig(pt.proxyType, "127.0.0.1:1080", nil)
			cfg.UDPUnsupported = "block"
			proc := rules.Process{PID: 500, Name: "curl.exe", Path: `C:\Tools\curl.exe`}
			e, logs := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
			t.Cleanup(e.Close)

			var expectedProtected int64
			for _, rt := range ruTargets {
				// TCP SYN -> direct (ActionPass)
				syn, err := packet.BuildTCP(rt.src, rt.dst, 0x02)
				if err != nil {
					t.Fatal(err)
				}
				if res := e.HandlePacket(syn, Meta{}, true); res.Action != ActionPass {
					t.Fatalf("%s TCP %s: action = %v, want ActionPass", pt.name, rt.name, res.Action)
				}
				expectedProtected++

				// UDP -> direct (ActionPass), even for HTTP proxy!
				udpSrc := rt.src
				udpSrc.Port += 100
				udpPkt, err := packet.BuildUDP(udpSrc, rt.dst, []byte("quic-or-webrtc"))
				if err != nil {
					t.Fatal(err)
				}
				if res := e.HandlePacket(udpPkt, Meta{}, true); res.Action != ActionPass {
					t.Fatalf("%s UDP %s: action = %v, want ActionPass", pt.name, rt.name, res.Action)
				}
				expectedProtected++
			}

			// Non-RU IP (1.1.1.1:443) still goes through proxy.
			foreignSYN, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 42001), packet.V4(1, 1, 1, 1, 443), 0x02)
			if res := e.HandlePacket(foreignSYN, Meta{}, true); res.Action != ActionModified {
				t.Fatalf("%s foreign TCP: action = %v, want ActionModified", pt.name, res.Action)
			}
			if pt.proxyType != "http" {
				foreignUDP, _ := packet.BuildUDP(packet.V4(10, 0, 0, 10, 42002), packet.V4(1, 1, 1, 1, 443), []byte("quic"))
				if res := e.HandlePacket(foreignUDP, Meta{}, true); res.Action != ActionUDP {
					t.Fatalf("%s foreign UDP: action = %v, want ActionUDP", pt.name, res.Action)
				}
			}

			st := e.RUStats()
			if st.ProtectedCount != expectedProtected {
				t.Fatalf("ProtectedCount = %d, want %d", st.ProtectedCount, expectedProtected)
			}
			if st.ViaProxyTotal != 0 {
				t.Fatalf("ViaProxyTotal = %d, want 0", st.ViaProxyTotal)
			}

			ruBypassEvents := 0
			for _, ev := range logs.Snapshot() {
				if ev.RUBypassed {
					ruBypassEvents++
				}
			}
			if ruBypassEvents != int(expectedProtected) {
				t.Fatalf("logbuf RUBypassed events = %d, want %d", ruBypassEvents, expectedProtected)
			}

			lines := readLogs(t, dir)
			if recs := findByEvent(lines, logging.EventRoutingRUBypassed); len(recs) == 0 {
				t.Fatalf("expected %s structured log records", logging.EventRoutingRUBypassed)
			}
		})
	}
}

func TestRUProtectionExcludedIPAndCIDRGoViaProxy(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	cfg := ruTestConfig("socks5", "127.0.0.1:1080", nil, "87.250.250.0/24", "2a02:6b8::feed:0ff")
	proc := rules.Process{PID: 501, Name: "curl.exe", Path: `C:\Tools\curl.exe`}
	e, logs := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	// Excluded IPv4 CIDR -> proxied.
	syn4, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 43001), packet.V4(87, 250, 250, 242, 443), 0x02)
	if res := e.HandlePacket(syn4, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("excluded RU IPv4 TCP = %v, want ActionModified", res.Action)
	}
	// Excluded IPv6 -> proxied UDP.
	udp6, _ := packet.BuildUDP(packet.V6(net.ParseIP("2001:db8:1::10"), 43002), packet.V6(net.ParseIP("2a02:6b8::feed:0ff"), 443), []byte("quic"))
	if res := e.HandlePacket(udp6, Meta{}, true); res.Action != ActionUDP {
		t.Fatalf("excluded RU IPv6 UDP = %v, want ActionUDP", res.Action)
	}
	// Non-excluded RU IP -> direct.
	otherSYN, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 43003), packet.V4(77, 88, 8, 8, 443), 0x02)
	if res := e.HandlePacket(otherSYN, Meta{}, true); res.Action != ActionPass {
		t.Fatalf("non-excluded RU IP = %v, want ActionPass", res.Action)
	}

	st := e.RUStats()
	if st.ViaProxyTotal != 2 || st.ProtectedCount != 1 {
		t.Fatalf("RUStats = %+v, want ViaProxyTotal=2 ProtectedCount=1", st)
	}
	if st.LastLeak == nil || st.LastLeak.Reason != "excluded" {
		t.Fatalf("LastLeak = %+v, want Reason=excluded", st.LastLeak)
	}

	var foundLogbuf bool
	for _, ev := range logs.Snapshot() {
		if ev.Proto == "UDP" && ev.Dest == "[2a02:6b8::feed:ff]:443" && ev.RUViaProxy {
			foundLogbuf = true
		}
	}
	if !foundLogbuf {
		t.Fatalf("missing RUViaProxy=true logbuf event for excluded UDP flow: %+v", logs.Snapshot())
	}

	lines := readLogs(t, dir)
	warns := findByEvent(lines, logging.EventRoutingRUViaProxy)
	if len(warns) != 2 {
		t.Fatalf("routing.ru_via_proxy count = %d, want 2", len(warns))
	}
	if got := str(t, warns[0], "reason"); got != "excluded" {
		t.Fatalf("reason = %q, want excluded", got)
	}
}

func TestRUProtectionDisabledRecordsLeakAndWarning(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	off := false
	cfg := ruTestConfig("vless", "127.0.0.1:1080", &off)
	proc := rules.Process{PID: 502, Name: "curl.exe", Path: `C:\Tools\curl.exe`}
	e, logs := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	dst := packet.V4(87, 250, 250, 242, 443)
	syn, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 44001), dst, 0x02)
	if res := e.HandlePacket(syn, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("TCP to RU IP with protection off = %v, want ActionModified", res.Action)
	}
	udpPkt, _ := packet.BuildUDP(packet.V4(10, 0, 0, 10, 44002), dst, []byte("data"))
	if res := e.HandlePacket(udpPkt, Meta{}, true); res.Action != ActionUDP {
		t.Fatalf("UDP to RU IP with protection off = %v, want ActionUDP", res.Action)
	}

	st := e.RUStats()
	if st.ViaProxyTotal != 2 {
		t.Fatalf("ViaProxyTotal = %d, want 2", st.ViaProxyTotal)
	}
	if st.ViaProxyByProc["curl.exe"] != 2 {
		t.Fatalf("ViaProxyByProc[curl.exe] = %d, want 2", st.ViaProxyByProc["curl.exe"])
	}
	if st.ViaProxyByProxy["p1"] != 2 {
		t.Fatalf("ViaProxyByProxy[p1] = %d, want 2", st.ViaProxyByProxy["p1"])
	}
	if st.LastLeak == nil || st.LastLeak.Reason != "protection_disabled" || st.LastLeak.Process != "curl.exe" || st.LastLeak.Proxy != "p1" {
		t.Fatalf("LastLeak = %+v", st.LastLeak)
	}

	foundUDP := false
	for _, ev := range logs.Snapshot() {
		if ev.Proto == "UDP" && ev.RUViaProxy && ev.Dest == dst.String() {
			foundUDP = true
		}
	}
	if !foundUDP {
		t.Fatalf("expected logbuf.Event with RUViaProxy=true, got %+v", logs.Snapshot())
	}

	lines := readLogs(t, dir)
	warns := findByEvent(lines, logging.EventRoutingRUViaProxy)
	if len(warns) != 1 { // rate-limited because same proc, dest, domain, proxy, reason
		t.Fatalf("routing.ru_via_proxy count = %d, want 1", len(warns))
	}
	w := warns[0]
	if str(t, w, "level") != "WARN" {
		t.Fatalf("level = %q, want WARN", w["level"])
	}
	if str(t, w, "process") != "curl.exe" || str(t, w, "dest") != dst.String() || str(t, w, "proxy") != "p1" || str(t, w, "reason") != "protection_disabled" {
		t.Fatalf("unexpected warn fields: %+v", w)
	}
	if _, hasDomain := w["domain_if_known"]; !hasDomain {
		t.Fatalf("missing domain_if_known field in %+v", w)
	}
}

func buildDNSAnswerPacket(id uint16, name string, a []netip.Addr) []byte {
	q := dnsQuery(id, name, 1)
	out := make([]byte, len(q))
	copy(out, q)
	out[2] = 0x81 // QR=1, RD=1
	out[3] = 0x80 // RA=1, RCODE=0
	binary.BigEndian.PutUint16(out[6:8], uint16(len(a)))
	for _, ip := range a {
		// Compression pointer to question name at offset 12 (0xC00C).
		out = append(out, 0xc0, 0x0c)
		if ip.Is4() {
			b4 := ip.As4()
			out = append(out, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, b4[0], b4[1], b4[2], b4[3])
		} else {
			b16 := ip.As16()
			out = append(out, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16)
			out = append(out, b16[:]...)
		}
	}
	return out
}

func TestRUProtectionDNSBypassExcludeAndResolvedIPCache(t *testing.T) {
	cfg := ruTestConfig("socks5", "127.0.0.1:1080", nil, "example.ru")
	cfg.DirectDomains = []string{"ru", "vk.com"}

	// Set up a mock TCP DNS server via pipeDial so forwardDNSTCP exercises answer caching.
	near, far := net.Pipe()
	pd := &pipeDial{next: make(chan net.Conn, 1)}
	pd.next <- near
	inj := &memInj{}

	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	res := &switchRes{p: svchost.p, ok: true}
	logs, err := logbuf.New(100, "")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, Options{
		Resolver: res,
		Alloc:    &seqAlloc{},
		Dialer:   pd,
		Logs:     logs,
		Injector: inj,
		SkipSelf: true,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)

	src, router := packet.V4(10, 0, 0, 2, 50100), packet.V4(192, 168, 1, 1, 53)
	// Built-in non-.ru Russian ecosystem domains bypass system DNS.
	for _, dom := range []string{"yastatic.net", "userapi.com", "ozon.com", "other.ru"} {
		if r := e.HandlePacket(udpDNS(t, src, router, dom), Meta{}, true); r.Action != ActionPass {
			t.Fatalf("bypass domain %q went %v, want ActionPass", dom, r.Action)
		}
	}
	// Excluded domain example.ru goes through the tunnel!
	r := e.HandlePacket(udpDNS(t, src, router, "sub.example.ru"), Meta{}, true)
	if r.Action != ActionUDP || r.UDP == nil {
		t.Fatalf("excluded domain sub.example.ru went %v, want ActionUDP", r.Action)
	}

	// Serve a DNS answer for sub.example.ru with RU IP 87.250.250.242 and 2a02:6b8::feed:ff.
	resolvedV4 := netip.MustParseAddr("87.250.250.242")
	resolvedV6 := netip.MustParseAddr("2a02:6b8::feed:0ff")
	respPayload := buildDNSAnswerPacket(7, "sub.example.ru", []netip.Addr{resolvedV4, resolvedV6})
	go func() {
		defer far.Close()
		var hdr [2]byte
		_, _ = io.ReadFull(far, hdr[:])
		qlen := int(binary.BigEndian.Uint16(hdr[:]))
		qbuf := make([]byte, qlen)
		_, _ = io.ReadFull(far, qbuf)
		var out [2]byte
		binary.BigEndian.PutUint16(out[:], uint16(len(respPayload)))
		_, _ = far.Write(out[:])
		_, _ = far.Write(respPayload)
	}()

	if err := e.ForwardUDP(context.Background(), *r.UDP); err != nil {
		t.Fatalf("ForwardUDP: %v", err)
	}
	waitInjected(inj, 1)

	// Now curl.exe connects to the resolved RU IP of example.ru -> must go via proxy (excluded)!
	res.mu.Lock()
	res.p = rules.Process{PID: 505, Name: "curl.exe"}
	res.ok = true
	res.mu.Unlock()

	synV4, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 45001), packet.V4(87, 250, 250, 242, 443), 0x02)
	if resPkt := e.HandlePacket(synV4, Meta{}, true); resPkt.Action != ActionModified {
		t.Fatalf("TCP to resolved IP of excluded domain = %v, want ActionModified", resPkt.Action)
	}
	synV6, _ := packet.BuildTCP(packet.V6(net.ParseIP("2001:db8:1::10"), 45002), packet.V6(net.ParseIP("2a02:6b8::feed:0ff"), 443), 0x02)
	if resPkt := e.HandlePacket(synV6, Meta{}, true); resPkt.Action != ActionModified {
		t.Fatalf("IPv6 TCP to resolved IP of excluded domain = %v, want ActionModified", resPkt.Action)
	}
	if st := e.RUStats(); st.ViaProxyTotal != 2 || st.LastLeak == nil || st.LastLeak.Reason != "excluded" {
		t.Fatalf("RUStats after excluded domain TCP = %+v", st)
	}

	// Advance clock past 15m TTL: cached IP expires and subsequent new flow goes direct.
	mu.Lock()
	now = now.Add(excludedIPTTL + time.Second)
	mu.Unlock()
	synExpired, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 45003), packet.V4(87, 250, 250, 242, 443), 0x02)
	if resPkt := e.HandlePacket(synExpired, Meta{}, true); resPkt.Action != ActionPass {
		t.Fatalf("TCP after excludedIPCache TTL expiry = %v, want ActionPass", resPkt.Action)
	}
}

func TestYandexDoHBlockedByRUProtection(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	inj := &memInj{}
	cfg := ruTestConfig("socks5", "127.0.0.1:1080", nil)
	e, logs := newEngine(t, cfg, svchost, &fakeDial{}, inj)
	t.Cleanup(e.Close)

	// TCP Yandex DoH (77.88.8.8:443) is blocked with RST, not proxied.
	syn, _ := packet.BuildTCP(packet.V4(10, 0, 0, 2, 46001), packet.V4(77, 88, 8, 8, 443), 0x02)
	if r := e.HandlePacket(syn, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("Yandex DoH TCP went %v, want ActionDrop", r.Action)
	}
	if inj.count() != 1 {
		t.Fatalf("expected 1 injected RST for Yandex DoH TCP, got %d", inj.count())
	}

	// UDP Yandex DoH (77.88.8.1:443) is dropped, not proxied.
	udpPkt, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, 46002), packet.V4(77, 88, 8, 1, 443), []byte("quic"))
	if r := e.HandlePacket(udpPkt, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("Yandex DoH UDP went %v, want ActionDrop", r.Action)
	}

	st := e.RUStats()
	if !st.YandexDoHBlocked {
		t.Fatal("YandexDoHBlocked = false, want true")
	}
	if st.ViaProxyTotal != 0 {
		t.Fatalf("ViaProxyTotal = %d, want 0", st.ViaProxyTotal)
	}

	blockedCount := 0
	for _, ev := range logs.Snapshot() {
		if ev.Status == "blocked" && ev.Dest == "77.88.8.8:443" {
			blockedCount++
		}
	}
	if blockedCount != 1 {
		t.Fatalf("logbuf blocked Yandex DoH count = %d, want 1", blockedCount)
	}

	lines := readLogs(t, dir)
	failed := findByEvent(lines, logging.EventDNSQueryFailed)
	if len(failed) != 2 {
		t.Fatalf("dns.query.failed count = %d, want 2", len(failed))
	}
	if str(t, failed[0], "reason") != "yandex_doh_ru_protection" || str(t, failed[0], "level") != "WARN" {
		t.Fatalf("unexpected dns.query.failed record: %+v", failed[0])
	}
}

func TestDownloadChildInheritanceLoggingInEngine(t *testing.T) {
	dir := initTestLogging(t, slog.LevelInfo)
	cfg := &config.Config{
		Proxies: []config.Proxy{{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"}},
		Rules:   []config.Rule{{Process: "chrome.exe", Action: "proxy", Proxy: "socks"}},
		DNS:     config.DNS{Mode: "proxy", Servers: []string{"1.1.1.1:53"}},
	}
	proc := rules.Process{
		PID:  777,
		Name: "yandex_setup.exe",
		Path: `C:\Users\alice\Downloads\yandex_setup.exe`,
		Parents: []rules.Process{
			{PID: 100, Name: "chrome.exe", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
		},
	}
	e, logs := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	for i := 0; i < 3; i++ {
		syn, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, uint16(47000+i)), packet.V4(1, 1, 1, 1, 443), 0x02)
		if r := e.HandlePacket(syn, Meta{}, true); r.Action != ActionPass {
			t.Fatalf("Downloads child attempt %d went %v, want ActionPass", i, r.Action)
		}
	}

	noticeCount := 0
	for _, ev := range logs.Snapshot() {
		if ev.Status == "direct" && ev.Error == "процесс из Загрузок/Temp не унаследовал прокси браузера" {
			noticeCount++
		}
	}
	if noticeCount != 1 {
		t.Fatalf("logbuf one-time notice count = %d, want 1", noticeCount)
	}

	lines := readLogs(t, dir)
	skips := findByEvent(lines, logging.EventRoutingChildDownloadBlock)
	if len(skips) != 1 {
		t.Fatalf("routing.rule.child_download_skip count = %d, want 1", len(skips))
	}
	s := skips[0]
	if str(t, s, "process") != "yandex_setup.exe" || str(t, s, "path") != proc.Path || str(t, s, "parent") != "chrome.exe" || str(t, s, "rule") != "chrome.exe" {
		t.Fatalf("unexpected child_download_skip fields: %+v", s)
	}
}

type vlessDirectConn struct {
	net.Conn
	direct bool
	domain string
}

func (c *vlessDirectConn) Direct() bool   { return c.direct }
func (c *vlessDirectConn) Domain() string { return c.domain }

type vlessDirectDialer struct {
	target string
	domain string
}

func (d *vlessDirectDialer) DialTCP(ctx context.Context, _ config.Proxy, _ string, _ uint16) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, "tcp", d.target)
	if err != nil {
		return nil, err
	}
	return &vlessDirectConn{Conn: c, direct: true, domain: d.domain}, nil
}

func (d *vlessDirectDialer) DialUDP(context.Context, config.Proxy) (dialer.Session, error) {
	return nil, dialer.ErrUDPUnsupported
}

func TestTCPVLESSDirectUpdatesRUStatsAndLogbuf(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 32)
		n, _ := c.Read(buf)
		_, _ = c.Write(buf[:n])
	}()

	vd := &vlessDirectDialer{target: echo.Addr().String(), domain: "vk.com"}
	cfg := ruTestConfig("vless", "127.0.0.1:1080", nil)
	e, logs := newEngine(t, cfg, fixedRes{p: rules.Process{PID: 800, Name: "curl.exe"}, ok: true}, vd, nil)
	t.Cleanup(e.Close)

	// Connect to a non-RU IP (CDN) that VLESS sniffs as vk.com and sends direct.
	syn, _ := packet.BuildTCP(packet.V4(10, 0, 0, 8, 48000), packet.V4(1, 1, 1, 1, 443), 0x02)
	res := e.HandlePacket(syn, Meta{}, true)
	if res.Action != ActionModified {
		t.Fatalf("syn action = %v, want ActionModified", res.Action)
	}
	var h packet.Header
	if err := packet.Parse(syn, &h); err != nil {
		t.Fatal(err)
	}
	alloc := h.Src.Port

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		e.ServeConn(context.Background(), c)
		close(done)
	}()

	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(alloc)}, Timeout: 2 * time.Second}
	appConn, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = appConn.Write([]byte("hello"))
	buf := make([]byte, 5)
	_, _ = io.ReadFull(appConn, buf)
	_ = appConn.Close()
	<-done

	if st := e.RUStats(); st.ProtectedCount != 1 {
		t.Fatalf("ProtectedCount = %d, want 1", st.ProtectedCount)
	}
	foundClosed := false
	for _, ev := range logs.Snapshot() {
		if ev.Status == "closed" && ev.RUBypassed && ev.Domain == "vk.com" {
			foundClosed = true
		}
	}
	if !foundClosed {
		t.Fatalf("expected closed logbuf.Event with RUBypassed=true and Domain=vk.com: %+v", logs.Snapshot())
	}
}

func TestRecordExternalRUTraffic(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	cfg := ruTestConfig("vless", "127.0.0.1:1080", nil)
	e, logs := newEngine(t, cfg, fixedRes{}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	e.RecordExternalRUTraffic("published", "87.250.250.242:443", "ya.ru", "p1", "published_excluded", true)
	e.RecordExternalRUTraffic("published", "77.88.8.8:443", "yandex.ru", "p1", "published_direct", false)

	st := e.RUStats()
	if st.ViaProxyTotal != 1 || st.ProtectedCount != 1 {
		t.Fatalf("RUStats = %+v, want ViaProxyTotal=1 ProtectedCount=1", st)
	}
	if st.LastLeak == nil || st.LastLeak.Domain != "ya.ru" || st.LastLeak.Proxy != "p1" {
		t.Fatalf("LastLeak = %+v", st.LastLeak)
	}

	var sawProxy, sawDirect bool
	for _, ev := range logs.Snapshot() {
		if ev.RUViaProxy && ev.Domain == "ya.ru" {
			sawProxy = true
		}
		if ev.RUBypassed && ev.Domain == "yandex.ru" {
			sawDirect = true
		}
	}
	if !sawProxy || !sawDirect {
		t.Fatalf("missing logbuf events: sawProxy=%v sawDirect=%v", sawProxy, sawDirect)
	}

	lines := readLogs(t, dir)
	if len(findByEvent(lines, logging.EventRoutingRUViaProxy)) != 1 {
		t.Fatalf("expected 1 routing.ru_via_proxy log")
	}
	if len(findByEvent(lines, logging.EventRoutingRUBypassed)) != 1 {
		t.Fatalf("expected 1 routing.ru_bypassed log")
	}
}
