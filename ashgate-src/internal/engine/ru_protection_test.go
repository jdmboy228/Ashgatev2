package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/dialer"
	"ashgate/internal/failover"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rules"
	"ashgate/internal/vless"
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
		{"yandex_web1_v4", packet.V4(10, 0, 0, 10, 41001), packet.V4(77, 88, 55, 66, 443)},
		{"yandex_web2_v4", packet.V4(10, 0, 0, 10, 41002), packet.V4(87, 250, 250, 242, 443)},
		{"yandex_web_v6", packet.V6(net.ParseIP("2001:db8:1::10"), 41003), packet.V6(net.ParseIP("2a02:6b8::2:242"), 443)},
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
	// Non-excluded RU web IP -> direct.
	otherSYN, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 43003), packet.V4(77, 88, 55, 66, 443), 0x02)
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

func TestRUProtectionRedirectsProxiedAppDNS(t *testing.T) {
	modes := []string{"proxy", "original"}
	for _, dnsMode := range modes {
		t.Run("dns_mode_"+dnsMode, func(t *testing.T) {
			dir := initTestLogging(t, slog.LevelInfo)
			cfg := ruTestConfig("socks5", "127.0.0.1:1080", nil)
			cfg.DNS.Mode = dnsMode
			// Mix a Russian DNS server with foreign ones, and ensure round-robin skips RU.
			cfg.DNS.Servers = []string{"77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"}
			proc := rules.Process{PID: 610, Name: "curl.exe", Path: `C:\Tools\curl.exe`}
			e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
			t.Cleanup(e.Close)

			ruDNSAddrs := []struct {
				name string
				src  packet.Addr
				dst  packet.Addr
			}{
				{"yandex_88", packet.V4(10, 0, 0, 10, 51001), packet.V4(77, 88, 8, 8, 53)},
				{"yandex_81", packet.V4(10, 0, 0, 10, 51002), packet.V4(77, 88, 8, 1, 53)},
				{"yandex_v6", packet.V6(net.ParseIP("2001:db8:1::10"), 51003), packet.V6(net.ParseIP("2a02:6b8::feed:0ff"), 53)},
			}

			var expectedProtected int64
			for _, tc := range ruDNSAddrs {
				pkt := udpDNS(t, tc.src, tc.dst, "secret.example.com")
				res := e.HandlePacket(pkt, Meta{}, true)
				if res.Action != ActionUDP || res.UDP == nil {
					t.Fatalf("%s UDP:53 action = %v, want ActionUDP", tc.name, res.Action)
				}
				if res.UDP.OrigDst != tc.dst {
					t.Fatalf("%s OrigDst = %s, want %s", tc.name, res.UDP.OrigDst, tc.dst)
				}
				if isRussianAddr(res.UDP.RelayDst) {
					t.Fatalf("%s RelayDst = %s is still Russian", tc.name, res.UDP.RelayDst)
				}
				gotRelay := res.UDP.RelayDst.String()
				if gotRelay != "1.1.1.1:53" && gotRelay != "8.8.8.8:53" {
					t.Fatalf("%s RelayDst = %s, want 1.1.1.1:53 or 8.8.8.8:53", tc.name, gotRelay)
				}
				if res.UDP.flow == nil || res.UDP.flow.ruViaProxy {
					t.Fatalf("%s flow marked ruViaProxy=%v, want false", tc.name, res.UDP.flow != nil && res.UDP.flow.ruViaProxy)
				}
				expectedProtected++
			}

			// TCP:53 to 77.88.8.8:53 is also redirected through tunnel to foreign resolver.
			tcpSrc := packet.V4(10, 0, 0, 10, 51004)
			tcpDst := packet.V4(77, 88, 8, 8, 53)
			syn, err := packet.BuildTCP(tcpSrc, tcpDst, 0x02)
			if err != nil {
				t.Fatal(err)
			}
			res := e.HandlePacket(syn, Meta{}, true)
			if res.Action != ActionModified {
				t.Fatalf("TCP:53 action = %v, want ActionModified", res.Action)
			}
			e.mu.Lock()
			tflow := e.byClient[tcpKey{Src: tcpSrc, Dst: tcpDst}]
			e.mu.Unlock()
			if tflow == nil {
				t.Fatal("missing TCP flow for redirected TCP:53")
			}
			if tflow.dial.IsZero() || isRussianAddr(tflow.dial) {
				t.Fatalf("TCP:53 flow.dial = %s, want foreign DNS", tflow.dial)
			}
			if tflow.ruViaProxy {
				t.Fatal("TCP:53 flow.ruViaProxy = true, want false")
			}
			expectedProtected++

			st := e.RUStats()
			if st.ViaProxyTotal != 0 {
				t.Fatalf("ViaProxyTotal = %d, want 0", st.ViaProxyTotal)
			}
			if st.ProtectedCount != expectedProtected {
				t.Fatalf("ProtectedCount = %d, want %d", st.ProtectedCount, expectedProtected)
			}

			lines := readLogs(t, dir)
			if warns := findByEvent(lines, logging.EventRoutingRUViaProxy); len(warns) != 0 {
				t.Fatalf("unexpected routing.ru_via_proxy logs: %+v", warns)
			}
			redirs := findByEvent(lines, logging.EventDNSRedirected)
			if len(redirs) != int(expectedProtected) {
				t.Fatalf("dns.redirected count = %d, want %d", len(redirs), expectedProtected)
			}
			var sawTCP bool
			for _, r := range redirs {
				if str(t, r, "level") != "INFO" {
					t.Fatalf("dns.redirected level = %q, want INFO", r["level"])
				}
				if str(t, r, "reason") != "ru_dns_redirect" {
					t.Fatalf("dns.redirected reason = %q, want ru_dns_redirect", r["reason"])
				}
				if str(t, r, "proxy") != "p1" || str(t, r, "process") != "curl.exe" {
					t.Fatalf("dns.redirected bad proxy/process: %+v", r)
				}
				if num(t, r, "process_pid") != float64(proc.PID) {
					t.Fatalf("dns.redirected process_pid = %v, want %d", r["process_pid"], proc.PID)
				}
				if str(t, r, "orig_dest") == "" || str(t, r, "new_dest") == "" {
					t.Fatalf("dns.redirected missing orig_dest/new_dest: %+v", r)
				}
				if str(t, r, "proto") == "TCP" {
					sawTCP = true
				}
				for _, forbidden := range []string{"domain", "name", "domain_if_known", "query"} {
					if _, has := r[forbidden]; has {
						t.Fatalf("dns.redirected must not log domain field %q: %+v", forbidden, r)
					}
				}
			}
			if !sawTCP {
				t.Fatal("expected TCP dns.redirected event")
			}
		})
	}

	t.Run("all_ru_dns_servers_fallback_to_defaults", func(t *testing.T) {
		cfg := ruTestConfig("socks5", "127.0.0.1:1080", nil)
		cfg.DNS.Mode = "original"
		cfg.DNS.Servers = []string{"77.88.8.8:53", "77.88.8.1:53", "[2a02:6b8::feed:0ff]:53"}
		proc := rules.Process{PID: 611, Name: "curl.exe"}
		e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
		t.Cleanup(e.Close)

		pkt := udpDNS(t, packet.V4(10, 0, 0, 10, 51010), packet.V4(77, 88, 8, 8, 53), "example.com")
		res := e.HandlePacket(pkt, Meta{}, true)
		if res.Action != ActionUDP || res.UDP == nil {
			t.Fatalf("action = %v, want ActionUDP", res.Action)
		}
		got := res.UDP.RelayDst.String()
		if got != "1.1.1.1:53" && got != "8.8.8.8:53" {
			t.Fatalf("fallback RelayDst = %s, want DefaultDNSServers", got)
		}

		// Invalid + Russian entries in snapshot also fall back to DefaultDNSServers.
		alt, ok := e.pickForeignDNS(&snapshot{dnsServers: []string{"bad-entry", "not-an-ip:53", "77.88.8.8:53"}})
		if !ok || (alt.String() != "1.1.1.1:53" && alt.String() != "8.8.8.8:53") {
			t.Fatalf("pickForeignDNS(invalid+RU) = %s (%v), want DefaultDNSServers", alt, ok)
		}
	})
}

func TestRUProtectionDNSOriginalDisabledOrExcludedLogsLeak(t *testing.T) {
	t.Run("protection_disabled", func(t *testing.T) {
		dir := initTestLogging(t, slog.LevelInfo)
		off := false
		cfg := ruTestConfig("socks5", "127.0.0.1:1080", &off)
		cfg.DNS.Mode = "original"
		proc := rules.Process{PID: 620, Name: "curl.exe"}
		e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
		t.Cleanup(e.Close)

		dst := packet.V4(77, 88, 8, 8, 53)
		pkt := udpDNS(t, packet.V4(10, 0, 0, 10, 51101), dst, "example.com")
		res := e.HandlePacket(pkt, Meta{}, true)
		if res.Action != ActionUDP || res.UDP == nil {
			t.Fatalf("action = %v, want ActionUDP", res.Action)
		}
		if res.UDP.RelayDst != dst {
			t.Fatalf("RelayDst = %s, want %s", res.UDP.RelayDst, dst)
		}
		if st := e.RUStats(); st.ViaProxyTotal != 1 || st.LastLeak == nil || st.LastLeak.Reason != "protection_disabled" {
			t.Fatalf("RUStats = %+v", st)
		}
		lines := readLogs(t, dir)
		warns := findByEvent(lines, logging.EventRoutingRUViaProxy)
		if len(warns) != 1 {
			t.Fatalf("routing.ru_via_proxy count = %d, want 1", len(warns))
		}
		if str(t, warns[0], "proto") != "UDP" || num(t, warns[0], "process_pid") != float64(proc.PID) || str(t, warns[0], "reason") != "protection_disabled" {
			t.Fatalf("unexpected warn fields: %+v", warns[0])
		}
	})

	t.Run("excluded", func(t *testing.T) {
		dir := initTestLogging(t, slog.LevelInfo)
		cfg := ruTestConfig("socks5", "127.0.0.1:1080", nil, "77.88.8.8")
		cfg.DNS.Mode = "original"
		proc := rules.Process{PID: 621, Name: "curl.exe"}
		e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
		t.Cleanup(e.Close)

		dst := packet.V4(77, 88, 8, 8, 53)
		pkt := udpDNS(t, packet.V4(10, 0, 0, 10, 51102), dst, "example.com")
		res := e.HandlePacket(pkt, Meta{}, true)
		if res.Action != ActionUDP || res.UDP == nil || res.UDP.RelayDst != dst {
			t.Fatalf("action=%v relay=%v, want ActionUDP to %s", res.Action, res.UDP, dst)
		}
		if st := e.RUStats(); st.ViaProxyTotal != 1 || st.LastLeak == nil || st.LastLeak.Reason != "excluded" {
			t.Fatalf("RUStats = %+v", st)
		}
		lines := readLogs(t, dir)
		warns := findByEvent(lines, logging.EventRoutingRUViaProxy)
		if len(warns) != 1 || str(t, warns[0], "reason") != "excluded" {
			t.Fatalf("warns = %+v", warns)
		}
	})
}

func TestRUProtectionUDPRUQuicAndArbitraryVsForeign(t *testing.T) {
	t.Run("ru_protection_on", func(t *testing.T) {
		dir := initTestLogging(t, slog.LevelDebug)
		cfg := ruTestConfig("socks5", "127.0.0.1:1080", nil)
		proc := rules.Process{PID: 630, Name: "curl.exe"}
		e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
		t.Cleanup(e.Close)

		ruUDPs := []packet.Addr{
			packet.V4(77, 88, 55, 66, 443),
			packet.V4(87, 250, 250, 242, 443),
			packet.V4(77, 88, 55, 66, 5000),
		}
		for i, dst := range ruUDPs {
			pkt, _ := packet.BuildUDP(packet.V4(10, 0, 0, 10, uint16(51200+i)), dst, []byte("udp-data"))
			if res := e.HandlePacket(pkt, Meta{}, true); res.Action != ActionPass {
				t.Fatalf("RU UDP %s action = %v, want ActionPass", dst, res.Action)
			}
		}

		// Foreign DNS:53 and foreign QUIC:443 go via tunnel unchanged.
		for i, dst := range []packet.Addr{packet.V4(1, 1, 1, 1, 53), packet.V4(8, 8, 8, 8, 53)} {
			pkt := udpDNS(t, packet.V4(10, 0, 0, 10, uint16(51210+i)), dst, "example.com")
			res := e.HandlePacket(pkt, Meta{}, true)
			if res.Action != ActionUDP || res.UDP == nil {
				t.Fatalf("foreign UDP:53 %s action = %v, want ActionUDP", dst, res.Action)
			}
		}
		quicForeign, _ := packet.BuildUDP(packet.V4(10, 0, 0, 10, 51220), packet.V4(1, 1, 1, 1, 443), []byte("quic"))
		if res := e.HandlePacket(quicForeign, Meta{}, true); res.Action != ActionUDP {
			t.Fatalf("foreign UDP:443 action = %v, want ActionUDP", res.Action)
		}

		st := e.RUStats()
		if st.ProtectedCount != int64(len(ruUDPs)) || st.ViaProxyTotal != 0 {
			t.Fatalf("RUStats = %+v, want ProtectedCount=%d ViaProxyTotal=0", st, len(ruUDPs))
		}
		lines := readLogs(t, dir)
		if len(findByEvent(lines, logging.EventRoutingRUBypassed)) != len(ruUDPs) {
			t.Fatalf("expected %d routing.ru_bypassed events", len(ruUDPs))
		}
		if len(findByEvent(lines, logging.EventDNSRedirected)) != 0 {
			t.Fatalf("unexpected dns.redirected for foreign DNS")
		}
	})

	t.Run("ru_protection_off", func(t *testing.T) {
		dir := initTestLogging(t, slog.LevelDebug)
		off := false
		cfg := ruTestConfig("socks5", "127.0.0.1:1080", &off)
		proc := rules.Process{PID: 631, Name: "curl.exe"}
		e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
		t.Cleanup(e.Close)

		ruUDPs := []packet.Addr{
			packet.V4(77, 88, 55, 66, 443),
			packet.V4(87, 250, 250, 242, 443),
			packet.V4(77, 88, 55, 66, 5000),
		}
		for i, dst := range ruUDPs {
			pkt, _ := packet.BuildUDP(packet.V4(10, 0, 0, 10, uint16(51300+i)), dst, []byte("udp-data"))
			if res := e.HandlePacket(pkt, Meta{}, true); res.Action != ActionUDP {
				t.Fatalf("RU UDP %s with protection off = %v, want ActionUDP", dst, res.Action)
			}
		}
		if st := e.RUStats(); st.ViaProxyTotal != int64(len(ruUDPs)) {
			t.Fatalf("ViaProxyTotal = %d, want %d", st.ViaProxyTotal, len(ruUDPs))
		}
		lines := readLogs(t, dir)
		if len(findByEvent(lines, logging.EventRoutingRUViaProxy)) != len(ruUDPs) {
			t.Fatalf("routing.ru_via_proxy count = %d, want %d", len(findByEvent(lines, logging.EventRoutingRUViaProxy)), len(ruUDPs))
		}
	})
}

func TestRUProtectionUDPFlowRetiresOnToggleWithOriginalDNS(t *testing.T) {
	dir := initTestLogging(t, slog.LevelInfo)
	off := false
	cfg := ruTestConfig("socks5", "127.0.0.1:1080", &off)
	cfg.DNS.Mode = "original"
	cfg.DNS.Servers = []string{"1.1.1.1:53"}
	proc := rules.Process{PID: 640, Name: "curl.exe"}
	e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	src := packet.V4(10, 0, 0, 10, 51400)
	dst := packet.V4(77, 88, 8, 8, 53)
	pkt := udpDNS(t, src, dst, "example.com")

	// With ruProtection=false and dns.mode=original, flow targets 77.88.8.8:53.
	res1 := e.HandlePacket(pkt, Meta{}, true)
	if res1.Action != ActionUDP || res1.UDP == nil || res1.UDP.RelayDst != dst {
		t.Fatalf("initial flow = %v %v, want ActionUDP to %s", res1.Action, res1.UDP, dst)
	}

	// Turn ruProtection=true while keeping dns.mode=original: old flow must retire!
	on := true
	cfgOn := ruTestConfig("socks5", "127.0.0.1:1080", &on)
	cfgOn.DNS.Mode = "original"
	cfgOn.DNS.Servers = []string{"1.1.1.1:53"}
	cfgOn.ApplyDefaults()
	if err := e.Apply(cfgOn); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	_, stillCached := e.udp[udpKey{Src: src, Dst: dst}]
	e.mu.Unlock()
	if stillCached {
		t.Fatal("existing original-mode UDP:53 flow to RU DNS was not retired when ruProtection turned on")
	}

	// Next packet on same 5-tuple recreates the flow redirected to 1.1.1.1:53.
	res2 := e.HandlePacket(pkt, Meta{}, true)
	if res2.Action != ActionUDP || res2.UDP == nil || res2.UDP.RelayDst.String() != "1.1.1.1:53" {
		t.Fatalf("recreated flow = %v %v, want ActionUDP to 1.1.1.1:53", res2.Action, res2.UDP)
	}

	// Changing dns.servers while ruProtection=true also retires the flow.
	cfgNewDNS := ruTestConfig("socks5", "127.0.0.1:1080", &on)
	cfgNewDNS.DNS.Mode = "original"
	cfgNewDNS.DNS.Servers = []string{"9.9.9.9:53"}
	cfgNewDNS.ApplyDefaults()
	if err := e.Apply(cfgNewDNS); err != nil {
		t.Fatal(err)
	}
	res3 := e.HandlePacket(pkt, Meta{}, true)
	if res3.Action != ActionUDP || res3.UDP == nil || res3.UDP.RelayDst.String() != "9.9.9.9:53" {
		t.Fatalf("updated dns.servers flow = %v %v, want ActionUDP to 9.9.9.9:53", res3.Action, res3.UDP)
	}

	lines := readLogs(t, dir)
	if len(findByEvent(lines, logging.EventDNSRedirected)) < 2 {
		t.Fatalf("expected dns.redirected events after toggle and server change")
	}
}

func TestRUDetectorCatchesMisconfiguredRUDNSServer(t *testing.T) {
	dir := initTestLogging(t, slog.LevelInfo)
	cfg := ruTestConfig("socks5", "127.0.0.1:1080", nil)
	cfg.DNS.Mode = "proxy"
	cfg.DNS.Servers = []string{"77.88.8.8:53"}
	proc := rules.Process{PID: 650, Name: "curl.exe"}
	e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	// Proxied app queries foreign 1.1.1.1:53, but dns.servers sends it to 77.88.8.8:53.
	udpPkt := udpDNS(t, packet.V4(10, 0, 0, 10, 51500), packet.V4(1, 1, 1, 1, 53), "example.com")
	if res := e.HandlePacket(udpPkt, Meta{}, true); res.Action != ActionUDP || res.UDP == nil || res.UDP.RelayDst.String() != "77.88.8.8:53" {
		t.Fatalf("UDP = %v %v", res.Action, res.UDP)
	}
	syn, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 51501), packet.V4(1, 1, 1, 1, 53), 0x02)
	if res := e.HandlePacket(syn, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("TCP = %v, want ActionModified", res.Action)
	}

	st := e.RUStats()
	if st.ViaProxyTotal != 2 {
		t.Fatalf("ViaProxyTotal = %d, want 2", st.ViaProxyTotal)
	}
	if st.LastLeak == nil || st.LastLeak.Reason != "ru_ip_via_proxy" || st.LastLeak.Dest != "77.88.8.8:53" {
		t.Fatalf("LastLeak = %+v", st.LastLeak)
	}
	lines := readLogs(t, dir)
	warns := findByEvent(lines, logging.EventRoutingRUViaProxy)
	if len(warns) != 1 || str(t, warns[0], "reason") != "ru_ip_via_proxy" || str(t, warns[0], "dest") != "77.88.8.8:53" {
		t.Fatalf("warns = %+v", warns)
	}
}

func buildDNSAnswerPacketWithTTL(id uint16, name string, ttl uint32, a []netip.Addr) []byte {
	q := dnsQuery(id, name, 1)
	out := make([]byte, len(q))
	copy(out, q)
	out[2] = 0x81 // QR=1, RD=1
	out[3] = 0x80 // RA=1, RCODE=0
	binary.BigEndian.PutUint16(out[6:8], uint16(len(a)))
	var ttlBuf [4]byte
	binary.BigEndian.PutUint32(ttlBuf[:], ttl)
	for _, ip := range a {
		out = append(out, 0xc0, 0x0c)
		if ip.Is4() {
			b4 := ip.As4()
			out = append(out, 0, 1, 0, 1, ttlBuf[0], ttlBuf[1], ttlBuf[2], ttlBuf[3], 0, 4, b4[0], b4[1], b4[2], b4[3])
		} else {
			b16 := ip.As16()
			out = append(out, 0, 28, 0, 1, ttlBuf[0], ttlBuf[1], ttlBuf[2], ttlBuf[3], 0, 16)
			out = append(out, b16[:]...)
		}
	}
	return out
}

func TestRUResolvedIPCacheBypassTTLAndSharedCDNConflict(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	cfg := ruTestConfig("vless", "127.0.0.1:1080", nil)
	proc := rules.Process{PID: 660, Name: "curl.exe"}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	logs, err := logbuf.New(128, "")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, Options{
		Resolver: fixedRes{p: proc, ok: true},
		Alloc:    &seqAlloc{},
		Dialer:   &fakeDial{},
		Logs:     logs,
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

	// 1. Non-CIDR RU domain (wbbasket.net -> 185.53.177.10, TTL 300s) is bypassed direct
	// for both TCP and UDP after DNS resolution.
	wbIP := netip.MustParseAddr("185.53.177.10")
	e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(1, "wbbasket.net", 300, []netip.Addr{wbIP}))

	synWB, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 52001), packet.V4(185, 53, 177, 10, 443), 0x02)
	if res := e.HandlePacket(synWB, Meta{}, true); res.Action != ActionPass {
		t.Fatalf("TCP to wbbasket.net resolved IP = %v, want ActionPass", res.Action)
	}
	udpWB, _ := packet.BuildUDP(packet.V4(10, 0, 0, 10, 52002), packet.V4(185, 53, 177, 10, 443), []byte("quic"))
	if res := e.HandlePacket(udpWB, Meta{}, true); res.Action != ActionPass {
		t.Fatalf("UDP to wbbasket.net resolved IP = %v, want ActionPass", res.Action)
	}
	if st := e.RUStats(); st.ProtectedCount != 2 || st.ViaProxyTotal != 0 {
		t.Fatalf("RUStats = %+v, want ProtectedCount=2 ViaProxyTotal=0", st)
	}

	// 2. Shared CDN conflict (RU -> non-RU): once example.com also resolves to the same IP,
	// cache bypass MUST NOT trigger and DEBUG routing.ru_ip_conflict is emitted.
	cdn1 := netip.MustParseAddr("185.53.177.20")
	e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(2, "wbbasket.net", 300, []netip.Addr{cdn1}))
	e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(3, "example.com", 300, []netip.Addr{cdn1}))
	synCDN1, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 52003), packet.V4(185, 53, 177, 20, 443), 0x02)
	if res := e.HandlePacket(synCDN1, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("conflicted CDN IP (RU->non-RU) = %v, want ActionModified (proxied)", res.Action)
	}

	// 3. Shared CDN conflict (non-RU -> RU): reverse order also refuses cache bypass.
	cdn2 := netip.MustParseAddr("185.53.177.21")
	e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(4, "cdn.example.org", 300, []netip.Addr{cdn2}))
	e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(5, "wbbasket.net", 300, []netip.Addr{cdn2}))
	synCDN2, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 52004), packet.V4(185, 53, 177, 21, 443), 0x02)
	if res := e.HandlePacket(synCDN2, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("conflicted CDN IP (non-RU->RU) = %v, want ActionModified (proxied)", res.Action)
	}

	// 4. Huge DNS TTL (3600s) is clamped to <= 15m; 300s TTL expires after 301s.
	longIP := netip.MustParseAddr("185.53.177.11")
	e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(6, "cdn.wbbasket.net", 3600, []netip.Addr{longIP}))

	mu.Lock()
	now = now.Add(301 * time.Second)
	mu.Unlock()
	synWBExpired, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 52005), packet.V4(185, 53, 177, 10, 443), 0x02)
	if res := e.HandlePacket(synWBExpired, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("expired 300s RU IP = %v, want ActionModified", res.Action)
	}
	synLongStillValid, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 52006), packet.V4(185, 53, 177, 11, 443), 0x02)
	if res := e.HandlePacket(synLongStillValid, Meta{}, true); res.Action != ActionPass {
		t.Fatalf("clamped 15m IP at +5m = %v, want ActionPass", res.Action)
	}

	mu.Lock()
	now = now.Add(10 * time.Minute) // total +15m01s
	mu.Unlock()
	synLongExpired, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 52007), packet.V4(185, 53, 177, 11, 443), 0x02)
	if res := e.HandlePacket(synLongExpired, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("clamped 15m IP at +15m01s = %v, want ActionModified", res.Action)
	}

	// 5. DNS RR TTL == 0 uses 30s minimum floor.
	zeroIP := netip.MustParseAddr("185.53.177.12")
	e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(7, "wbbasket.net", 0, []netip.Addr{zeroIP}))
	mu.Lock()
	now = now.Add(15 * time.Second)
	mu.Unlock()
	synZeroValid, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 52008), packet.V4(185, 53, 177, 12, 443), 0x02)
	if res := e.HandlePacket(synZeroValid, Meta{}, true); res.Action != ActionPass {
		t.Fatalf("TTL=0 RU IP at +15s = %v, want ActionPass", res.Action)
	}
	mu.Lock()
	now = now.Add(16 * time.Second) // +31s
	mu.Unlock()
	synZeroExpired, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 52009), packet.V4(185, 53, 177, 12, 443), 0x02)
	if res := e.HandlePacket(synZeroExpired, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("TTL=0 RU IP at +31s = %v, want ActionModified", res.Action)
	}

	lines := readLogs(t, dir)
	var sawRUDomainBypass bool
	for _, rec := range findByEvent(lines, logging.EventRoutingRUBypassed) {
		if rec["reason"] == "ru_domain_ip" && rec["domain_if_known"] == "wbbasket.net" {
			sawRUDomainBypass = true
			break
		}
	}
	if !sawRUDomainBypass {
		t.Fatalf("expected routing.ru_bypassed with reason=ru_domain_ip and domain_if_known=wbbasket.net")
	}
	conflicts := findByEvent(lines, logging.EventRoutingRUIPConflict)
	if len(conflicts) != 2 {
		t.Fatalf("routing.ru_ip_conflict count = %d, want 2: %+v", len(conflicts), conflicts)
	}
	for _, rec := range conflicts {
		if str(t, rec, "level") != "DEBUG" {
			t.Fatalf("conflict log level = %q, want DEBUG", rec["level"])
		}
	}
}

func TestRUResolvedIPProtectionDisabledLogsLeak(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	off := false
	cfg := ruTestConfig("vless", "127.0.0.1:1080", &off)
	proc := rules.Process{PID: 661, Name: "curl.exe"}
	e, _ := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	wbIP := netip.MustParseAddr("185.53.177.15")
	e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(1, "wbbasket.net", 120, []netip.Addr{wbIP}))

	syn, _ := packet.BuildTCP(packet.V4(10, 0, 0, 10, 52100), packet.V4(185, 53, 177, 15, 443), 0x02)
	if res := e.HandlePacket(syn, Meta{}, true); res.Action != ActionModified {
		t.Fatalf("TCP to wbbasket.net IP with ruProtection=false = %v, want ActionModified", res.Action)
	}
	st := e.RUStats()
	if st.ViaProxyTotal != 1 || st.LastLeak == nil || st.LastLeak.Domain != "wbbasket.net" || st.LastLeak.Reason != "protection_disabled" {
		t.Fatalf("RUStats = %+v", st)
	}
	lines := readLogs(t, dir)
	warns := findByEvent(lines, logging.EventRoutingRUViaProxy)
	if len(warns) != 1 || str(t, warns[0], "domain_if_known") != "wbbasket.net" {
		t.Fatalf("routing.ru_via_proxy = %+v", warns)
	}
}

type bridgeClosedConn struct{ net.Conn }

func (bridgeClosedConn) BridgeClosed() bool { return true }

// TestBridgeSwapNeverMarksRelaysDeadOrTriggersFailover verifies that neither
// ErrBridgeNotRunning on dial nor an active connection closed by a local VLESS
// bridge restart/swap ever increments e.relays.dead or triggers failover.
func TestBridgeSwapNeverMarksRelaysDeadOrTriggersFailover(t *testing.T) {
	clk := &clock{t: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	pd := &pipeDial{next: make(chan net.Conn, 4)}
	e, _ := newEngine(t, testConfig(), fixedRes{}, pd, nil)
	t.Cleanup(e.Close)
	e.now = clk.now

	var none time.Time
	fo := failover.New(2, clk.now(), failover.Defaults, nil)

	// 1. Dial returns ErrBridgeNotRunning (direct and wrapped) -> Dead stays 0.
	for _, dialErr := range []error{vless.ErrBridgeNotRunning, errors.Join(vless.ErrBridgeNotRunning, errors.New("swap"))} {
		pd.fail = dialErr
		appSide, relaySide := net.Pipe()
		e.serveFlow(context.Background(), relaySide, &tcpFlow{proxy: config.Proxy{Name: "sub-p"}, created: clk.now()})
		_ = appSide.Close()
	}
	pd.fail = nil

	if h := e.RelayHealth("sub-p", none); h.Dead != 0 {
		t.Fatalf("ErrBridgeNotRunning incremented Dead: %+v", h)
	}

	// 2. Active relay closed because Ashgate stopped/swapped the local bridge
	// (BridgeClosed() == true) after app wrote bytes with 0 bytes back -> Dead stays 0.
	for i := 0; i < 4; i++ {
		near, far := net.Pipe()
		pd.next <- bridgeClosedConn{near}
		go func() {
			buf := make([]byte, 5)
			_, _ = io.ReadFull(far, buf)
			_ = far.Close()
		}()
		appSide, relaySide := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.serveFlow(context.Background(), relaySide, &tcpFlow{proxy: config.Proxy{Name: "sub-p"}, created: clk.now()})
		}()
		_, _ = appSide.Write([]byte("GET /"))
		_, _ = io.Copy(io.Discard, appSide)
		_ = appSide.Close()
		<-done
	}

	h := e.RelayHealth("sub-p", none)
	if h.Dead != 0 || h.Waiting != 0 {
		t.Fatalf("BridgeClosed relays marked dead/waiting: %+v", h)
	}

	// Feed RelayHealth into failover.Group: must NOT suspect or switch servers.
	clk.add(1 * time.Second)
	shouldCheck := fo.Observe(clk.now(), failover.Evidence{
		WaitingSince: h.WaitingSince,
		LastDead:     h.LastDead,
		LastGood:     h.LastGood,
		LastUse:      h.LastAsk,
	})
	if fo.Active != 0 || shouldCheck {
		t.Fatalf("bridge swap triggered failover: active=%d shouldCheck=%v", fo.Active, shouldCheck)
	}

	// 3. Contrast check: a genuine remote server dial failure STILL marks Dead=1.
	pd.fail = errors.New("VLESS: сервер отклонил соединение")
	appSide, relaySide := net.Pipe()
	e.serveFlow(context.Background(), relaySide, &tcpFlow{proxy: config.Proxy{Name: "sub-p"}, created: clk.now()})
	_ = appSide.Close()
	if h := e.RelayHealth("sub-p", none); h.Dead != 1 {
		t.Fatalf("real remote dial failure did not mark Dead=1: %+v", h)
	}
}

func TestProxiedAppYandexEncryptedDNSBlocked(t *testing.T) {
	inj := &memInj{}
	cfg := ruTestConfig("socks5", "127.0.0.1:1080", nil)
	proxied := fixedRes{p: rules.Process{PID: 4040, Name: "chrome.exe"}, ok: true}
	cfg.Rules = []config.Rule{{Process: "chrome.exe", Action: "proxy", Proxy: "p1"}}
	e, _ := newEngine(t, cfg, proxied, &fakeDial{}, inj)
	t.Cleanup(e.Close)

	// 1. Proxied app TCP Yandex DoH (77.88.8.8:443) must be blocked (RST + ActionDrop), NOT bypassed directly.
	synDoH, _ := packet.BuildTCP(packet.V4(10, 0, 0, 2, 47001), packet.V4(77, 88, 8, 8, 443), 0x02)
	if r := e.HandlePacket(synDoH, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("proxied app Yandex DoH TCP went %v, want ActionDrop", r.Action)
	}
	if inj.count() != 1 {
		t.Fatalf("expected 1 injected RST for proxied app Yandex DoH TCP, got %d", inj.count())
	}

	// 2. Proxied app UDP Yandex DoQ (77.88.8.1:443) must be dropped, NOT bypassed directly.
	udpDoQ, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, 47002), packet.V4(77, 88, 8, 1, 443), []byte("quic"))
	if r := e.HandlePacket(udpDoQ, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("proxied app Yandex DoQ UDP went %v, want ActionDrop", r.Action)
	}

	// 3. Proxied app Yandex DoT (77.88.8.8:853 TCP), IPv6 Yandex DoH (2a02:6b8::feed:0ff:443)
	// and RU DoT (77.88.55.60:853 TCP) must all be blocked.
	synDoT, _ := packet.BuildTCP(packet.V4(10, 0, 0, 2, 47003), packet.V4(77, 88, 8, 8, 853), 0x02)
	if r := e.HandlePacket(synDoT, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("proxied app Yandex DoT TCP went %v, want ActionDrop", r.Action)
	}
	synDoHv6, _ := packet.BuildTCP(packet.V6(net.ParseIP("2001:db8:1::2"), 47006), packet.V6(net.ParseIP("2a02:6b8::feed:0ff"), 443), 0x02)
	if r := e.HandlePacket(synDoHv6, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("proxied app Yandex DoH IPv6 TCP went %v, want ActionDrop", r.Action)
	}
	synRUDoT, _ := packet.BuildTCP(packet.V4(10, 0, 0, 2, 47004), packet.V4(77, 88, 55, 60, 853), 0x02)
	if r := e.HandlePacket(synRUDoT, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("proxied app RU DoT TCP went %v, want ActionDrop", r.Action)
	}

	st := e.RUStats()
	if !st.YandexDoHBlocked {
		t.Fatal("YandexDoHBlocked = false, want true")
	}
	if st.ProtectedCount != 0 {
		t.Fatalf("ProtectedCount = %d, want 0 (encrypted DNS must be blocked, not bypassed)", st.ProtectedCount)
	}

	// 4. Ordinary Russian HTTPS website (non-Yandex DNS RU IP on :443) MUST still bypass directly.
	synRUWeb, _ := packet.BuildTCP(packet.V4(10, 0, 0, 2, 47005), packet.V4(77, 88, 55, 60, 443), 0x02)
	if r := e.HandlePacket(synRUWeb, Meta{}, true); r.Action != ActionPass {
		t.Fatalf("ordinary RU HTTPS site went %v, want ActionPass", r.Action)
	}

	// 5. Toggling ruProtection false -> true invalidates an existing proxied UDP flow to Yandex DoQ.
	off := false
	cfgOff := ruTestConfig("socks5", "127.0.0.1:1080", &off)
	cfgOff.Rules = []config.Rule{{Process: "chrome.exe", Action: "proxy", Proxy: "p1"}}
	e2, _ := newEngine(t, cfgOff, proxied, &fakeDial{}, nil)
	t.Cleanup(e2.Close)
	doq := packet.V4(77, 88, 8, 8, 443)
	pktOff, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, 47009), doq, []byte("quic"))
	if r := e2.HandlePacket(pktOff, Meta{}, true); r.Action != ActionUDP || r.UDP == nil {
		t.Fatalf("ruProtection=false Yandex DoQ = %v, want ActionUDP", r.Action)
	}
	on := true
	cfgOn := ruTestConfig("socks5", "127.0.0.1:1080", &on)
	cfgOn.Rules = []config.Rule{{Process: "chrome.exe", Action: "proxy", Proxy: "p1"}}
	cfgOn.ApplyDefaults()
	if err := e2.Apply(cfgOn); err != nil {
		t.Fatal(err)
	}
	if r := e2.HandlePacket(pktOff, Meta{}, true); r.Action != ActionDrop {
		t.Fatalf("after Apply(ruProtection=true) Yandex DoQ = %v, want ActionDrop", r.Action)
	}
}

type ks06NoopInjector struct{}

func (ks06NoopInjector) InjectInbound([]byte, uint32, uint32) error { return nil }

func TestKS06RUResolvedIsolationAndSharedForeignCDN(t *testing.T) {
	ksTrue := true
	ruOn := true
	appA := rules.Process{PID: 701, Name: "appa.exe", Path: `C:\Apps\appa.exe`}
	appB := rules.Process{PID: 702, Name: "appb.exe", Path: `C:\Apps\appb.exe`}

	newKS06Config := func() *config.Config {
		return &config.Config{
			Proxies: []config.Proxy{{Name: "p1", Type: "socks5", Address: "127.0.0.1:1080"}},
			Rules: []config.Rule{
				{Process: appA.Path, Action: "proxy", Proxy: "p1", KillSwitch: &ksTrue},
				{Process: appB.Path, Action: "proxy", Proxy: "p1", KillSwitch: &ksTrue},
			},
			DNS:          config.DNS{Mode: "proxy", Servers: []string{"1.1.1.1:53"}},
			RUProtection: &ruOn,
		}
	}

	t.Run("CrossProcessDirectDNSIsolation", func(t *testing.T) {
		cfg := newKS06Config()
		near, far := net.Pipe()
		pd := &pipeDial{next: make(chan net.Conn, 1)}
		pd.next <- near

		res := newMapResolver()
		e, _ := newEngine(t, cfg, res, pd, nil)
		t.Cleanup(e.Close)
		e.SetInjector(ks06NoopInjector{})

		targetIP := netip.MustParseAddr("185.53.177.50")
		respPayload := buildDNSAnswerPacketWithTTL(1, "wbbasket.net", 300, []netip.Addr{targetIP})
		go func() {
			defer far.Close()
			var hdr [2]byte
			if _, err := io.ReadFull(far, hdr[:]); err != nil {
				return
			}
			qbuf := make([]byte, int(binary.BigEndian.Uint16(hdr[:])))
			if _, err := io.ReadFull(far, qbuf); err != nil {
				return
			}
			var out [2]byte
			binary.BigEndian.PutUint16(out[:], uint16(len(respPayload)))
			_, _ = far.Write(out[:])
			_, _ = far.Write(respPayload)
		}()

		appADNS := packet.V4(10, 0, 0, 10, 53000)
		flow := &udpFlow{
			app:   appADNS,
			orig:  packet.V4(1, 1, 1, 1, 53),
			relay: packet.V4(1, 1, 1, 1, 53),
			proxy: cfg.Proxies[0],
			proc:  appA,
			sys:   false,
			stat:  &ruleStat{},
		}
		if err := e.forwardDNSTCP(context.Background(), flow, dnsQuery(1, "wbbasket.net", 1)); err != nil {
			t.Fatalf("forwardDNSTCP: %v", err)
		}

		dst := packet.V4(185, 53, 177, 50, 443)

		// appA itself resolved wbbasket.net directly -> RU protection bypasses it.
		appATCP := packet.V4(10, 0, 0, 10, 53001)
		appAUDP := packet.V4(10, 0, 0, 10, 53002)
		res.set(appATCP, appA)
		res.set(appAUDP, appA)

		synA, _ := packet.BuildTCP(appATCP, dst, 0x02)
		if r := e.HandlePacket(synA, Meta{}, true); r.Action != ActionPass {
			t.Fatalf("appA TCP to own resolved RU IP = %v, want ActionPass", r.Action)
		}
		udpA, _ := packet.BuildUDP(appAUDP, dst, []byte("quic"))
		if r := e.HandlePacket(udpA, Meta{}, true); r.Action != ActionPass {
			t.Fatalf("appA UDP to own resolved RU IP = %v, want ActionPass", r.Action)
		}

		// appB never resolved wbbasket.net via DNS:53 -> must NOT inherit appA's bypass!
		appBTCP := packet.V4(10, 0, 0, 11, 53003)
		appBUDP := packet.V4(10, 0, 0, 11, 53004)
		res.set(appBTCP, appB)
		res.set(appBUDP, appB)

		synB, _ := packet.BuildTCP(appBTCP, dst, 0x02)
		if r := e.HandlePacket(synB, Meta{}, true); r.Action != ActionModified {
			t.Fatalf("appB TCP to appA-resolved IP = %v, want ActionModified (via proxy)", r.Action)
		}
		udpB, _ := packet.BuildUDP(appBUDP, dst, []byte("quic"))
		if r := e.HandlePacket(udpB, Meta{}, true); r.Action != ActionUDP {
			t.Fatalf("appB UDP to appA-resolved IP = %v, want ActionUDP (via proxy)", r.Action)
		}
	})

	t.Run("SharedForeignAnycastCDNNotBypassedEvenViaSystemDNS", func(t *testing.T) {
		cfg := newKS06Config()
		res := newMapResolver()
		e, _ := newEngine(t, cfg, res, &fakeDial{}, nil)
		t.Cleanup(e.Close)

		cfIP := netip.MustParseAddr("104.16.10.10")
		fastlyIP := netip.MustParseAddr("151.101.1.69")
		e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(10, "wbbasket.net", 300, []netip.Addr{cfIP}))
		e.noteDNSAnswer(buildDNSAnswerPacketWithTTL(11, "wbbasket.net", 300, []netip.Addr{fastlyIP}))

		cases := []struct {
			name string
			dst  packet.Addr
			port uint16
		}{
			{"cloudflare", packet.V4(104, 16, 10, 10, 443), 53100},
			{"fastly", packet.V4(151, 101, 1, 69, 443), 53110},
		}
		for _, tc := range cases {
			srcTCP := packet.V4(10, 0, 0, 12, tc.port)
			srcUDP := packet.V4(10, 0, 0, 12, tc.port+1)
			res.set(srcTCP, appB)
			res.set(srcUDP, appB)

			syn, _ := packet.BuildTCP(srcTCP, tc.dst, 0x02)
			if r := e.HandlePacket(syn, Meta{}, true); r.Action != ActionModified {
				t.Fatalf("appB TCP to %s (%s) = %v, want ActionModified (via proxy)", tc.name, tc.dst, r.Action)
			}
			udpPkt, _ := packet.BuildUDP(srcUDP, tc.dst, []byte("quic"))
			if r := e.HandlePacket(udpPkt, Meta{}, true); r.Action != ActionUDP {
				t.Fatalf("appB UDP to %s (%s) = %v, want ActionUDP (via proxy)", tc.name, tc.dst, r.Action)
			}
		}
	})
}
