package engine

import (
	"context"
	"io"
	"log/slog"
	"net"
	"runtime"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/dialer"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rules"
)

func BenchmarkHandlePacketDecisionDebugLog(b *testing.B) {
	dir := b.TempDir()
	if err := logging.Init(logging.Options{Dir: dir, Level: slog.LevelDebug}); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = logging.Close() })

	proc := rules.Process{PID: 4242, Started: 1700000000, Name: "direct.exe", Path: `C:\Apps\direct.exe`}
	logs, err := logbuf.New(100, "")
	if err != nil {
		b.Fatal(err)
	}
	e, err := New(testConfig(), Options{
		Resolver: fixedRes{p: proc, ok: true},
		Alloc:    &seqAlloc{},
		Dialer:   &fakeDial{},
		Logs:     logs,
		SkipSelf: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(e.Close)

	pkt, err := packet.BuildTCP(packet.V4(10, 0, 0, 9, 41001), packet.V4(93, 184, 216, 34, 443), 0x02)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt[19] = byte(i)
		e.HandlePacket(pkt, Meta{}, true)
	}
}

type directTaggedConn struct {
	net.Conn
	domain string
}

func (c directTaggedConn) Direct() bool   { return true }
func (c directTaggedConn) Domain() string { return c.domain }

type directDomainDialer struct {
	domain string
}

func (d directDomainDialer) DialTCP(context.Context, config.Proxy, string, uint16) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		_, _ = io.Copy(io.Discard, b)
		_ = b.Close()
	}()
	return directTaggedConn{Conn: a, domain: d.domain}, nil
}

func (d directDomainDialer) DialUDP(context.Context, config.Proxy) (dialer.Session, error) {
	return nil, io.EOF
}

// TestDirectDomainNonRUNotCountedAsRUBypassed verifies N22: a user-configured
// non-RU DirectDomain routed direct by the VLESS bridge must NOT increment
// RUStats.ProtectedCount or set RUBypassed=true.
func TestDirectDomainNonRUNotCountedAsRUBypassed(t *testing.T) {
	cfg := ruTestConfig("vless", "127.0.0.1:1080", nil)
	cfg.DirectDomains = []string{"example.com"}
	proc := rules.Process{PID: 601, Name: "curl.exe"}
	e, logs := newEngine(t, cfg, fixedRes{p: proc, ok: true}, directDomainDialer{domain: "example.com"}, nil)
	t.Cleanup(e.Close)

	src := packet.V4(10, 0, 0, 10, 46001)
	dst := packet.V4(93, 184, 216, 34, 443)
	syn, err := packet.BuildTCP(src, dst, 0x02)
	if err != nil {
		t.Fatal(err)
	}
	res := e.HandlePacket(syn, Meta{}, true)
	if res.Action != ActionModified {
		t.Fatalf("SYN action = %v, want ActionModified", res.Action)
	}

	e.mu.Lock()
	var flow *tcpFlow
	for _, f := range e.byAlloc {
		flow = f
		break
	}
	e.mu.Unlock()
	if flow == nil {
		t.Fatal("flow not created")
	}

	c1, c2 := net.Pipe()
	go func() {
		_, _ = c2.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
		_ = c2.Close()
	}()
	e.serveFlow(context.Background(), c1, flow)

	st := e.RUStats()
	if st.ProtectedCount != 0 {
		t.Fatalf("non-RU DirectDomain example.com incremented RUStats.ProtectedCount to %d, want 0", st.ProtectedCount)
	}
	for _, ev := range logs.Snapshot() {
		if ev.RUBypassed {
			t.Fatalf("non-RU DirectDomain example.com logged RUBypassed=true: %+v", ev)
		}
	}
}

// TestEngineMemorySoak checks whether repeated packet routing, direct/block
// cache fills, config reloads, and stats queries exhibit unbounded heap growth.
func TestEngineMemorySoak(t *testing.T) {
	proc := rules.Process{PID: 4242, Started: 1700000000, Name: "direct.exe", Path: `C:\Apps\direct.exe`}
	cfg := testConfig()
	e, logs := newEngine(t, cfg, fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	nowVal := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	e.now = func() time.Time { return nowVal }

	pkt, err := packet.BuildTCP(packet.V4(10, 0, 0, 9, 41001), packet.V4(93, 184, 216, 34, 443), 0x02)
	if err != nil {
		t.Fatal(err)
	}

	measure := func() uint64 {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return ms.HeapAlloc
	}

	var samples []uint64
	for round := 0; round < 5; round++ {
		for i := 0; i < 4000; i++ {
			pkt[18] = byte(i >> 8)
			pkt[19] = byte(i)
			e.HandlePacket(pkt, Meta{}, true)
		}
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		_ = e.RUStats()
		_ = logs.Snapshot()
		nowVal = nowVal.Add(3 * time.Minute)
		samples = append(samples, measure())
	}
	t.Logf("soak HeapAlloc bytes across 5 rounds: %v", samples)
	if samples[4] > samples[1]*2+512*1024 {
		t.Fatalf("suspected heap leak across soak rounds: %v", samples)
	}
}

func BenchmarkHandlePacketCachedDirectTCP(b *testing.B) {
	e, err := New(testConfig(), Options{
		Resolver: fixedRes{p: rules.Process{PID: 4242, Name: "direct.exe"}, ok: true},
		Alloc:    &seqAlloc{},
		Dialer:   &fakeDial{},
		SkipSelf: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(e.Close)
	src, dst := packet.V4(10, 0, 0, 9, 41001), packet.V4(93, 184, 216, 34, 443)
	syn, err := packet.BuildTCP(src, dst, 0x02)
	if err != nil {
		b.Fatal(err)
	}
	if res := e.HandlePacket(syn, Meta{}, false); res.Action != ActionPass {
		b.Fatalf("SYN action = %v", res.Action)
	}
	if _, ok := e.directTCP.get(tcpKey{Src: src, Dst: dst}); !ok {
		b.Fatal("direct decision was not cached")
	}
	ack, err := packet.BuildTCP(src, dst, 0x10)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if res := e.HandlePacket(ack, Meta{}, false); res.Action != ActionPass {
			b.Fatalf("ACK action = %v", res.Action)
		}
	}
}
