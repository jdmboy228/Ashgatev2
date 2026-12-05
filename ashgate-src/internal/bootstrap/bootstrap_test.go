package bootstrap

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDoH answers A queries for vps.example.net with 203.0.113.7 and
// everything else with an empty answer.
func fakeDoH(t *testing.T, hits *atomic.Int32, down *atomic.Bool) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		if down.Load() || req.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		body, _ := io.ReadAll(req.Body)
		var q dnsmessage.Message
		if err := q.Unpack(body); err != nil || len(q.Questions) != 1 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true},
			Questions: q.Questions,
		}
		qq := q.Questions[0]
		if qq.Name.String() == "vps.example.net." && qq.Type == dnsmessage.TypeA {
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: qq.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}},
			}}
		}
		out, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/dns-query"
}

func TestLookupCachesAndServesStale(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	url := fakeDoH(t, &hits, &down)
	r := New()
	r.SetServers([]string{url})
	now := time.Now()
	r.now = func() time.Time { return now }
	ctx := context.Background()

	ips, err := r.LookupIP(ctx, "VPS.example.net.")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("LookupIP = %v %v", ips, err)
	}
	if hits.Load() != 2 {
		t.Fatalf("%d DoH requests, want A and AAAA", hits.Load())
	}
	if _, err := r.LookupIP(ctx, "vps.example.net"); err != nil || hits.Load() != 2 {
		t.Fatalf("a fresh answer was asked again (%d requests, %v)", hits.Load(), err)
	}
	// TTL 60 s is raised to minTTL; past it, with the resolver down, the
	// old answer still serves.
	now = now.Add(minTTL + time.Second)
	down.Store(true)
	if ips, err := r.LookupIP(ctx, "vps.example.net"); err != nil || len(ips) != 1 {
		t.Fatalf("stale answer with the resolver down: %v %v", ips, err)
	}
	if _, err := r.LookupIP(ctx, "other.example.net"); err == nil {
		t.Fatal("an unknown name resolved with the resolver down")
	}
}

func TestLookupIPLiteralAndEmptyAnswer(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	r := New()
	r.SetServers([]string{fakeDoH(t, &hits, &down)})
	if ips, err := r.LookupIP(context.Background(), "198.51.100.4"); err != nil || len(ips) != 1 || hits.Load() != 0 {
		t.Fatalf("IP literal: %v %v (%d requests)", ips, err, hits.Load())
	}
	if _, err := r.LookupIP(context.Background(), "nothing.example.net"); err == nil {
		t.Fatal("a name without addresses resolved")
	}
}

func TestCacheFileSurvivesRestart(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	url := fakeDoH(t, &hits, &down)
	file := filepath.Join(t.TempDir(), "dnscache.json")
	a := New()
	a.SetServers([]string{url})
	a.SetFile(file)
	if _, err := a.LookupIP(context.Background(), "vps.example.net"); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	b := New()
	b.SetServers([]string{url})
	b.SetFile(file)
	b.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if ips, err := b.LookupIP(context.Background(), "vps.example.net"); err != nil || len(ips) != 1 {
		t.Fatalf("after a restart with every resolver down: %v %v", ips, err)
	}
}

func TestLookupDefensiveSliceCopy(t *testing.T) {
	var hits atomic.Int32
	var down atomic.Bool
	url := fakeDoH(t, &hits, &down)
	r := New()
	r.SetServers([]string{url})
	now := time.Now()
	r.now = func() time.Time { return now }
	ctx := context.Background()

	if _, err := r.LookupIP(ctx, "vps.example.net"); err != nil {
		t.Fatal(err)
	}

	// Mutating the slice returned on a fresh cache hit must not affect the cache.
	ips, err := r.LookupIP(ctx, "vps.example.net")
	if err != nil || len(ips) != 1 {
		t.Fatalf("fresh hit: %v %v", ips, err)
	}
	ips[0] = net.ParseIP("127.0.0.1")

	again, err := r.LookupIP(ctx, "vps.example.net")
	if err != nil || len(again) != 1 || !again[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("fresh cache was mutated: %v %v", again, err)
	}

	// Mutating the slice returned on a stale-cache fallback must not affect the cache.
	now = now.Add(minTTL + time.Second)
	down.Store(true)
	stale, err := r.LookupIP(ctx, "vps.example.net")
	if err != nil || len(stale) != 1 {
		t.Fatalf("stale hit: %v %v", stale, err)
	}
	stale[0] = net.ParseIP("127.0.0.2")

	staleAgain, err := r.LookupIP(ctx, "vps.example.net")
	if err != nil || len(staleAgain) != 1 || !staleAgain[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("stale cache was mutated: %v %v", staleAgain, err)
	}
}

func TestAskIPv4FirstOrdering(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var q dnsmessage.Message
		if err := q.Unpack(body); err != nil || len(q.Questions) != 1 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		qq := q.Questions[0]
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true},
			Questions: q.Questions,
		}
		switch qq.Type {
		case dnsmessage.TypeA:
			// Delay A slightly so AAAA finishes first.
			time.Sleep(15 * time.Millisecond)
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: qq.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}},
			}}
		case dnsmessage.TypeAAAA:
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: qq.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
			}}
		}
		out, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)

	r := New()
	r.SetServers([]string{srv.URL + "/dns-query"})
	ips, err := r.LookupIP(context.Background(), "dual.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 {
		t.Fatalf("got %d IPs (%v), want 2", len(ips), ips)
	}
	if ips[0].To4() == nil || !ips[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("expected IPv4 first, got %v", ips)
	}
	if ips[1].To4() != nil || !ips[1].Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("expected IPv6 second, got %v", ips)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAskPanicRecovery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var q dnsmessage.Message
		if err := q.Unpack(body); err != nil || len(q.Questions) != 1 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true},
			Questions: q.Questions,
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}},
			}},
		}
		out, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)

	r := New()
	r.client = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(req.Body)
			var q dnsmessage.Message
			if err := q.Unpack(body); err == nil && len(q.Questions) == 1 && q.Questions[0].Type == dnsmessage.TypeAAAA {
				panic("boom in AAAA query")
			}
			// Rewind body for forwarding to httptest server.
			req2, err := http.NewRequestWithContext(req.Context(), req.Method, srv.URL+"/dns-query", bytes.NewReader(body))
			if err != nil {
				return nil, err
			}
			req2.Header = req.Header.Clone()
			return http.DefaultTransport.RoundTrip(req2)
		}),
	}
	ips, _, err := r.ask(context.Background(), srv.URL+"/dns-query", "panic.example.net")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.9")) {
		t.Fatalf("ask with single panic = %v, %v", ips, err)
	}

	// Both queries panicking must not deadlock and must return an error.
	rAllPanic := New()
	rAllPanic.client = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			panic("boom in all queries")
		}),
	}
	if _, _, err := rAllPanic.ask(context.Background(), "https://127.0.0.1/dns-query", "panic.example.net"); err == nil {
		t.Fatal("expected error when both queries panic")
	}
}

func TestConcurrentStoreDoesNotRace(t *testing.T) {
	file := filepath.Join(t.TempDir(), "dnscache.json")
	r := New()
	r.SetFile(file)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := net.IPv4(203, 0, 113, byte(10+id))
			for j := 0; j < 10; j++ {
				r.store("host.example.net", []net.IP{ip}, minTTL)
			}
		}(i)
	}
	wg.Wait()
}
