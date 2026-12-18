package gui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/dialer"
	"ashgate/internal/engine"
	"ashgate/internal/logbuf"
	"ashgate/internal/packet"
	"ashgate/internal/rules"
	"ashgate/internal/vless"
)

type parsedSSEFrame struct {
	Event string
	ID    string
	Data  string
}

type sseClient struct {
	resp   *http.Response
	cancel context.CancelFunc
	frames chan parsedSSEFrame
	errCh  chan error
}

func dialSSE(t *testing.T, url, token string) (*sseClient, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	if token != "" {
		req.Header.Set(tokenHeader, token)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		return &sseClient{resp: resp, cancel: func() {}}, nil
	}
	sc := &sseClient{
		resp:   resp,
		cancel: cancel,
		frames: make(chan parsedSSEFrame, 128),
		errCh:  make(chan error, 1),
	}
	go func() {
		defer close(sc.frames)
		br := bufio.NewReader(resp.Body)
		var cur parsedSSEFrame
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				sc.errCh <- err
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if cur.Event != "" || cur.Data != "" || cur.ID != "" {
					sc.frames <- cur
					cur = parsedSSEFrame{}
				}
				continue
			}
			switch {
			case strings.HasPrefix(line, "event:"):
				cur.Event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "id:"):
				cur.ID = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
			case strings.HasPrefix(line, "data:"):
				part := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				if cur.Data == "" {
					cur.Data = part
				} else {
					cur.Data += "\n" + part
				}
			}
		}
	}()
	return sc, nil
}

func (s *sseClient) close() {
	if s == nil {
		return
	}
	s.cancel()
	if s.resp != nil && s.resp.Body != nil {
		_ = s.resp.Body.Close()
	}
}

func (s *sseClient) next(t *testing.T, timeout time.Duration) parsedSSEFrame {
	t.Helper()
	select {
	case f, ok := <-s.frames:
		if !ok {
			t.Fatalf("SSE stream closed unexpectedly")
		}
		return f
	case <-time.After(timeout):
		t.Fatalf("timed out after %v waiting for SSE frame", timeout)
		return parsedSSEFrame{}
	}
}

func (s *sseClient) nextEvent(t *testing.T, wantEvent string, timeout time.Duration) parsedSSEFrame {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out waiting for SSE event %q", wantEvent)
		}
		select {
		case f, ok := <-s.frames:
			if !ok {
				t.Fatalf("SSE stream closed while waiting for %q", wantEvent)
			}
			if f.Event == wantEvent {
				return f
			}
		case <-time.After(rem):
			t.Fatalf("timed out waiting for SSE event %q", wantEvent)
		}
	}
}

func postEventsView(t *testing.T, baseURL, token, subID, view string, unmatched bool) *http.Response {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"id":        subID,
		"view":      view,
		"unmatched": unmatched,
	})
	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/events/view", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set(tokenHeader, token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestEventsAuth(t *testing.T) {
	cfg := config.Default()
	cfg.AllowLocalTests = false
	logs, err := logbuf.New(64, "")
	if err != nil {
		t.Fatal(err)
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, logs, hooks{})
	defer c.shutdown()

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	// 1. No token -> 403
	sc, err := dialSSE(t, srv.URL+"/api/events?view=rules", "")
	if err != nil {
		t.Fatal(err)
	}
	if sc.resp.StatusCode != http.StatusForbidden {
		t.Fatalf("no token status = %d, want 403", sc.resp.StatusCode)
	}
	sc.close()

	// 2. Token in ?token=... alone -> 403
	sc, err = dialSSE(t, srv.URL+"/api/events?token="+c.token, "")
	if err != nil {
		t.Fatal(err)
	}
	if sc.resp.StatusCode != http.StatusForbidden {
		t.Fatalf("query token alone status = %d, want 403", sc.resp.StatusCode)
	}
	sc.close()

	// 3. Token in ?token=... together with valid header -> 403
	sc, err = dialSSE(t, srv.URL+"/api/events?view=rules&token="+c.token, c.token)
	if err != nil {
		t.Fatal(err)
	}
	if sc.resp.StatusCode != http.StatusForbidden {
		t.Fatalf("query token + header status = %d, want 403", sc.resp.StatusCode)
	}
	sc.close()

	// 4. authTest when AllowLocalTests is disabled -> 403
	sc, err = dialSSE(t, srv.URL+"/api/events?view=rules", c.testToken)
	if err != nil {
		t.Fatal(err)
	}
	if sc.resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled testToken status = %d, want 403", sc.resp.StatusCode)
	}
	sc.close()

	// 5. Valid authUI token -> 200 text/event-stream + init frame
	sc, err = dialSSE(t, srv.URL+"/api/events?view=rules", c.token)
	if err != nil {
		t.Fatal(err)
	}
	if sc.resp.StatusCode != http.StatusOK {
		t.Fatalf("authUI status = %d, want 200", sc.resp.StatusCode)
	}
	if ct := sc.resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	if cc := sc.resp.Header.Get("Cache-Control"); cc != "no-cache, no-store" {
		t.Fatalf("Cache-Control = %q, want no-cache, no-store", cc)
	}
	initFrame := sc.next(t, 2*time.Second)
	if initFrame.Event != "init" {
		t.Fatalf("first event = %q, want init", initFrame.Event)
	}
	var initData initPayload
	if err := json.Unmarshal([]byte(initFrame.Data), &initData); err != nil {
		t.Fatalf("unmarshal init: %v", err)
	}
	if initData.SubID == "" {
		t.Fatal("init missing subId")
	}

	// Unknown subId on POST /api/events/view -> 404
	r404 := postEventsView(t, srv.URL, c.token, "s-nonexistent", "proxies", false)
	_ = r404.Body.Close()
	if r404.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown subId status = %d, want 404", r404.StatusCode)
	}

	// Valid subId on POST /api/events/view -> 200 {"ok":true}
	r200 := postEventsView(t, srv.URL, c.token, initData.SubID, "proxies", false)
	body200, _ := io.ReadAll(r200.Body)
	_ = r200.Body.Close()
	if r200.StatusCode != http.StatusOK || !strings.Contains(string(body200), `"ok":true`) {
		t.Fatalf("valid view update = %d %s", r200.StatusCode, string(body200))
	}
	sc.close()

	// 6. Enable AllowLocalTests -> authTest gets 200 + init, and can POST /api/events/view
	c.mu.Lock()
	cfg2 := cloneCfg(c.cfg)
	cfg2.AllowLocalTests = true
	c.mu.Unlock()
	if err := c.replace(cfg2); err != nil {
		t.Fatal(err)
	}

	scTest, err := dialSSE(t, srv.URL+"/api/events?view=rules", c.testToken)
	if err != nil {
		t.Fatal(err)
	}
	if scTest.resp.StatusCode != http.StatusOK {
		t.Fatalf("enabled testToken status = %d, want 200", scTest.resp.StatusCode)
	}
	initTest := scTest.next(t, 2*time.Second)
	if initTest.Event != "init" {
		t.Fatalf("testToken first event = %q, want init", initTest.Event)
	}
	var initTestData initPayload
	if err := json.Unmarshal([]byte(initTest.Data), &initTestData); err != nil {
		t.Fatal(err)
	}
	rTestView := postEventsView(t, srv.URL, c.testToken, initTestData.SubID, "log", false)
	_ = rTestView.Body.Close()
	if rTestView.StatusCode != http.StatusOK {
		t.Fatalf("testToken POST /api/events/view status = %d, want 200", rTestView.StatusCode)
	}
	scTest.close()
}

func TestEventsSecretsMasked(t *testing.T) {
	secrets := []string{
		"SECRET_SOCKS_PASS_1",
		"SECRET_LOCAL_PASS_2",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?encryption=none&security=reality&type=xhttp&path=%2Fxhttp&mode=auto&sni=www.microsoft.com&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=deadbeef",
		"11111111-2222-3333-4444-555555555555",
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
		"deadbeef",
		"SECRET_BRIDGE_PUBPASS_3",
		"SECRET_SEALED_SUB_4",
	}

	cfg := config.Default()
	cfg.Proxies = []config.Proxy{
		{
			Name:      "s1",
			Type:      "socks5",
			Address:   "127.0.0.1:1080",
			Username:  "user1",
			Password:  "SECRET_SOCKS_PASS_1",
			LocalPass: "SECRET_LOCAL_PASS_2",
		},
		{
			Name:    "v1",
			Type:    "vless",
			Address: "198.51.100.1:443",
			Link:    "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?encryption=none&security=reality&type=xhttp&path=%2Fxhttp&mode=auto&sni=www.microsoft.com&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=deadbeef",
			VLESS: &vless.Params{
				UUID:        "11111111-2222-3333-4444-555555555555",
				Security:    "reality",
				SNI:         "www.microsoft.com",
				Fingerprint: "chrome",
				Network:     "xhttp",
				Path:        "/xhttp",
				Mode:        "auto",
				PublicKey:   "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
				ShortID:     "deadbeef",
			},
		},
		{
			Name: "sub1",
			Type: "vless",
			Sub: &config.Subscription{
				Sealed: "SECRET_SEALED_SUB_4",
				Host:   "example.com",
			},
		},
	}

	logs, err := logbuf.New(64, "")
	if err != nil {
		t.Fatal(err)
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, logs, hooks{})
	defer c.shutdown()
	c.hub.setSubBufCap(1)

	c.mu.Lock()
	c.bridgeSt["v1"] = vless.Status{Up: true, PubPass: "SECRET_BRIDGE_PUBPASS_3"}
	c.mu.Unlock()

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	assertNoSecrets := func(label, raw string) {
		t.Helper()
		for _, sec := range secrets {
			if strings.Contains(raw, sec) {
				t.Fatalf("%s leaked plaintext secret %q in payload: %s", label, sec, raw)
			}
		}
		if !strings.Contains(raw, config.MaskedSecret) {
			t.Fatalf("%s missing masked marker %q: %s", label, config.MaskedSecret, raw)
		}
	}

	sc, err := dialSSE(t, srv.URL+"/api/events?view=proxies", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.close()

	initFrame := sc.next(t, 2*time.Second)
	if initFrame.Event != "init" {
		t.Fatalf("first event = %q, want init", initFrame.Event)
	}
	assertNoSecrets("init", initFrame.Data)
	var initP initPayload
	if err := json.Unmarshal([]byte(initFrame.Data), &initP); err != nil {
		t.Fatal(err)
	}
	if initP.State.Bridges["v1"].PubPass != config.MaskedSecret {
		t.Fatalf("init bridge PubPass = %q, want masked", initP.State.Bridges["v1"].PubPass)
	}

	// Keep bridgeSt["v1"].PubPass populated across replaceConfigCtx so state
	// and resync deltas also exercise bridge PubPass masking.
	c.bridges.Close()
	c.bridges = nil

	// Mutate config via replaceConfigCtx -> must emit masked state delta.
	nextCfg := cloneCfg(cfg)
	maskProxySecrets(nextCfg)
	nextCfg.Proxies[0].Address = "127.0.0.1:1081"
	if err := c.replaceConfigCtx(context.Background(), nextCfg, nil, false); err != nil {
		t.Fatal(err)
	}
	stateFrame := sc.nextEvent(t, "state", 2*time.Second)
	assertNoSecrets("state", stateFrame.Data)

	var sv stateView
	if err := json.Unmarshal([]byte(stateFrame.Data), &sv); err != nil {
		t.Fatal(err)
	}
	if !sv.EventsSame || sv.Events != nil {
		t.Fatalf("state delta should have Events=nil, EventsSame=true; got Events=%v EventsSame=%v", sv.Events, sv.EventsSame)
	}
	if sv.Bridges["v1"].PubPass != config.MaskedSecret {
		t.Fatalf("bridge PubPass = %q, want masked", sv.Bridges["v1"].PubPass)
	}

	// Trigger resync via overflow on subBufCap = 1 (use a fresh paused connection).
	pauseReady := make(chan struct{})
	sc2, err := dialSSE(t, srv.URL+"/api/events?view=proxies", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer sc2.close()
	_ = sc2.next(t, 2*time.Second) // init
	close(pauseReady)
	<-pauseReady

	// Flood the hub directly through sub.send to guarantee overflow on subBufCap=1.
	c.hub.mu.Lock()
	for _, sub := range c.hub.subs {
		sub.send(sseFrame{event: "log", id: 1, data: []byte(`{"generation":1,"clear":false,"append":[]}`)})
		sub.send(sseFrame{event: "log", id: 2, data: []byte(`{"generation":2,"clear":false,"append":[]}`)})
		sub.send(sseFrame{event: "log", id: 3, data: []byte(`{"generation":3,"clear":false,"append":[]}`)})
	}
	c.hub.mu.Unlock()

	resyncFrame := sc2.nextEvent(t, "resync", 2*time.Second)
	assertNoSecrets("resync", resyncFrame.Data)
}

func TestEventsLogDeltaAndOverflowResync(t *testing.T) {
	logs, err := logbuf.New(500, "")
	if err != nil {
		t.Fatal(err)
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), logs, hooks{})
	defer c.shutdown()
	c.hub.setSubBufCap(2)

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	sc, err := dialSSE(t, srv.URL+"/api/events?view=log", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.close()

	initF := sc.next(t, 2*time.Second)
	if initF.Event != "init" {
		t.Fatalf("first event = %q, want init", initF.Event)
	}

	// Single log entry -> incremental log delta with ONLY that entry.
	logs.Add(logbuf.Event{Process: "one.exe", Proto: "TCP", Dest: "1.1.1.1:443", Via: "direct", Status: "open"})
	f1 := sc.nextEvent(t, "log", 2*time.Second)
	var lp1 logPayload
	if err := json.Unmarshal([]byte(f1.Data), &lp1); err != nil {
		t.Fatal(err)
	}
	if lp1.Clear || len(lp1.Append) != 1 || lp1.Append[0].Process != "one.exe" || lp1.Generation != 1 {
		t.Fatalf("unexpected first log delta: %+v", lp1)
	}

	// Second entry -> incremental delta with ONLY the second entry (does not repeat one.exe).
	logs.Add(logbuf.Event{Process: "two.exe", Proto: "UDP", Dest: "8.8.8.8:53", Via: "proxy", Status: "open"})
	f2 := sc.nextEvent(t, "log", 2*time.Second)
	var lp2 logPayload
	if err := json.Unmarshal([]byte(f2.Data), &lp2); err != nil {
		t.Fatal(err)
	}
	if lp2.Clear || len(lp2.Append) != 1 || lp2.Append[0].Process != "two.exe" || lp2.Generation != 2 {
		t.Fatalf("unexpected second log delta: %+v", lp2)
	}

	// Clear -> clear=true.
	logs.Clear()
	fClear := sc.nextEvent(t, "log", 2*time.Second)
	var lpClear logPayload
	if err := json.Unmarshal([]byte(fClear.Data), &lpClear); err != nil {
		t.Fatal(err)
	}
	if !lpClear.Clear || len(lpClear.Append) != 0 {
		t.Fatalf("unexpected clear delta: %+v", lpClear)
	}
	sc.close()

	// Now test slow reader + 200 logbuf.Add calls with subBufCap=2:
	// Use a raw HTTP request with a blocking writer to pause the SSE reader deterministically.
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	// Wrap a ResponseWriter around a pipe that stalls after init so the writer goroutine pauses
	// while logbuf.Add floods 200 events.
	gate := make(chan struct{})
	stallW := &stallingSSEWriter{
		header:    http.Header{},
		pw:        pw,
		stallOn:   2, // stall on 2nd write (after init)
		gate:      gate,
		firstDone: make(chan struct{}),
	}
	req := httptest.NewRequest(http.MethodGet, "/api/events?view=log", nil)
	req.Host = "127.0.0.1:5000"
	req.Header.Set(tokenHeader, c.token)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req = req.WithContext(ctx)

	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		c.Handler().ServeHTTP(stallW, req)
	}()

	// Drain init frame from pipe.
	initReadDone := make(chan struct{})
	go func() {
		defer close(initReadDone)
		br := bufio.NewReader(pr)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if strings.TrimRight(line, "\r\n") == "" {
				return
			}
		}
	}()
	select {
	case <-stallW.firstDone:
	case <-time.After(2 * time.Second):
		t.Fatal("init write did not complete")
	}
	<-initReadDone

	// Push 1 event to trigger the 2nd write (which blocks on gate), then flood 200 events.
	// Note: even if logLoop coalesces, subBufCap=2 overflows across multiple batches or state wakes.
	startFlood := time.Now()
	for i := 0; i < 200; i++ {
		logs.Add(logbuf.Event{
			Process: fmt.Sprintf("flood-%d.exe", i),
			Proto:   "TCP",
			Dest:    "1.1.1.1:443",
			Via:     "direct",
			Status:  "open",
		})
		// Also emit a state wake periodically so >subBufCap frames hit sub.send even if coalesced.
		if i%20 == 0 {
			c.hub.broadcast("log", logPayload{Generation: uint64(1000 + i), Append: []eventView{}}, nil)
		}
	}
	floodElapsed := time.Since(startFlood)
	if floodElapsed >= 20*time.Millisecond {
		t.Fatalf("logbuf.Add flood took %v, want < 20ms (must never block)", floodElapsed)
	}

	// Resume the stalled writer and verify we receive resync with fresh state.
	close(gate)
	br := bufio.NewReader(pr)
	gotResync := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !gotResync {
		var evName, data string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("pipe read err: %v", err)
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			if strings.HasPrefix(line, "event:") {
				evName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
		if evName == "resync" {
			var rp resyncPayload
			if err := json.Unmarshal([]byte(data), &rp); err != nil {
				t.Fatalf("unmarshal resync: %v", err)
			}
			if len(rp.State.Events) == 0 {
				t.Fatal("resync state had 0 events")
			}
			gotResync = true
		}
	}
	if !gotResync {
		t.Fatal("did not receive resync event after buffer overflow")
	}
	cancel()
	_ = pw.Close()
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("handler did not exit after cancel")
	}
}

type stallingSSEWriter struct {
	header    http.Header
	pw        *io.PipeWriter
	stallOn   int
	writes    atomic.Int32
	gate      chan struct{}
	firstDone chan struct{}
	onceFirst sync.Once
}

func (w *stallingSSEWriter) Header() http.Header { return w.header }
func (w *stallingSSEWriter) WriteHeader(int)     {}
func (w *stallingSSEWriter) Flush()              {}
func (w *stallingSSEWriter) Write(p []byte) (int, error) {
	n := int(w.writes.Add(1))
	if n >= w.stallOn {
		<-w.gate
	}
	written, err := w.pw.Write(p)
	if n == 1 {
		w.onceFirst.Do(func() { close(w.firstDone) })
	}
	return written, err
}

func TestEventsShutdownDoesNotHang(t *testing.T) {
	logs, err := logbuf.New(64, "")
	if err != nil {
		t.Fatal(err)
	}
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), logs, hooks{})

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	const conns = 4
	clients := make([]*sseClient, conns)
	for i := 0; i < conns; i++ {
		sc, err := dialSSE(t, srv.URL+"/api/events?view=rules", c.token)
		if err != nil {
			t.Fatal(err)
		}
		defer sc.close()
		f := sc.next(t, 2*time.Second)
		if f.Event != "init" {
			t.Fatalf("conn %d event = %q, want init", i, f.Event)
		}
		clients[i] = sc
	}

	start := time.Now()
	c.shutdown()
	if el := time.Since(start); el > 500*time.Millisecond {
		t.Fatalf("c.shutdown() took %v with %d open SSE streams, want < 500ms", el, conns)
	}

	// All open SSE HTTP handlers must exit quickly once hub.done closes.
	for i, sc := range clients {
		select {
		case _, ok := <-sc.frames:
			if ok {
				// Drain any trailing frame then expect closure.
				select {
				case _, ok2 := <-sc.frames:
					if ok2 {
						t.Fatalf("conn %d stayed open after shutdown", i)
					}
				case <-time.After(500 * time.Millisecond):
					t.Fatalf("conn %d did not close within 500ms", i)
				}
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("conn %d did not close within 500ms", i)
		}
	}
}

type testSeqAlloc struct {
	mu   sync.Mutex
	next uint16
}

func (a *testSeqAlloc) Reserve(int) (uint16, func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.next == 0 {
		a.next = 40000
	}
	p := a.next
	a.next++
	return p, func() {}, nil
}

type testDummyDialer struct{}

func (testDummyDialer) DialTCP(context.Context, config.Proxy, string, uint16) (net.Conn, error) {
	return nil, context.DeadlineExceeded
}
func (testDummyDialer) DialUDP(context.Context, config.Proxy) (dialer.Session, error) {
	return nil, dialer.ErrUDPUnsupported
}

type testPortResolver struct {
	byPort map[uint16]rules.Process
}

func (r testPortResolver) Lookup(_ uint8, src packet.Addr) (rules.Process, bool) {
	p, ok := r.byPort[src.Port]
	return p, ok
}

type testEngineSession struct {
	eng     *engine.Engine
	running atomic.Bool
}

func (s *testEngineSession) Running() bool                     { return s.running.Load() }
func (s *testEngineSession) TrafficStamp() engine.TrafficStamp { return s.eng.TrafficStamp() }
func (s *testEngineSession) GlobalTraffic(details bool, buf []engine.GlobalProcess) engine.GlobalTraffic {
	return s.eng.GlobalTraffic(details, buf)
}
func (s *testEngineSession) RuleTrafficSnapshot() engine.RuleTrafficSnap {
	return s.eng.RuleTrafficSnapshot()
}
func (s *testEngineSession) RUStats() engine.RUStats { return s.eng.RUStats() }
func (s *testEngineSession) SystemDNSHealth() engine.SystemDNSHealth {
	return s.eng.SystemDNSHealth()
}
func (s *testEngineSession) DirectSince(gen uint64) ([]engine.DirectProc, []logbuf.Event, uint64, bool) {
	return s.eng.DirectSince(gen)
}
func (s *testEngineSession) SetOnDirectChange(fn func()) { s.eng.SetOnDirectChange(fn) }
func (s *testEngineSession) SetOnFlowChange(fn func())   { s.eng.SetOnFlowChange(fn) }
func (s *testEngineSession) RuleStats() map[string]engine.RuleStat {
	return s.eng.RuleStats()
}
func (s *testEngineSession) AutoMatches() []engine.AutoMatch { return s.eng.AutoMatches() }

func TestEventsRuleTrafficParityAndGating(t *testing.T) {
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{
		{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"},
	}
	on := true
	cfg.Rules = []config.Rule{
		{Enabled: &on, Process: "app.exe", Companions: []string{"helper.exe"}, Action: "proxy", Proxy: "socks"},
		{Enabled: &on, Process: "idle.exe", Action: "proxy", Proxy: "socks"},
	}
	cfg.DNS = config.DNS{Mode: "original"}

	logs, err := logbuf.New(200, "")
	if err != nil {
		t.Fatal(err)
	}
	res := testPortResolver{
		byPort: map[uint16]rules.Process{
			41001: {Name: "app.exe", Path: `C:\Apps\app.exe`, PID: 1001},
			41002: {Name: "helper.exe", Path: `C:\Apps\helper.exe`, PID: 1002, PPID: 1001},
		},
	}
	eng, err := engine.New(cfg, engine.Options{
		Resolver: res,
		Alloc:    &testSeqAlloc{},
		Dialer:   testDummyDialer{},
		Logs:     logs,
		SkipSelf: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	sess := &testEngineSession{eng: eng}
	sess.running.Store(true)

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, logs, hooks{})
	c.sseSessOverride = func() sseSession { return sess }
	defer c.shutdown()

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	injectTraffic := func(port uint16, payloadLen int) {
		pkt, err := packet.BuildUDP(
			packet.V4(10, 0, 0, 2, port),
			packet.V4(1, 2, 3, 4, 3478),
			bytes.Repeat([]byte("a"), payloadLen),
		)
		if err != nil {
			t.Fatal(err)
		}
		if res := eng.HandlePacket(pkt, engine.Meta{}, true); res.Action != engine.ActionUDP {
			t.Fatalf("HandlePacket action = %v, want ActionUDP", res.Action)
		}
	}

	sc, err := dialSSE(t, srv.URL+"/api/events?view=rules", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.close()

	initF := sc.next(t, 2*time.Second)
	if initF.Event != "init" {
		t.Fatalf("first event = %q, want init", initF.Event)
	}
	var initData initPayload
	if err := json.Unmarshal([]byte(initF.Data), &initData); err != nil {
		t.Fatal(err)
	}

	// 1. Inject periodic traffic for 2600 ms while on view=rules (visible=true):
	// matches 0.9.26 cadence — cumulative bytes update every 500 ms (~2 Hz, 3..7 events),
	// while rates recompute once per rateEvery (1 s, 1..3 distinct non-zero values).
	stopInject := make(chan struct{})
	var injectWg sync.WaitGroup
	injectWg.Add(1)
	go func() {
		defer injectWg.Done()
		tk := time.NewTicker(80 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopInject:
				return
			case <-tk.C:
				injectTraffic(41001, 512)
				injectTraffic(41002, 256)
			}
		}
	}()

	var events []ruleTrafficEvent
	collectUntil := time.Now().Add(2600 * time.Millisecond)
	for time.Now().Before(collectUntil) {
		select {
		case f := <-sc.frames:
			if f.Event == "rule_traffic" {
				var ev ruleTrafficEvent
				if err := json.Unmarshal([]byte(f.Data), &ev); err != nil {
					t.Fatal(err)
				}
				events = append(events, ev)
			}
		case <-time.After(time.Until(collectUntil)):
		}
	}
	close(stopInject)
	injectWg.Wait()

	if len(events) < 3 || len(events) > 7 {
		t.Fatalf("received %d rule_traffic events in 2600ms, want 3..7 (~2 Hz, 500ms tick)", len(events))
	}
	sawHelper := false
	var lastAppUp int64
	var lastRate int64
	upChanges := 0
	rateChanges := 0
	for _, ev := range events {
		if _, hasIdle := ev.Rules["idle.exe"]; hasIdle {
			t.Fatalf("idle.exe included in rule_traffic delta when unchanged: %+v", ev.Rules)
		}
		if r, ok := ev.Rules["app.exe"]; ok {
			if r.Up != lastAppUp {
				upChanges++
				lastAppUp = r.Up
			}
			if r.UpRate > 0 && r.UpRate != lastRate {
				rateChanges++
				lastRate = r.UpRate
			}
			if p, ok := r.Procs[`c:\apps\helper.exe`]; ok && p.Up > 0 {
				sawHelper = true
			}
		}
	}
	if !sawHelper {
		t.Fatalf("never saw helper.exe sub-process delta in rule_traffic: %+v", events)
	}
	if upChanges < 3 {
		t.Fatalf("app.exe Up changed only %d times in 2600ms, want >= 3 (~500ms cadence)", upChanges)
	}
	if rateChanges < 1 || rateChanges > 3 {
		t.Fatalf("app.exe non-zero UpRate changed %d times in 2600ms, want 1..3 (1s rateEvery cadence)", rateChanges)
	}
	if upChanges >= 4 && rateChanges >= upChanges {
		t.Fatalf("UpRate changed %d times vs Up %d times; rate should recompute once per 1s, not every 500ms", rateChanges, upChanges)
	}

	// 2. Stop traffic -> verify final total bytes arrive without loss, rates decay to 0, then silence.
	wantFinalUp := eng.RuleStats()["app.exe"].Up
	var zeroRateSeen bool
	decayDeadline := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(decayDeadline) {
		select {
		case f := <-sc.frames:
			if f.Event == "rule_traffic" {
				var ev ruleTrafficEvent
				if err := json.Unmarshal([]byte(f.Data), &ev); err != nil {
					t.Fatal(err)
				}
				if r, ok := ev.Rules["app.exe"]; ok {
					lastAppUp = r.Up
					if r.UpRate == 0 && r.DownRate == 0 {
						p := r.Procs[`c:\apps\helper.exe`]
						if p.UpRate == 0 && p.DownRate == 0 {
							zeroRateSeen = true
						}
					}
				}
			}
		case <-time.After(400 * time.Millisecond):
			if zeroRateSeen {
				goto decayed
			}
		}
	}
decayed:
	if !zeroRateSeen {
		t.Fatal("rates did not decay to 0 after traffic stopped")
	}
	if lastAppUp != wantFinalUp {
		t.Fatalf("final delivered app.exe Up = %d, want %d (final value lost)", lastAppUp, wantFinalUp)
	}

	// Drain any straggler frames and confirm silence over 1250ms (>1 full tick).
	drainSSE(sc.frames)
	silenceDeadline := time.Now().Add(1250 * time.Millisecond)
	for time.Now().Before(silenceDeadline) {
		select {
		case f := <-sc.frames:
			if f.Event == "rule_traffic" {
				t.Fatalf("unexpected rule_traffic while idle: %s", f.Data)
			}
		case <-time.After(time.Until(silenceDeadline)):
		}
	}

	// 3. Switch to view=proxies -> inject traffic over 1250ms (>1 full tick) -> verify 0 rule_traffic events.
	resp := postEventsView(t, srv.URL, c.token, initData.SubID, "proxies", false)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("switch to proxies status = %d", resp.StatusCode)
	}
	time.Sleep(50 * time.Millisecond)
	drainSSE(sc.frames)

	for i := 0; i < 6; i++ {
		injectTraffic(41001, 256)
		time.Sleep(210 * time.Millisecond)
	}
	for {
		select {
		case f := <-sc.frames:
			if f.Event == "rule_traffic" {
				t.Fatalf("received rule_traffic while on proxies view: %s", f.Data)
			}
		default:
			goto checkedProxies
		}
	}
checkedProxies:

	// 4. Switch back to view=rules, then hide window (tray) -> inject traffic over 1250ms -> verify 0 rule_traffic events.
	resp2 := postEventsView(t, srv.URL, c.token, initData.SubID, "rules", false)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("switch to rules status = %d", resp2.StatusCode)
	}
	c.setWindowVisible(false)
	time.Sleep(50 * time.Millisecond)
	drainSSE(sc.frames)

	for i := 0; i < 6; i++ {
		injectTraffic(41001, 256)
		time.Sleep(210 * time.Millisecond)
	}
	for {
		select {
		case f := <-sc.frames:
			if f.Event == "rule_traffic" {
				t.Fatalf("received rule_traffic while hidden in tray: %s", f.Data)
			}
		default:
			return
		}
	}
}

func drainSSE(ch chan parsedSSEFrame) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func TestEventsDirectAndAliveGating(t *testing.T) {
	oldSnap := snapshotProcs
	defer func() { snapshotProcs = oldSnap }()

	var procAlive atomic.Bool
	snapshotProcs = func() []rules.Process {
		if procAlive.Load() {
			return []rules.Process{{Name: "app.exe", Path: `C:\Apps\app.exe`, PID: 2001}}
		}
		return nil
	}

	cfg := config.Default()
	cfg.Proxies = []config.Proxy{
		{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"},
	}
	on := true
	cfg.Rules = []config.Rule{
		{Enabled: &on, Process: "app.exe", Action: "proxy", Proxy: "socks"},
	}
	cfg.DNS = config.DNS{Mode: "original"}

	logs, err := logbuf.New(100, "")
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(cfg, engine.Options{
		Resolver: testPortResolver{byPort: map[uint16]rules.Process{
			42001: {Name: "other.exe", Path: `C:\Other\other.exe`, PID: 3001},
		}},
		Alloc:    &testSeqAlloc{},
		Dialer:   testDummyDialer{},
		Logs:     logs,
		SkipSelf: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	sess := &testEngineSession{eng: eng}
	sess.running.Store(true)

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, logs, hooks{})
	c.hub.setIntervals(50*time.Millisecond, 0, 0)
	c.sseSessOverride = func() sseSession { return sess }
	eng.SetOnDirectChange(c.hub.wakeDirect)
	defer c.shutdown()

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	// Subscribe on view=rules -> gets alive updates only when processes change.
	scRules, err := dialSSE(t, srv.URL+"/api/events?view=rules", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer scRules.close()
	_ = scRules.next(t, 2*time.Second) // init

	af1 := scRules.nextEvent(t, "alive", 2*time.Second)
	var ap1 alivePayload
	if err := json.Unmarshal([]byte(af1.Data), &ap1); err != nil {
		t.Fatal(err)
	}
	if ap1.Alive["app.exe"] {
		t.Fatalf("expected app.exe false initially, got %+v", ap1.Alive)
	}

	// Idle with unchanged processes -> 0 alive events over 200ms.
	time.Sleep(200 * time.Millisecond)
	drainAliveCount := 0
	for {
		select {
		case f := <-scRules.frames:
			if f.Event == "alive" {
				drainAliveCount++
			}
		default:
			goto checkedIdleAlive
		}
	}
checkedIdleAlive:
	if drainAliveCount != 0 {
		t.Fatalf("idle aliveLoop sent %d redundant alive events, want 0", drainAliveCount)
	}

	// Force alive scan to detect app.exe running.
	procAlive.Store(true)
	c.mu.Lock()
	c.aliveAt = time.Time{}
	c.mu.Unlock()
	af2 := scRules.nextEvent(t, "alive", 2*time.Second)
	var ap2 alivePayload
	if err := json.Unmarshal([]byte(af2.Data), &ap2); err != nil {
		t.Fatal(err)
	}
	if !ap2.Alive["app.exe"] {
		t.Fatalf("expected app.exe true after launch, got %+v", ap2.Alive)
	}

	// Unmatched direct traffic: scRules must NOT receive direct events;
	// subscriber switching to view=log&unmatched=1 receives immediate direct snapshot + deltas.
	pkt, err := packet.BuildUDP(packet.V4(10, 0, 0, 2, 42001), packet.V4(8, 8, 4, 4, 53), []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	_ = eng.HandlePacket(pkt, engine.Meta{}, true)

	time.Sleep(50 * time.Millisecond)
	for {
		select {
		case f := <-scRules.frames:
			if f.Event == "direct" {
				t.Fatalf("rules view received direct event: %s", f.Data)
			}
		default:
			goto openLogSub
		}
	}
openLogSub:
	scLog, err := dialSSE(t, srv.URL+"/api/events?view=log&unmatched=0", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer scLog.close()
	initLog := scLog.next(t, 2*time.Second)
	var initLogData initPayload
	if err := json.Unmarshal([]byte(initLog.Data), &initLogData); err != nil {
		t.Fatal(err)
	}
	if initLogData.Direct != nil {
		t.Fatalf("expected nil Direct when unmatched=0, got %+v", initLogData.Direct)
	}

	// Switch to view=log & unmatched=1 -> immediate direct snapshot pushed.
	resp := postEventsView(t, srv.URL, c.token, initLogData.SubID, "log", true)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("switch to log unmatched status = %d", resp.StatusCode)
	}
	df := scLog.nextEvent(t, "direct", 2*time.Second)
	var dp directPayload
	if err := json.Unmarshal([]byte(df.Data), &dp); err != nil {
		t.Fatal(err)
	}
	if !dp.Clear || len(dp.Procs) == 0 || len(dp.Append) == 0 {
		t.Fatalf("expected populated immediate direct snapshot, got %+v", dp)
	}
}

func TestEventsRaceStress(t *testing.T) {
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{
		{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080", Password: "p"},
	}
	on := true
	cfg.Rules = []config.Rule{
		{Enabled: &on, Process: "app.exe", Action: "proxy", Proxy: "socks"},
	}
	cfg.DNS = config.DNS{Mode: "original"}

	logs, err := logbuf.New(256, "")
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(cfg, engine.Options{
		Resolver: testPortResolver{byPort: map[uint16]rules.Process{
			43001: {Name: "app.exe", Path: `C:\Apps\app.exe`, PID: 4001},
		}},
		Alloc:    &testSeqAlloc{},
		Dialer:   testDummyDialer{},
		Logs:     logs,
		SkipSelf: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	sess := &testEngineSession{eng: eng}
	sess.running.Store(true)

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, logs, hooks{})
	c.hub.setIntervals(25*time.Millisecond, 15*time.Millisecond, 25*time.Millisecond)
	c.sseSessOverride = func() sseSession { return sess }
	eng.SetOnDirectChange(c.hub.wakeDirect)
	eng.SetOnFlowChange(c.notifyTray)

	var trayCalls atomic.Int64
	c.setTrayNotify(func() { trayCalls.Add(1) })

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	var wg sync.WaitGroup
	// Concurrent SSE clients connecting, switching views, and disconnecting.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			views := []string{"rules", "proxies", "log", "settings", "hidden"}
			for iter := 0; ctx.Err() == nil; iter++ {
				sc, err := dialSSE(t, srv.URL+"/api/events?view="+views[(id+iter)%len(views)], c.token)
				if err != nil {
					return
				}
				if sc.resp.StatusCode == http.StatusOK {
					select {
					case f, ok := <-sc.frames:
						if ok && f.Event == "init" {
							var initD initPayload
							if json.Unmarshal([]byte(f.Data), &initD) == nil && initD.SubID != "" {
								r := postEventsView(t, srv.URL, c.token, initD.SubID, views[(id+iter+1)%len(views)], iter%2 == 0)
								_ = r.Body.Close()
							}
						}
					case <-ctx.Done():
					}
				}
				sc.close()
			}
		}(i)
	}

	// Concurrent log additions.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			logs.Add(logbuf.Event{Process: "stress.exe", Proto: "TCP", Dest: "1.1.1.1:443", Via: "socks", Status: "open"})
			if i%25 == 0 {
				logs.Clear()
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// Concurrent config saves & visibility toggles.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			next := cloneCfg(cfg)
			if i%2 == 0 {
				next.UI.Theme = "light"
			} else {
				next.UI.Theme = "dark"
			}
			_ = c.replaceConfigCtx(context.Background(), next, nil, false)
			c.setWindowVisible(i%3 != 0)
			c.notifyTray()
			time.Sleep(10 * time.Millisecond)
		}
	}()

	// Concurrent traffic injections.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			pkt, err := packet.BuildUDP(
				packet.V4(10, 0, 0, 2, uint16(43001)),
				packet.V4(1, 2, 3, 4, 3478),
				[]byte("stress-payload"),
			)
			if err == nil {
				_ = eng.HandlePacket(pkt, engine.Meta{}, true)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	<-ctx.Done()
	wg.Wait()
	c.shutdown()

	if c.hub.hasSubscribers() {
		t.Fatal("hub still has subscribers after shutdown")
	}
	_ = strconv.FormatInt(trayCalls.Load(), 10)
}

func TestEventsTrayThrottle(t *testing.T) {
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	defer c.shutdown()

	var calls atomic.Int64
	c.setTrayNotify(func() { calls.Add(1) })

	// Burst of flow-change notifications over 100ms should coalesce to at most 2 calls (1 immediate + 1 trailing).
	for i := 0; i < 20; i++ {
		c.notifyTray()
		time.Sleep(5 * time.Millisecond)
	}
	if got := calls.Load(); got < 1 || got > 2 {
		t.Fatalf("throttled notifyTray burst calls = %d, want 1..2", got)
	}
	before := calls.Load()
	c.notifyTrayNow()
	if got := calls.Load(); got != before+1 {
		t.Fatalf("notifyTrayNow did not fire immediately: before=%d after=%d", before, got)
	}
}

// TestEventsVisibleNotTrappedByEarlyHide guards against the Windows startup
// regression where WM_SIZE fired before ShowWindow, calling
// setWindowVisible(false) and leaving c.hidden=true even after hooks.visible()
// reported true — freezing aliveLoop and refreshAlive for the whole session.
func TestEventsVisibleNotTrappedByEarlyHide(t *testing.T) {
	oldSnap := snapshotProcs
	snapshotProcs = func() []rules.Process {
		return []rules.Process{
			{Name: "ashgate-e2e-servers.exe", Path: `C:\e2e\ashgate-e2e-servers.exe`, PID: 4242},
		}
	}
	t.Cleanup(func() { snapshotProcs = oldSnap })

	var onScreen atomic.Bool
	onScreen.Store(false)

	cfg := config.Default()
	on := true
	cfg.Rules = []config.Rule{
		{Enabled: &on, Process: `C:\e2e\ashgate-e2e-client.exe`, Action: "direct"},
		{Enabled: &on, Process: `C:\e2e\ashgate-e2e-servers.exe`, Action: "direct"},
	}

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{
		visible: func() bool { return onScreen.Load() },
	})
	defer c.shutdown()

	// Simulate early WM_SIZE before ShowWindow:
	c.setWindowVisible(false)
	if !c.isHidden() {
		t.Fatal("expected hidden while onScreen is false")
	}

	// Simulate ShowWindow making the window visible (even before setWindowVisible(true)):
	onScreen.Store(true)
	if c.isHidden() {
		t.Fatal("isHidden() stayed trapped true after hooks.visible() became true")
	}

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	sc, err := dialSSE(t, srv.URL+"/api/events?view=rules", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.close()

	initF := sc.next(t, 2*time.Second)
	if initF.Event != "init" {
		t.Fatalf("first event = %q, want init", initF.Event)
	}
	var initData initPayload
	if err := json.Unmarshal([]byte(initF.Data), &initData); err != nil {
		t.Fatal(err)
	}
	if initData.State.Hidden {
		t.Fatal("init state reported hidden=true for a visible window")
	}

	// Alive scan must run and deliver servers=true, client=false via SSE.
	var gotAlive map[string]bool
	if initData.State.Alive != nil && len(initData.State.Alive) == 2 {
		gotAlive = initData.State.Alive
	} else {
		f := sc.nextEvent(t, "alive", 2*time.Second)
		var ap alivePayload
		if err := json.Unmarshal([]byte(f.Data), &ap); err != nil {
			t.Fatal(err)
		}
		gotAlive = ap.Alive
	}
	if !gotAlive[`c:\e2e\ashgate-e2e-servers.exe`] {
		t.Fatalf("expected servers alive=true, got %+v", gotAlive)
	}
	if gotAlive[`c:\e2e\ashgate-e2e-client.exe`] {
		t.Fatalf("expected client alive=false, got %+v", gotAlive)
	}
}

// TestEventsAliveOnAddRuleAndViewSwitch reproduces the ui.spec.ts:590 sequence:
// start with 0 rules -> switch to proxies -> switch to rules -> add stopped
// client -> add running servers -> verify SSE pushes alive updates on both
// rule additions and on returning to the rules tab.
func TestEventsAliveOnAddRuleAndViewSwitch(t *testing.T) {
	oldSnap := snapshotProcs
	snapshotProcs = func() []rules.Process {
		return []rules.Process{
			{Name: "ashgate-e2e-servers.exe", Path: `C:\e2e\ashgate-e2e-servers.exe`, PID: 5001},
		}
	}
	t.Cleanup(func() { snapshotProcs = oldSnap })

	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{
		visible: func() bool { return true },
	})
	defer c.shutdown()

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	sc, err := dialSSE(t, srv.URL+"/api/events?view=rules", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.close()

	initF := sc.next(t, 2*time.Second)
	var initData initPayload
	if err := json.Unmarshal([]byte(initF.Data), &initData); err != nil {
		t.Fatal(err)
	}

	// Switch to proxies (simulates empty-config redirect), then back to rules.
	r1 := postEventsView(t, srv.URL, c.token, initData.SubID, "proxies", false)
	_ = r1.Body.Close()
	r2 := postEventsView(t, srv.URL, c.token, initData.SubID, "rules", false)
	_ = r2.Body.Close()

	// Add stopped client rule.
	on := true
	cfg1 := config.Default()
	cfg1.Rules = []config.Rule{
		{Enabled: &on, Process: `C:\e2e\ashgate-e2e-client.exe`, Action: "direct"},
	}
	if err := c.replace(cfg1); err != nil {
		t.Fatal(err)
	}

	// Wait for alive event showing client=false.
	deadline := time.Now().Add(2 * time.Second)
	var seenClientFalse bool
	for time.Now().Before(deadline) && !seenClientFalse {
		select {
		case f := <-sc.frames:
			if f.Event == "alive" {
				var ap alivePayload
				if json.Unmarshal([]byte(f.Data), &ap) == nil {
					if v, ok := ap.Alive[`c:\e2e\ashgate-e2e-client.exe`]; ok && !v {
						seenClientFalse = true
					}
				}
			}
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !seenClientFalse {
		t.Fatal("did not receive alive event with client=false after adding client rule")
	}

	// Add running servers rule.
	cfg2 := config.Default()
	cfg2.Rules = []config.Rule{
		{Enabled: &on, Process: `C:\e2e\ashgate-e2e-client.exe`, Action: "direct"},
		{Enabled: &on, Process: `C:\e2e\ashgate-e2e-servers.exe`, Action: "direct"},
	}
	if err := c.replace(cfg2); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(2 * time.Second)
	var seenBoth bool
	for time.Now().Before(deadline) && !seenBoth {
		select {
		case f := <-sc.frames:
			if f.Event == "alive" {
				var ap alivePayload
				if json.Unmarshal([]byte(f.Data), &ap) == nil {
					if ap.Alive[`c:\e2e\ashgate-e2e-servers.exe`] && !ap.Alive[`c:\e2e\ashgate-e2e-client.exe`] {
						seenBoth = true
					}
				}
			}
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !seenBoth {
		t.Fatal("did not receive alive event with servers=true and client=false after adding servers rule")
	}

	// Second subscriber starting on proxies and switching to rules must receive alive immediately.
	sc2, err := dialSSE(t, srv.URL+"/api/events?view=proxies", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer sc2.close()
	init2F := sc2.next(t, 2*time.Second)
	var init2 initPayload
	if err := json.Unmarshal([]byte(init2F.Data), &init2); err != nil {
		t.Fatal(err)
	}
	r3 := postEventsView(t, srv.URL, c.token, init2.SubID, "rules", false)
	_ = r3.Body.Close()
	af2 := sc2.nextEvent(t, "alive", 2*time.Second)
	var ap2 alivePayload
	if err := json.Unmarshal([]byte(af2.Data), &ap2); err != nil {
		t.Fatal(err)
	}
	if !ap2.Alive[`c:\e2e\ashgate-e2e-servers.exe`] || ap2.Alive[`c:\e2e\ashgate-e2e-client.exe`] {
		t.Fatalf("view switch to rules returned unexpected alive map: %+v", ap2.Alive)
	}
}

// TestEventsRulesRUStatsDelivery verifies that RUStats changes push to
// subscribers on view=rules (so RU leak banners update live on the Apps tab).
func TestEventsRulesRUStatsDelivery(t *testing.T) {
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"}}
	cfg.DNS = config.DNS{Mode: "original"}

	eng, err := engine.New(cfg, engine.Options{
		Resolver: testPortResolver{},
		Alloc:    &testSeqAlloc{},
		Dialer:   testDummyDialer{},
		SkipSelf: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	sess := &testEngineSession{eng: eng}
	sess.running.Store(true)

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	c.sseSessOverride = func() sseSession { return sess }
	c.hub.setIntervals(aliveEvery, 50*time.Millisecond, 50*time.Millisecond)
	defer c.shutdown()

	srv := httptest.NewServer(c.Handler())
	defer srv.Close()

	sc, err := dialSSE(t, srv.URL+"/api/events?view=rules", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.close()
	_ = sc.next(t, 2*time.Second) // init

	// Wait one health tick to establish baseline, then trigger external RU traffic.
	time.Sleep(120 * time.Millisecond)
	eng.RecordExternalRUTraffic("test.exe", "87.250.250.242:443", "ya.ru", "socks", "test_leak", true)

	f := sc.nextEvent(t, "traffic", 2*time.Second)
	var tv trafficEvent
	if err := json.Unmarshal([]byte(f.Data), &tv); err != nil {
		t.Fatal(err)
	}
	if tv.RUStats.ViaProxyTotal == 0 {
		t.Fatalf("expected non-zero RUStats.ViaProxyTotal on rules tab, got %+v", tv.RUStats)
	}
}

func TestGlobalTrafficSubscribers(t *testing.T) {
	cfg := config.Default()
	cfg.GlobalProxy = "shared"
	cfg.Proxies = []config.Proxy{{Name: "shared", Type: "socks5", Address: "127.0.0.1:1080"}}
	resolver := testPortResolver{byPort: map[uint16]rules.Process{
		41001: {PID: 12, Started: 123, Name: "worker.exe", Path: "C:/Apps/worker.exe"},
		41002: {PID: 13, Started: 124, Name: "worker.exe", Path: "C:/Apps/worker.exe"},
	}}
	e, err := engine.New(cfg, engine.Options{Resolver: resolver, SkipSelf: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	sess := &testEngineSession{eng: e}
	sess.running.Store(true)
	a, b := newSSESub("a", "rules", false, 10), newSSESub("b", "rules", false, 10)
	h := &eventHub{subs: map[string]*sseSub{"a": a, "b": b}}
	send := func(port uint16) {
		p, err := packet.BuildUDP(packet.V4(10, 0, 0, 2, port), packet.V4(1, 2, 3, 4, 3478), []byte("test"))
		if err != nil || e.HandlePacket(p, engine.Meta{}, true).Action != engine.ActionUDP {
			t.Fatal("UDP", err)
		}
	}
	var tracker globalTracker
	now := time.Now()
	tick := func() {
		now = now.Add(500 * time.Millisecond)
		h.sendRuleTraffic(&tracker, sess, now, ruleTrafficEvent{}, false)
	}
	read := func(sub *sseSub) *globalDelta {
		t.Helper()
		select {
		case frame := <-sub.ch:
			var ev ruleTrafficEvent
			if err := json.Unmarshal(frame.data, &ev); err != nil || frame.event != "rule_traffic" || ev.Global == nil {
				t.Fatalf("bad event %s", frame.data)
			}
			if !sub.globalProcs && (ev.Global.Full || ev.Global.Procs != nil || ev.Global.Removed != nil || bytes.Contains(frame.data, []byte("worker.exe"))) {
				t.Fatal("collapsed process data", string(frame.data))
			}
			return ev.Global
		default:
			t.Fatal("missing rule_traffic")
			return nil
		}
	}
	send(41001)
	send(41002)
	tick()
	if summary := read(a); summary.Count != 2 || summary.Apps != 1 || summary.SystemApps != 0 || read(b).Up != 8 || tracker.buf != nil {
		t.Fatal("collapsed totals")
	}
	a.globalProcs = true
	a.globalReady = false
	tick()
	full := read(a)
	read(b)
	if !full.Full || len(full.Procs) != 2 || full.Procs["12:123"].App != `c:\apps\worker.exe` || full.Procs["12:123"].Path != "C:/Apps/worker.exe" {
		t.Fatal(full)
	}
	send(41001)
	tick()
	d := read(a)
	if d.Full || len(d.Procs) != 1 || d.Procs["12:123"].UpRate != 8 || read(b).UpRate != 8 {
		t.Fatal(d)
	}
	tick()
	if read(a).UpRate != 0 || read(b).UpRate != 0 {
		t.Fatal("stale rate")
	}
	tick()
	if len(a.ch)+len(b.ch) != 0 {
		t.Fatal("idle heartbeat")
	}
	e.ForgetUDPPort(41001)
	tick()
	if d = read(a); len(d.Removed) != 1 || d.Removed[0] != "12:123" || read(b).Count != 1 {
		t.Fatal(d)
	}
	a.globalProcs = false
	a.globalReady = false
	tick()
	read(a)
	read(b)
	if tracker.procs != nil || tracker.buf != nil {
		t.Fatal("collapsed baseline retained")
	}
}

func TestGlobalSSEConcurrentSwitch(t *testing.T) {
	cfg := config.Default()
	cfg.GlobalProxy = "shared"
	cfg.Proxies = []config.Proxy{{Name: "shared", Type: "socks5", Address: "127.0.0.1:1080"}}
	e, err := engine.New(cfg, engine.Options{Resolver: testPortResolver{byPort: map[uint16]rules.Process{41001: {PID: 17, Name: "test.exe", Started: 50}}}, SkipSelf: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	sess := &testEngineSession{eng: e}
	sess.running.Store(true)
	sub := newSSESub("sub", "rules", false, 256)
	h := &eventHub{subs: map[string]*sseSub{"sub": sub}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var tracker globalTracker
		for i := 0; i < 200; i++ {
			h.sendRuleTraffic(&tracker, sess, time.Now(), ruleTrafficEvent{}, false)
		}
	}()
	for i := 0; i < 100; i++ {
		h.mu.Lock()
		sub.globalProcs = i%2 == 0
		sub.globalReady = false
		h.mu.Unlock()
		cfg.GlobalProxy = []string{"shared", ""}[i%2]
		if err := e.Apply(cfg); err != nil {
			t.Error(err)
			break
		}
		p, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, 41001), packet.V4(1, 2, 3, 4, 3478), []byte("test"))
		e.HandlePacket(p, engine.Meta{}, true)
	}
	<-done
}

func TestGlobalEventsView(t *testing.T) {
	cfg := config.Default()
	cfg.GlobalProxy = "shared"
	cfg.Proxies = []config.Proxy{{Name: "shared", Type: "socks5", Address: "127.0.0.1:1080"}}
	logs, err := logbuf.New(10, "")
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(cfg, engine.Options{Resolver: testPortResolver{byPort: map[uint16]rules.Process{41001: {PID: 17, Name: "test.exe", Started: 50}}}, SkipSelf: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	sess := &testEngineSession{eng: e}
	sess.running.Store(true)
	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, logs, hooks{})
	c.sseSessOverride = func() sseSession { return sess }
	defer c.shutdown()
	server := httptest.NewServer(c.Handler())
	defer server.Close()
	pkt, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, 41001), packet.V4(1, 2, 3, 4, 3478), []byte("test"))
	if e.HandlePacket(pkt, engine.Meta{}, true).Action != engine.ActionUDP {
		t.Fatal("UDP")
	}
	sc, err := dialSSE(t, server.URL+"/api/events?view=rules", c.token)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.close()
	var init initPayload
	if err := json.Unmarshal([]byte(sc.nextEvent(t, "init", 2*time.Second).Data), &init); err != nil {
		t.Fatal(err)
	}
	check := func(expanded bool) {
		t.Helper()
		var ev ruleTrafficEvent
		raw := sc.nextEvent(t, "rule_traffic", 2*time.Second).Data
		if err := json.Unmarshal([]byte(raw), &ev); err != nil || ev.Global == nil || ev.Global.Count != 1 || ev.Global.Full != expanded || strings.Contains(raw, "17:50") != expanded {
			t.Fatalf("expanded=%v event %s", expanded, raw)
		}
	}
	check(false)
	for _, expanded := range []bool{true, false, true} {
		body, _ := json.Marshal(map[string]any{"id": init.SubID, "view": "rules", "globalProcs": expanded})
		req, _ := http.NewRequest(http.MethodPost, server.URL+"/api/events/view", bytes.NewReader(body))
		req.Header.Set(tokenHeader, c.token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatal(resp.Status)
		}
		check(expanded)
	}
}
