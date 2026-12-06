//go:build !race

package vless_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ashgate/internal/logging"
	"ashgate/internal/vless"
)

func TestXHTTPRotationGracefulAndNoLeak(t *testing.T) {
	const (
		uuid = "22222222-2222-4222-8222-222222222222"
		priv = realityPrivate
		pub  = realityPublic
		sid  = realityShort
		sni  = realitySNI
		path = "/xh-rot"
	)

	dest := tlsDest(t)
	srvPort := mustFree(t)
	srvAddr := net.JoinHostPort("127.0.0.1", itoa(srvPort))
	rawSrv := mustServer(t, map[string]any{
		"log": map[string]any{"loglevel": "info"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": srvPort, "protocol": "vless",
			"settings": map[string]any{
				"decryption": "none",
				"clients":    []any{map[string]any{"id": uuid}},
			},
			"streamSettings": map[string]any{
				"network": "xhttp", "security": "reality",
				"xhttpSettings": map[string]any{"path": path, "mode": "auto"},
				"realitySettings": map[string]any{
					"dest": dest, "serverNames": []string{sni},
					"privateKey": priv, "shortIds": []string{sid},
				},
			},
		}},
		"outbounds": []any{testFreedom},
	})
	stopSrv, err := vless.StartRaw(rawSrv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopSrv)

	_, echoAddr := tcpEcho(t)
	echoHost, echoPort := splitHostPort(t, echoAddr)

	params := vless.Params{
		UUID:      uuid,
		Network:   "xhttp",
		Security:  "reality",
		SNI:       sni,
		PublicKey: pub,
		ShortID:   sid,
		Path:      path,
		Mode:      "auto",
		Extra:     json.RawMessage(`{"xmux":{"hMaxReusableSecs":"2","cMaxReuseTimes":"3","maxConcurrency":"2"}}`),
	}

	// Initialize logging and warm up one full echo cycle so logger and Xray
	// HTTP/2 pools settle before measuring baseline goroutines.
	logDir := t.TempDir()
	if err := logging.Init(logging.Options{Dir: logDir, Level: slog.LevelDebug}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logging.Close() })

	mustEcho := func(c net.Conn, payload string) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, payload); err != nil {
			t.Fatalf("write %q: %v", payload, err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("read %q: %v", payload, err)
		}
		if string(buf) != payload {
			t.Fatalf("echo = %q, want %q", buf, payload)
		}
	}

	warmCtx, warmCancel := context.WithTimeout(context.Background(), 10*time.Second)
	warmBr, err := vless.Listen(warmCtx, srvAddr, params, vless.Inbound{})
	if err != nil {
		warmCancel()
		t.Fatal(err)
	}
	warmConn, err := vless.DialTCP(warmBr.Addr, echoHost, echoPort)
	if err != nil {
		warmBr.Close()
		warmCancel()
		t.Fatal(err)
	}
	mustEcho(warmConn, "warmup")
	_ = warmConn.Close()
	warmBr.Close()
	warmCancel()
	time.Sleep(150 * time.Millisecond)
	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()

	type rotEvent struct {
		msg    string
		fields map[string]any
	}
	var evMu sync.Mutex
	var events []rotEvent
	restoreHook := vless.SetXHTTPRotateHookForTest(func(msg string, fields map[string]any) {
		evMu.Lock()
		events = append(events, rotEvent{msg: msg, fields: fields})
		evMu.Unlock()
	})
	t.Cleanup(restoreHook)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	br, err := vless.Listen(ctx, srvAddr, params, vless.Inbound{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(br.Close)

	// 1. Long-lived stream stays open across concurrent scaling and time-based rotation.
	longConn, err := vless.DialTCP(br.Addr, echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer longConn.Close()
	mustEcho(longConn, "before-rotate")

	// 2. Concurrent burst hits maxConcurrency=2 -> scale event.
	c2, err := vless.DialTCP(br.Addr, echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	mustEcho(c2, "burst-2")

	c3, err := vless.DialTCP(br.Addr, echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	mustEcho(c3, "burst-3")

	_ = c2.Close()
	_ = c3.Close()

	// 3. Wait past hMaxReusableSecs=2, then make a post-expiry request -> rotate event.
	time.Sleep(2200 * time.Millisecond)

	c4, err := vless.DialTCP(br.Addr, echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	mustEcho(c4, "post-expiry")
	_ = c4.Close()

	// 4. Long-lived stream must still carry data cleanly after rotation.
	mustEcho(longConn, "across-rotate")
	_ = longConn.Close()

	// Verify both scale and rotate events fired, with zero secrets.
	evMu.Lock()
	captured := append([]rotEvent(nil), events...)
	evMu.Unlock()

	var sawRotate, sawScale bool
	secrets := []string{uuid, pub, sid, sni, path, "127.0.0.1"}
	for _, ev := range captured {
		rawEv, _ := json.Marshal(ev.fields)
		combined := ev.msg + " " + string(rawEv)
		for _, sec := range secrets {
			if strings.Contains(combined, sec) {
				t.Fatalf("secret %q leaked into vless.xhttp.rotate event: %s", sec, combined)
			}
		}
		switch ev.fields["reason"] {
		case "rotate":
			sawRotate = true
		case "scale":
			sawScale = true
		}
	}
	if !sawRotate || !sawScale {
		t.Fatalf("expected both rotate and scale events, got %+v", captured)
	}

	// Verify structured log also recorded vless.xhttp.rotate without secrets.
	logging.Flush(5 * time.Second)
	rawLog, err := os.ReadFile(filepath.Join(logDir, "ashgate.jsonl"))
	if err != nil {
		t.Fatalf("read ashgate.jsonl: %v", err)
	}
	if !strings.Contains(string(rawLog), `"event":"`+logging.EventVLESSXHTTPRotate+`"`) {
		t.Fatalf("ashgate.jsonl missing %s event", logging.EventVLESSXHTTPRotate)
	}

	// 5. Close active bridge and verify a failover probe via WithProbe emits ZERO vless.xhttp.rotate events.
	br.Close()
	if got := vless.XHTTPActiveCountForTest(); got != 0 {
		t.Fatalf("XHTTPActiveCountForTest = %d after Close, want 0", got)
	}
	evMu.Lock()
	events = nil
	evMu.Unlock()

	probeParams := params
	probeParams.Extra = json.RawMessage(`{"xmux":{"hMaxReusableSecs":"1","cMaxReuseTimes":"1","maxConcurrency":"1"}}`)
	probeBr, err := vless.Listen(vless.WithProbe(ctx), srvAddr, probeParams, vless.Inbound{})
	if err != nil {
		t.Fatal(err)
	}
	p1, err := vless.DialTCP(probeBr.Addr, echoHost, echoPort)
	if err != nil {
		probeBr.Close()
		t.Fatal(err)
	}
	mustEcho(p1, "probe-1")
	p2, err := vless.DialTCP(probeBr.Addr, echoHost, echoPort)
	if err != nil {
		_ = p1.Close()
		probeBr.Close()
		t.Fatal(err)
	}
	mustEcho(p2, "probe-2")
	_ = p1.Close()
	_ = p2.Close()
	probeBr.Close()

	evMu.Lock()
	probeEvents := append([]rotEvent(nil), events...)
	evMu.Unlock()
	if len(probeEvents) != 0 {
		t.Fatalf("failover probe emitted %d vless.xhttp.rotate events, want 0: %+v", len(probeEvents), probeEvents)
	}

	// 6. Goroutines must settle after close (no leaks).
	deadline := time.Now().Add(4 * time.Second)
	for runtime.NumGoroutine() > baselineGoroutines+4 && time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baselineGoroutines+4 {
		buf := make([]byte, 64*1024)
		n := runtime.Stack(buf, true)
		t.Fatalf("goroutine leak after XHTTP rotation & close: baseline=%d after=%d\n%s", baselineGoroutines, after, buf[:n])
	}
}
