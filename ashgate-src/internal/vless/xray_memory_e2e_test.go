//go:build !race

package vless

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

const (
	memTestRealityPriv = "aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks"
	memTestRealityPub  = "E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM"
	memTestRealitySID  = "0123456789abcdef"
	memTestRealitySNI  = "www.microsoft.com"
	memTestUUID        = "22222222-2222-4222-8222-222222222222"
)

func memTestFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func memTestTLSDecoy(t *testing.T) (string, func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: memTestRealitySNI},
		DNSNames:     []string{memTestRealitySNI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	// REALITY's server launches 3 background DetectPostHandshakeRecordsLens probes
	// (ALPN 0, 1, 2) against the decoy when started. If a real client connects
	// before those probes finish, reality.Server sleeps 5s in a loop and can race
	// with the decoy deadline. Track the 3 probe handshakes so tests wait for them.
	var probesDone atomic.Int64
	probesReady := make(chan struct{})
	var readyOnce sync.Once
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				_, _ = io.Copy(io.Discard, c)
				if probesDone.Add(1) >= 3 {
					readyOnce.Do(func() { close(probesReady) })
				}
			}()
		}
	}()
	waitProbes := func() {
		select {
		case <-probesReady:
			// Give DetectPostHandshakeRecordsLens defer a moment to store the result.
			time.Sleep(25 * time.Millisecond)
		case <-time.After(3 * time.Second):
		}
	}
	return ln.Addr().String(), waitProbes
}

func startMemTestXHTTPServer(t *testing.T, port int, decoy string) func() {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{
				"decryption": "none",
				"clients":    []any{map[string]any{"id": memTestUUID}},
			},
			"streamSettings": map[string]any{
				"network": "xhttp", "security": "reality",
				"xhttpSettings": map[string]any{"path": "/xh", "mode": "auto"},
				"realitySettings": map[string]any{
					"dest": decoy, "serverNames": []string{memTestRealitySNI},
					"privateKey": memTestRealityPriv, "shortIds": []string{memTestRealitySID},
				},
			},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	stop, err := StartRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	return stop
}

func startMemTestH2CDoHServer(t *testing.T, delay time.Duration) (string, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	h2s := &http2.Server{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if delay > 0 {
			time.Sleep(delay)
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q, err := p.Question()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
		})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		if q.Type == dnsmessage.TypeA {
			_ = b.AResource(
				dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
			)
		}
		resp, _ := b.Finish()
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
	})
	srv := &http.Server{Handler: h2c.NewHandler(handler, h2s)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), &hits
}

func startMemTestTCPServer(t *testing.T, delay time.Duration, payloadSize int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	payload := bytes.Repeat([]byte("A"), payloadSize)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				b := make([]byte, 512)
				_, _ = conn.Read(b)
				if delay > 0 {
					time.Sleep(delay)
				}
				_, _ = conn.Write(payload)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func buildMemTestDNSQuery(id uint16, name string) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	out, _ := b.Finish()
	return out
}

func buildMemTestClientJSON(t *testing.T, srvPort int, doh1, doh2 string, parallelDNS bool) []byte {
	t.Helper()
	out, err := Outbound("127.0.0.1", srvPort, Params{
		UUID:      memTestUUID,
		Network:   "xhttp",
		Security:  "reality",
		SNI:       memTestRealitySNI,
		PublicKey: memTestRealityPub,
		ShortID:   memTestRealitySID,
		Path:      "/xh",
		Mode:      "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"log": map[string]any{"access": "none", "error": "none", "loglevel": "none"},
		"dns": map[string]any{
			"tag":                    tagDNSIn,
			"servers":                []any{doh1, doh2},
			"queryStrategy":          "UseIPv4",
			"disableFallbackIfMatch": true,
			"enableParallelQuery":    parallelDNS,
		},
		"outbounds": []any{
			out,
			map[string]any{"tag": tagDirect, "protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}},
			map[string]any{
				"tag":      "dns-out",
				"protocol": "dns",
				"settings": map[string]any{
					"rewriteNetwork": "tcp",
					"rewriteAddress": "1.1.1.1",
					"rewritePort":    53,
					"userLevel":      1,
					"rules": []any{
						map[string]any{"action": "hijack", "qType": "1,28"},
						map[string]any{"action": "direct"},
					},
				},
				"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": tagProxy}},
			},
			map[string]any{"tag": tagBlock, "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []string{"tun"}, "port": "53", "outboundTag": "dns-out"},
				map[string]any{"type": "field", "inboundTag": []string{tagDNSIn}, "outboundTag": tagProxy},
			},
		},
		"policy": map[string]any{"levels": map[string]any{
			"0": map[string]any{"connIdle": 300, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64},
			"1": map[string]any{"connIdle": 10, "bufferSize": 16},
		}},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRunRestartNoGoroutineLeak verifies repeated vless.Run / Close cycles
// (such as rapid rules_changed + profile_switch restarts on Android) do not
// leak goroutines or handshake gate entries.
func TestRunRestartNoGoroutineLeak(t *testing.T) {
	decoy, waitProbes := memTestTLSDecoy(t)
	srvPort := memTestFreePort(t)
	stopSrv := startMemTestXHTTPServer(t, srvPort, decoy)
	t.Cleanup(stopSrv)
	waitProbes()

	tcpAddr := startMemTestTCPServer(t, 0, 1024)
	tcpHost, tcpPortStr, _ := net.SplitHostPort(tcpAddr)
	tcpPortInt, _ := net.LookupPort("tcp", tcpPortStr)

	doh1Addr, _ := startMemTestH2CDoHServer(t, 0)
	doh2Addr, _ := startMemTestH2CDoHServer(t, 0)
	raw := buildMemTestClientJSON(t, srvPort, "h2c://"+doh1Addr+"/dns-query", "h2c://"+doh2Addr+"/dns-query", false)

	// Warm up one cycle so package-level singletons/pools are already initialized.
	warm, err := Run(raw)
	if err != nil {
		t.Fatal(err)
	}
	_ = warm.Close()
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	baseline := runtime.NumGoroutine()

	for i := 0; i < 4; i++ {
		c, err := Run(raw)
		if err != nil {
			t.Fatal(err)
		}
		r := c.(*runInstance)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := dialInstance(ctx, r.inst, "tun", tcpHost, uint16(tcpPortInt))
		if err != nil {
			cancel()
			_ = c.Close()
			t.Fatalf("cycle %d dial: %v", i, err)
		}
		_, _ = conn.Write([]byte("ping"))
		buf := make([]byte, 32)
		_, _ = conn.Read(buf)
		_ = conn.Close()
		cancel()
		_ = c.Close()
	}

	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > baseline+4 && time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
	}
	after := runtime.NumGoroutine()
	if after > baseline+4 {
		t.Fatalf("goroutine leak after 4 Run/Close restarts: baseline=%d after=%d", baseline, after)
	}
	serverAddr := fmt.Sprintf("127.0.0.1:%d", srvPort)
	if got := gateLimit(serverAddr); got != 0 {
		t.Fatalf("handshake gate still registered after Close: limit=%d", got)
	}
}

// TestBurstDNSAndTCPBounded verifies that with serial DNS (enableParallelQuery=false),
// mobile bufferSize, handshake gate, and soft memory limit, a concurrent burst of
// DNS + XHTTP TCP traffic does not hit the secondary DoH server and reclaims heap
// after the burst finishes.
func TestBurstDNSAndTCPBounded(t *testing.T) {
	prevLimit := debug.SetMemoryLimit(80 << 20)
	defer debug.SetMemoryLimit(prevLimit)

	decoy, waitProbes := memTestTLSDecoy(t)
	srvPort := memTestFreePort(t)
	stopSrv := startMemTestXHTTPServer(t, srvPort, decoy)
	t.Cleanup(stopSrv)
	waitProbes()

	doh1Addr, doh1Hits := startMemTestH2CDoHServer(t, 20*time.Millisecond)
	doh2Addr, doh2Hits := startMemTestH2CDoHServer(t, 20*time.Millisecond)
	tcpAddr := startMemTestTCPServer(t, 40*time.Millisecond, 64*1024)
	tcpHost, tcpPortStr, _ := net.SplitHostPort(tcpAddr)
	tcpPortInt, _ := net.LookupPort("tcp", tcpPortStr)

	raw := buildMemTestClientJSON(t, srvPort, "h2c://"+doh1Addr+"/dns-query", "h2c://"+doh2Addr+"/dns-query", false)
	c, err := Run(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := c.(*runInstance)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	const dnsN = 80
	for i := 0; i < dnsN; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			d := r.inst.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
			qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
			defer qcancel()
			qctx = context.WithValue(qctx, core.XrayKey(1), r.inst)
			qctx = xctx.ContextWithID(qctx, session.NewID())
			qctx = session.ContextWithInbound(qctx, &session.Inbound{
				Tag:           "tun",
				Name:          "tun",
				CanSpliceCopy: 3,
			})
			link, err := d.Dispatch(qctx, xnet.UDPDestination(xnet.ParseAddress("1.1.1.1"), 53))
			if err != nil {
				return
			}
			b := buf.New()
			_, _ = b.Write(buildMemTestDNSQuery(uint16(2000+idx), fmt.Sprintf("burst%d.example.com", idx)))
			_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{b})
			_, _ = link.Reader.ReadMultiBuffer()
			if cl, ok := link.Writer.(io.Closer); ok {
				_ = cl.Close()
			}
		}(i)
	}

	const tcpN = 80
	var tcpOK atomic.Int64
	var firstErrMu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		if err == nil {
			return
		}
		firstErrMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		firstErrMu.Unlock()
	}
	for i := 0; i < tcpN; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := dialInstance(ctx, r.inst, "tun", tcpHost, uint16(tcpPortInt))
			if err != nil {
				recordErr(fmt.Errorf("dial: %w", err))
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
				recordErr(fmt.Errorf("write: %w", err))
				return
			}
			if _, err := io.Copy(io.Discard, conn); err == nil {
				tcpOK.Add(1)
			} else {
				recordErr(fmt.Errorf("copy: %w", err))
			}
		}()
	}

	wg.Wait()
	if got := tcpOK.Load(); got != tcpN {
		t.Fatalf("tcpOK = %d, want %d (firstErr=%v)", got, tcpN, firstErr)
	}
	if doh1Hits.Load() != dnsN || doh2Hits.Load() != 0 {
		t.Fatalf("serial DoH hits = (%d, %d), want (%d, 0)", doh1Hits.Load(), doh2Hits.Load(), dnsN)
	}

	debug.FreeOSMemory()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.HeapAlloc > 64<<20 {
		t.Fatalf("post-burst HeapAlloc = %.2f MiB, want <= 64 MiB", float64(ms.HeapAlloc)/(1024*1024))
	}
}

// TestRunGateThrottlesConcurrentHandshakes verifies that vless.Run applies
// gateDialer to the proxy outbound (capping simultaneous dials to gateHigh=8).
func TestRunGateThrottlesConcurrentHandshakes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var active atomic.Int32
	var peak atomic.Int32
	hold := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cur := active.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			go func(conn net.Conn) {
				defer func() {
					active.Add(-1)
					_ = conn.Close()
				}()
				<-hold
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := net.LookupPort("tcp", portStr)
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"access": "none", "error": "none", "loglevel": "none"},
		"outbounds": []any{map[string]any{
			"tag":      tagProxy,
			"protocol": "socks",
			"settings": map[string]any{"address": host, "port": portNum},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := Run(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := c.(*runInstance)

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := dialInstance(ctx, r.inst, "tun", "198.51.100.1", 443)
			if err == nil {
				_ = conn.Close()
			}
		}()
	}
	time.Sleep(250 * time.Millisecond)
	if p := peak.Load(); p > gateHigh {
		close(hold)
		_ = c.Close()
		wg.Wait()
		t.Fatalf("peak concurrent handshakes through vless.Run = %d, want <= %d", p, gateHigh)
	}
	close(hold)
	_ = c.Close()
	wg.Wait()
}
