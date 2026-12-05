package diag

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ashgate/internal/logging"
)

// newTestLogger returns a logger that writes to dir and never filters a test
// record because of an environment override.
func newTestLogger(t *testing.T, dir string, maxBytes int64) *logging.Logger {
	t.Helper()
	t.Setenv("ASHGATE_LOG_LEVEL", "debug")
	t.Setenv("ASHGATE_LOG_COMPONENTS", "")
	l, err := logging.New(logging.Options{
		Dir:           dir,
		Level:         slog.LevelDebug,
		MaxBytes:      maxBytes,
		MaxFiles:      50,
		FlushInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestGenerateSummary(t *testing.T) {
	dir := t.TempDir()
	l := newTestLogger(t, dir, 0)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		l.Error(ctx, "tunnel", logging.EventTunnelConnectFailed,
			"failed to reach the server", errors.New("dial tcp: connection refused"),
			"server", "203.0.113.10:443", "op_id", "op-err-1", "conn_id", "conn-err-1")
	}
	for i := 0; i < 2; i++ {
		l.Warn(ctx, "tunnel", logging.EventTunnelTimeout, "connect timed out")
	}
	l.Warn(ctx, "failover", logging.EventFailoverSuspect, "server suspected unhealthy",
		"proxy", "vpn-a", "active_server", "203.0.113.10:443", "reason", "stall")
	l.Warn(ctx, "failover", logging.EventFailoverServerSwitch, "switched server",
		"to", "203.0.113.10:443", "server", "203.0.113.10:443", "proxy", "vpn-a")
	l.Warn(ctx, "failover", logging.EventFailoverReconnectAttempt, "reconnect attempt",
		"server", "203.0.113.10:443", "proxy", "vpn-a")
	l.Error(ctx, "failover", logging.EventFailoverCheckEnd, "check failed",
		errors.New("timeout"), "server", "203.0.113.10:443", "proxy", "vpn-a", "result", "error")
	l.Info(ctx, "failover", logging.EventFailoverServerReturn, "returned",
		"server", "203.0.113.10:443", "proxy", "vpn-a")

	l.Info(ctx, "tunnel", logging.EventTunnelConnectEnd, "connected",
		"duration_ms", 1500, "result", "ok")
	l.Info(ctx, "tunnel", logging.EventTunnelConnectEnd, "connected slowly",
		"duration_ms", 4200, "result", "ok")
	// A connection that lived a minute: lifetime, not a slow operation.
	l.Info(ctx, "tunnel", logging.EventTunnelDisconnect, "disconnected",
		"duration_ms", 60000, "result", "ok")

	l.Warn(ctx, "perf", logging.EventPerfAnomaly, "resource usage anomaly", "anomaly", "goroutines")
	l.Warn(ctx, "diag", logging.EventLogBufferDropped, "log records dropped", "dropped_count", 7)
	l.WriteCrash(ctx, "worker.goroutine", errors.New("boom"), []byte("goroutine 1 [running]:"))
	l.Flush(2 * time.Second)
	_ = l.Close()

	sys := SystemInfo{
		AshgateVersion:  "0.9.13",
		AshgateCommit:   "abc1234",
		OS:              "windows",
		Arch:            "amd64",
		NumCPU:          8,
		WindowsVersion:  "10.0.22631",
		RunID:           "run-1",
		LogDir:          dir,
		LogLevel:        "info",
		LogComponents:   map[string]string{"tunnel": "debug"},
		CollectedAt:     time.Now().UTC().Format(time.RFC3339),
		NetworkAdapters: nil,
	}

	md, stats, err := GenerateSummary([]string{dir}, sys)
	if err != nil {
		t.Fatalf("GenerateSummary: %v", err)
	}
	if stats.TotalRecords == 0 {
		t.Fatal("no records counted")
	}
	if stats.FilesAnalyzed == 0 {
		t.Fatal("no files counted")
	}
	checks := []string{
		"0.9.13", "abc1234", "10.0.22631", "run-1",
		"| tunnel.connect.failed | tunnel | 3 | 0 | 3 |",
		"| tunnel.timeout | tunnel | 0 | 2 | 2 |",
		"op-err-1", "conn-err-1",
		"203.0.*.*:443", "| 203.0.*.*:443 | vpn-a | 1 | 1 | 1 | 1 | 1 |",
		"worker.goroutine", "boom",
		"4200", "1500",
		"perf.anomaly", "log.buffer.dropped", "goroutines",
	}
	for _, want := range checks {
		if !strings.Contains(md, want) {
			t.Errorf("summary.md missing %q\n---\n%s", want, md)
		}
	}
	if strings.Contains(md, "203.0.113.10") {
		t.Errorf("summary leaked the unmasked server address:\n%s", md)
	}
	// tunnel.disconnect's duration is the connection's lifetime, not an
	// operation's, so it must stay out of "Slowest operations".
	if strings.Contains(md, "| 60000 |") {
		t.Errorf("summary listed tunnel.disconnect as a slow operation:\n%s", md)
	}
}

// A server switch is logged by gui/subs.go under to_server; the failover
// table must read that key and show the masked server, not (unknown).
func TestFailoverTableReadsToServer(t *testing.T) {
	dir := t.TempDir()
	l := newTestLogger(t, dir, 0)
	ctx := context.Background()
	l.Warn(ctx, "failover", logging.EventFailoverServerSwitch, "switched to another server",
		"proxy", "vpn-a", "from_server", "198.51.100.1:443",
		"to_server", "203.0.113.10:443", "reason", "timeout")
	l.Info(ctx, "failover", logging.EventFailoverServerReturn, "returned to the primary server",
		"proxy", "vpn-a", "server", "198.51.100.1:443", "reason", "ok")
	l.Flush(2 * time.Second)
	_ = l.Close()

	md, _, err := GenerateSummary([]string{dir}, SystemInfo{LogDir: dir})
	if err != nil {
		t.Fatalf("GenerateSummary: %v", err)
	}
	if strings.Contains(md, "(unknown)") {
		t.Errorf("failover table shows (unknown):\n%s", md)
	}
	if !strings.Contains(md, "203.0.*.*:443") {
		t.Errorf("summary.md missing the masked switch target:\n%s", md)
	}
	if strings.Contains(md, "203.0.113.10") {
		t.Errorf("summary leaked the unmasked server address:\n%s", md)
	}
}

func TestQueryAndChain(t *testing.T) {
	dir := t.TempDir()
	l := newTestLogger(t, dir, 1200)
	ctx := context.Background()

	ctxA, opA := l.StartOp(ctx, "chain", "chain.root", "root operation")
	l.Info(ctxA, "tunnel", logging.EventTunnelSessionStart, "session started", "conn_id", "conn-1")

	ctxB, opB := l.StartSubOp(ctxA, "chain", "chain.child", "child operation")
	l.Warn(ctxB, "tunnel", logging.EventTunnelTimeout, "timed out", "conn_id", "conn-1")

	_, opC := l.StartSubOp(ctxB, "chain", "chain.grandchild", "grandchild operation")
	opC.End(nil)
	opB.End(nil)
	opA.End(nil)

	// A record outside the operation tree but on the same connection: chain
	// expansion must pull it in through conn_id.
	l.Info(ctx, "engine", logging.EventTunnelSessionStart, "same connection", "conn_id", "conn-1")
	l.Info(ctx, "other", "other.event", "unrelated")
	l.Flush(2 * time.Second)
	_ = l.Close()

	if gz, _ := filepath.Glob(filepath.Join(dir, "*.gz")); len(gz) == 0 {
		t.Fatal("expected a rotated .gz log for the chain test")
	}

	chain, err := Query(QueryFilter{Dirs: []string{dir}, ChainID: opA.ID()})
	if err != nil {
		t.Fatalf("Query chain: %v", err)
	}
	events := map[string]int{}
	for _, r := range chain {
		events[r.Event]++
	}
	for _, want := range []string{
		"chain.root.start", "chain.root.end",
		"chain.child.start", "chain.child.end",
		"chain.grandchild.start", "chain.grandchild.end",
		logging.EventTunnelSessionStart, logging.EventTunnelTimeout,
	} {
		if events[want] == 0 {
			t.Errorf("chain missing %q; events: %v", want, events)
		}
	}
	if events["other.event"] != 0 {
		t.Errorf("chain included an unrelated record")
	}
	connSeen := false
	for _, r := range chain {
		if r.Component == "engine" && r.ConnID == "conn-1" {
			connSeen = true
		}
	}
	if !connSeen {
		t.Error("chain did not follow the shared conn_id")
	}
	for i := 1; i < len(chain); i++ {
		if chain[i].TS.Before(chain[i-1].TS) {
			t.Fatalf("chain is not chronological at %d", i)
		}
	}

	warn, err := Query(QueryFilter{Dirs: []string{dir}, MinLevel: "WARN"})
	if err != nil {
		t.Fatal(err)
	}
	if len(warn) == 0 {
		t.Fatal("no WARN records returned")
	}
	for _, r := range warn {
		if rank, _ := parseLevelRank(r.Level); rank < 2 {
			t.Errorf("level filter returned %s %s", r.Level, r.Event)
		}
	}

	tunnel, err := Query(QueryFilter{Dirs: []string{dir}, Event: "tunnel.*"})
	if err != nil {
		t.Fatal(err)
	}
	if len(tunnel) == 0 {
		t.Fatal("event glob returned nothing")
	}
	for _, r := range tunnel {
		if !strings.HasPrefix(r.Event, "tunnel.") {
			t.Errorf("event glob returned %q", r.Event)
		}
	}

	byOp, err := Query(QueryFilter{Dirs: []string{dir}, OpID: opB.ID()})
	if err != nil {
		t.Fatal(err)
	}
	if len(byOp) < 2 {
		t.Fatalf("op filter returned %d records, want the child start and end", len(byOp))
	}
	for _, r := range byOp {
		if r.OpID != opB.ID() {
			t.Errorf("op filter returned %q", r.OpID)
		}
	}

	byConn, err := Query(QueryFilter{Dirs: []string{dir}, ConnID: "conn-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(byConn) < 2 {
		t.Fatalf("conn filter returned %d records", len(byConn))
	}
	for _, r := range byConn {
		if r.ConnID != "conn-1" {
			t.Errorf("conn filter returned %q", r.ConnID)
		}
	}

	byComponent, err := Query(QueryFilter{Dirs: []string{dir}, Component: "chain"})
	if err != nil {
		t.Fatal(err)
	}
	if len(byComponent) == 0 {
		t.Fatal("component filter returned nothing")
	}
	for _, r := range byComponent {
		if r.Component != "chain" {
			t.Errorf("component filter returned %q", r.Component)
		}
	}

	future, err := Query(QueryFilter{Dirs: []string{dir}, Since: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(future) != 0 {
		t.Errorf("since in the future returned %d records", len(future))
	}
	past, err := Query(QueryFilter{Dirs: []string{dir}, Since: time.Now().Add(-time.Hour)})
	if err != nil || len(past) == 0 {
		t.Fatalf("since in the past returned %d, %v", len(past), err)
	}

	limited, err := Query(QueryFilter{Dirs: []string{dir}, Limit: 2})
	if err != nil || len(limited) != 2 {
		t.Fatalf("limit returned %d, %v", len(limited), err)
	}

	var jsonOut bytes.Buffer
	if err := FormatResults(&jsonOut, chain, true, true); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(jsonOut.String()), "\n") {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("--json line is not JSON: %q: %v", line, err)
		}
	}

	var textOut bytes.Buffer
	if err := FormatResults(&textOut, chain, false, true); err != nil {
		t.Fatal(err)
	}
	text := textOut.String()
	childIndented, grandchildIndented, rootUnindented := false, false, false
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.Contains(line, "chain.grandchild.start"):
			grandchildIndented = strings.HasPrefix(line, "    ")
		case strings.Contains(line, "chain.child.start"):
			childIndented = strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ")
		case strings.Contains(line, "chain.root.start"):
			rootUnindented = !strings.HasPrefix(line, " ")
		}
	}
	if !childIndented {
		t.Errorf("chain child is not indented:\n%s", text)
	}
	if !grandchildIndented {
		t.Errorf("chain grandchild is not indented twice:\n%s", text)
	}
	if !rootUnindented {
		t.Errorf("chain root is indented:\n%s", text)
	}
	for _, r := range chain {
		if strings.Contains(r.Msg, "\n") {
			t.Error("record message contains a newline")
		}
	}
}

// TestExportZipContainsZeroSecrets is the gate on the whole feature: a bundle
// may contain no credential in any file, in any common encoding.
func TestExportZipContainsZeroSecrets(t *testing.T) {
	const (
		uuid       = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
		pbk        = "Xk9mN2pQr7sT4vW8yZaBcDeFgHiJkLmNoPqRsTuVwXy"
		sid        = "a1b2c3d4e5f6a7b8"
		spx        = "/secret_spider_path"
		pcs        = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
		socksUser  = "socksuser777"
		socksPass  = "SocksPass!2026xyz"
		httpUser   = "httpuser888"
		httpPass   = "HttpPass!2026abc"
		localUser  = "localuser999"
		localPass  = "LocalPass!2026def"
		sealedBlob = "dpapi:AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAsecretblobvalue0123456789=="
		serverIP   = "198.51.100.42"
		subURL     = "https://panel.secret-vps.example:8443/sub/tok_AbCdEf1234567890"
		runtimeTok = "X-Tok-9f8e7d6c5b4a3210"
	)
	vlessLink := "vless://" + uuid + "@198.51.100.42:443?encryption=none&security=reality&pbk=" + pbk + "&sid=" + sid + "&spx=" + url.QueryEscape(spx) + "&pcs=" + url.QueryEscape(pcs) + "#secret-node"

	logging.ClearRuntimeSecrets()
	t.Cleanup(logging.ClearRuntimeSecrets)
	logging.RegisterRuntimeSecret(runtimeTok)

	configDir := t.TempDir()
	cfgPath := filepath.Join(configDir, "config.json")
	cfgDoc := map[string]any{
		"version": 1,
		"log":     map[string]any{"level": "debug"},
		"proxies": []any{
			map[string]any{
				"name":    "vless-secret",
				"type":    "vless",
				"address": serverIP + ":443",
				"link":    vlessLink,
				"vless": map[string]any{
					"uuid": uuid, "network": "tcp", "security": "reality",
					"pbk": pbk, "sid": sid, "spx": spx, "pcs": pcs,
				},
				"subscription": map[string]any{
					"sealed": sealedBlob,
					"count":  1,
					"host":   "panel.secret-vps.example:8443",
				},
			},
			map[string]any{
				"name": "socks-secret", "type": "socks5", "address": serverIP + ":1080",
				"username": socksUser, "password": socksPass,
				"localUser": localUser, "localPass": localPass,
			},
			map[string]any{
				"name": "http-secret", "type": "http", "address": serverIP + ":8080",
				"username": httpUser, "password": httpPass,
			},
		},
		"rules":           []any{},
		"subscriptionUrl": subURL,
	}
	data, err := json.MarshalIndent(cfgDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	logDir := t.TempDir()
	l := newTestLogger(t, logDir, 1200)
	ctx := context.Background()
	l.Info(ctx, "tunnel", logging.EventTunnelConnectStart, "connecting to the proxy",
		"server", serverIP+":443")
	l.Error(ctx, "tunnel", logging.EventTunnelConnectFailed,
		"auth failed for socks5://"+socksUser+":"+socksPass+"@"+serverIP+":1080 password="+socksPass,
		errors.New("uuid="+uuid+" pbk="+pbk+" sid="+sid+" spx="+spx+" pcs="+pcs))
	l.Error(ctx, "vless", logging.EventVLESSBridgeFailed, "bad link "+vlessLink,
		errors.New("subscription "+subURL+" token="+runtimeTok+" sealed="+sealedBlob),
		"username", socksUser, "localUser", localUser, "sealed", sealedBlob)
	l.Error(ctx, "windivert", logging.EventDriverError, "http proxy auth failed", nil,
		"username", httpUser, "password", httpPass, "localPass", localPass)
	for i := 0; i < 20; i++ {
		l.Info(ctx, "tunnel", logging.EventTunnelTrafficStats, "traffic snapshot", "bytes", i)
	}
	// A real goroutine stack holds file names and line numbers, not values;
	// the crash message itself is where an accidental secret would appear.
	l.WriteCrash(ctx, "test.goroutine",
		fmt.Errorf("panic with password=%s", socksPass),
		[]byte("goroutine 1 [running]:\nashgate/internal/vless.(*Bridge).Close()"))
	l.Flush(2 * time.Second)
	_ = l.Close()

	if gz, _ := filepath.Glob(filepath.Join(logDir, "*.gz")); len(gz) == 0 {
		t.Fatal("expected a rotated .gz log")
	}
	if crash, _ := filepath.Glob(filepath.Join(logDir, "crash-*.jsonl")); len(crash) == 0 {
		t.Fatal("expected a crash file")
	}

	dest := filepath.Join(t.TempDir(), "ashgate-diag.zip")
	got, err := Export(ctx, ExportOptions{
		LogDir:     logDir,
		ConfigPath: cfgPath,
		DestPath:   dest,
	})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if got != dest {
		t.Fatalf("Export returned %q, want %q", got, dest)
	}

	zr, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatalf("zip.OpenReader: %v", err)
	}
	defer zr.Close()

	secrets := []string{
		uuid, pbk, sid, spx, pcs, vlessLink,
		socksUser, socksPass, httpUser, httpPass, localUser, localPass,
		sealedBlob, serverIP, serverIP + ":443", subURL, runtimeTok,
	}
	required := map[string]int64{
		"summary.md":           0,
		"system.json":          0,
		"config.redacted.json": 0,
		"logs/ashgate.jsonl":   0,
	}
	sawGz := false
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		content, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		if _, ok := required[f.Name]; ok {
			required[f.Name] = int64(len(content))
		}
		if strings.HasSuffix(f.Name, ".gz") {
			sawGz = true
			gzr, err := gzip.NewReader(bytes.NewReader(content))
			if err != nil {
				t.Fatalf("gunzip %s: %v", f.Name, err)
			}
			content, err = io.ReadAll(gzr)
			_ = gzr.Close()
			if err != nil {
				t.Fatalf("read gunzip %s: %v", f.Name, err)
			}
		}
		for _, secret := range secrets {
			for _, variant := range secretVariants(secret) {
				if len(variant) < 8 {
					continue
				}
				if bytes.Contains(content, []byte(variant)) {
					t.Errorf("secret %q leaked as %q in %s", secret, variant, f.Name)
				}
			}
		}
	}
	for name, size := range required {
		if size <= 0 {
			t.Errorf("%s is missing or empty", name)
		}
	}
	if !sawGz {
		t.Error("the ZIP contains no rotated .gz log to inspect")
	}

	// The redacted config must still be useful: markers present, secrets gone.
	var cfgEntry []byte
	for _, f := range zr.File {
		if f.Name == "config.redacted.json" {
			rc, _ := f.Open()
			cfgEntry, _ = io.ReadAll(rc)
			_ = rc.Close()
		}
	}
	if !bytes.Contains(cfgEntry, []byte("[REDACTED]")) {
		t.Errorf("config.redacted.json has no redaction marker:\n%s", cfgEntry)
	}
}

// destRecordLine renders one routing.decision.summary record with the given
// destination, in the schema the export reads.
func destRecordLine(dest string) string {
	line, _ := json.Marshal(map[string]any{
		"ts": "2026-01-02T03:04:05.000Z", "level": "INFO",
		"event": "routing.decision.summary", "component": "routing",
		"msg": "suppressed routing decisions", "process": "browser.exe",
		"process_pid": 4242, "rule": "browser.exe", "action": "direct",
		"proxy": "", "dest": dest, "count": 7,
	})
	return string(line) + "\n"
}

// writeDestLogs writes ashgate.jsonl and a rotated ashgate.jsonl.1.gz holding
// records for the given destinations.
func writeDestLogs(t *testing.T, dir string, plain, rotated []string) {
	t.Helper()
	var plainData strings.Builder
	for _, d := range plain {
		plainData.WriteString(destRecordLine(d))
	}
	if err := os.WriteFile(filepath.Join(dir, "ashgate.jsonl"), []byte(plainData.String()), 0o600); err != nil {
		t.Fatalf("write ashgate.jsonl: %v", err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	for _, d := range rotated {
		if _, err := zw.Write([]byte(destRecordLine(d))); err != nil {
			t.Fatalf("gzip: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ashgate.jsonl.1.gz"), gz.Bytes(), 0o600); err != nil {
		t.Fatalf("write rotated log: %v", err)
	}
}

// zipEntry returns the content of one member of the ZIP at path.
func zipEntry(t *testing.T, path, name string) []byte {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("zip.OpenReader: %v", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", name, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return data
	}
	t.Fatalf("%s is missing from %s", name, path)
	return nil
}

// gunzipEntry decompresses a .gz member of the ZIP.
func gunzipEntry(t *testing.T, data []byte) []byte {
	t.Helper()
	gzr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	out, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	return out
}

// TestExportRedactsDestByDefault: a bundle is meant to be shared, so every
// destination address is masked unless the caller opts out, while loopback and
// private addresses (needed for routing debugging) stay readable.
func TestExportRedactsDestByDefault(t *testing.T) {
	logDir := t.TempDir()
	writeDestLogs(t, logDir,
		[]string{"93.184.216.34:443", "127.0.0.1:53", "192.168.1.1:443", "example.com:443"},
		[]string{"93.184.216.35:8443", "127.0.0.1:5353"})

	// A corrupt line that mentions dest must be left alone, not break Export.
	corrupt := "{\"dest\":\"93.184.216.9:443\"\n"
	f, err := os.OpenFile(filepath.Join(logDir, "ashgate.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(corrupt + "{not json at all\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	dest := filepath.Join(t.TempDir(), "diag.zip")
	if _, err := Export(context.Background(), ExportOptions{LogDir: logDir, DestPath: dest}); err != nil {
		t.Fatalf("Export: %v", err)
	}

	plain := string(zipEntry(t, dest, "logs/ashgate.jsonl"))
	for _, want := range []string{
		`"dest":"93.184.*.*:443"`,
		`"dest":"127.0.0.1:53"`,
		`"dest":"192.168.1.1:443"`,
		`"dest":"e***.com:443"`,
		`"process":"browser.exe"`, `"rule":"browser.exe"`, `"action":"direct"`,
		corrupt,
	} {
		if !strings.Contains(plain, want) {
			t.Errorf("logs/ashgate.jsonl missing %q\n---\n%s", want, plain)
		}
	}
	for _, leaked := range []string{"93.184.216.34", "example.com"} {
		if strings.Contains(plain, leaked) {
			t.Errorf("logs/ashgate.jsonl leaked %q:\n%s", leaked, plain)
		}
	}
	// The corrupt line is copied unchanged: one bad record never fails the
	// export, and the summary counts it as corrupt instead.
	if strings.Count(plain, corrupt) != 1 {
		t.Errorf("corrupt line was rewritten:\n%s", plain)
	}

	gz := string(gunzipEntry(t, zipEntry(t, dest, "logs/ashgate.jsonl.1.gz")))
	for _, want := range []string{`"dest":"93.184.*.*:8443"`, `"dest":"127.0.0.1:5353"`} {
		if !strings.Contains(gz, want) {
			t.Errorf("logs/ashgate.jsonl.1.gz missing %q\n---\n%s", want, gz)
		}
	}
	if strings.Contains(gz, "93.184.216.35") {
		t.Errorf("logs/ashgate.jsonl.1.gz leaked the public destination:\n%s", gz)
	}
}

// TestExportKeepsDestWithNoRedactDest: the opt-out keeps the destination
// readable, for a bundle that stays on the operator's machine.
func TestExportKeepsDestWithNoRedactDest(t *testing.T) {
	logDir := t.TempDir()
	writeDestLogs(t, logDir, []string{"93.184.216.34:443"}, []string{"93.184.216.35:8443"})

	dest := filepath.Join(t.TempDir(), "diag.zip")
	if _, err := Export(context.Background(), ExportOptions{
		LogDir: logDir, DestPath: dest, NoRedactDest: true,
	}); err != nil {
		t.Fatalf("Export: %v", err)
	}

	plain := string(zipEntry(t, dest, "logs/ashgate.jsonl"))
	if !strings.Contains(plain, `"dest":"93.184.216.34:443"`) {
		t.Errorf("logs/ashgate.jsonl lost the destination:\n%s", plain)
	}
	gz := string(gunzipEntry(t, zipEntry(t, dest, "logs/ashgate.jsonl.1.gz")))
	if !strings.Contains(gz, `"dest":"93.184.216.35:8443"`) {
		t.Errorf("logs/ashgate.jsonl.1.gz lost the destination:\n%s", gz)
	}
}

// secretVariants returns the encodings a leak could hide in.
func secretVariants(secret string) []string {
	out := []string{
		secret,
		strings.ToUpper(secret),
		strings.ToLower(secret),
		url.QueryEscape(secret),
		url.PathEscape(secret),
		base64.StdEncoding.EncodeToString([]byte(secret)),
		base64.RawStdEncoding.EncodeToString([]byte(secret)),
		base64.URLEncoding.EncodeToString([]byte(secret)),
		base64.RawURLEncoding.EncodeToString([]byte(secret)),
	}
	if looksUUID(secret) {
		dashless := strings.ReplaceAll(secret, "-", "")
		out = append(out, dashless, strings.ToUpper(dashless))
	}
	return out
}

func looksUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}
