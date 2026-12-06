package app

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/diag"
	"ashgate/internal/logging"
)

func TestLogAppStopReason(t *testing.T) {
	dir := t.TempDir()
	if err := logging.Init(logging.Options{Dir: dir, Level: slog.LevelDebug}); err != nil {
		t.Fatalf("logging.Init: %v", err)
	}
	t.Cleanup(func() { _ = logging.Close() })
	logAppStop("gui", "session_end")
	logging.Flush(2 * time.Second)

	records, err := diag.Query(diag.QueryFilter{Dirs: []string{dir}, Event: logging.EventAppStop})
	if err != nil {
		t.Fatalf("query app.stop: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("got %d app.stop records, want 1", len(records))
	}
	r := records[0]
	if got := r.Fields["mode"]; got != "gui" {
		t.Errorf("mode = %v, want gui", got)
	}
	if got := r.Fields["reason"]; got != "session_end" {
		t.Errorf("reason = %v, want session_end", got)
	}
	uptime, ok := r.Fields["uptime_ms"].(float64)
	if !ok || uptime < 0 {
		t.Errorf("uptime_ms = %v, want a non-negative number", r.Fields["uptime_ms"])
	}
}

func TestQuoteArg(t *testing.T) {
	if quoteArg("curl.exe") != "curl.exe" {
		t.Fatal(quoteArg("curl.exe"))
	}
	if quoteArg(`C:\Program Files\a.exe`) != `"C:\Program Files\a.exe"` {
		t.Fatal(quoteArg(`C:\Program Files\a.exe`))
	}
	if quoteArg("") != `""` {
		t.Fatal("empty")
	}
}

func TestCheckCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ashgate.json")
	if err := config.Save(path, config.Default()); err != nil {
		t.Fatal(err)
	}
	if cmdCheck([]string{"-config", path}) != 0 {
		t.Fatal("expected valid config")
	}
	if cmdCheck([]string{"-nope"}) != 2 {
		t.Fatal("expected usage error")
	}
	if cmdCheck([]string{"-config"}) != 2 {
		t.Fatal("expected missing path")
	}
}

func TestRunRejectsUnsupportedHeadlessConfigs(t *testing.T) {
	t.Run("subscription", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ashgate.json")
		cfg := config.Default()
		cfg.Proxies = []config.Proxy{
			{Name: "sub", Type: "vless", Sub: &config.Subscription{Sealed: "opaque", Count: 1}},
		}
		if err := config.Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		if code := cmdRun([]string{"-config", path}); code != 1 {
			t.Fatalf("cmdRun exit code = %d, want 1", code)
		}
	})

	t.Run("kill switch", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ashgate.json")
		cfg := config.Default()
		cfg.KillSwitch = true
		if err := config.Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		if code := cmdRun([]string{"-config", path}); code != 1 {
			t.Fatalf("cmdRun exit code = %d, want 1", code)
		}
	})
}

func TestHelpTextNotesHeadlessLimits(t *testing.T) {
	if strings.Contains(helpText, "update.bat") {
		t.Error("helpText should not mention update.bat")
	}
	if !strings.Contains(helpText, "Kill Switch") || !strings.Contains(helpText, "3x-ui") {
		t.Error("helpText should explain run/service limitations for 3x-ui and Kill Switch")
	}
}

// writeStructuredLogs creates a small ashgate.jsonl in dir.
func writeStructuredLogs(t *testing.T, dir string) {
	t.Helper()
	l, err := logging.New(logging.Options{Dir: dir, Level: slog.LevelDebug})
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}
	ctx := context.Background()
	l.Info(ctx, "tunnel", logging.EventTunnelConnectStart, "connecting")
	l.Warn(ctx, "tunnel", logging.EventTunnelTimeout, "slow")
	l.Error(ctx, "tunnel", logging.EventTunnelConnectFailed, "failed", errors.New("refused"))
	l.Flush(2 * time.Second)
	_ = l.Close()
}

// runDispatch exercises dispatch in a fresh process: prepareConsole replaces
// the process-wide std handles on Windows, which must not disturb the test
// process's own output.
func runDispatch(t *testing.T, args ...string) int {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmdArgs := append([]string{"-test.run=TestLogsDispatchHelper", "--"}, args...)
	cmd := exec.Command(exe, cmdArgs...)
	cmd.Env = append(os.Environ(), "ASHGATE_TEST_DISPATCH=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		t.Fatalf("run dispatch: %v: %s", err, out)
	}
	return 0
}

// TestLogsDispatchHelper is the child half of runDispatch.
func TestLogsDispatchHelper(t *testing.T) {
	if os.Getenv("ASHGATE_TEST_DISPATCH") != "1" {
		return
	}
	sep := -1
	for i, a := range os.Args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(os.Args) {
		os.Exit(2)
	}
	os.Exit(dispatch(os.Args[sep+1:]))
}

func captureStdout(t *testing.T, fn func() int) (string, int) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	code := fn()
	_ = w.Close()
	os.Stdout = old
	data, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatalf("read captured stdout: %v", err)
	}
	return string(data), code
}

func TestLogsExportDispatch(t *testing.T) {
	logDir := t.TempDir()
	writeStructuredLogs(t, logDir)
	dest := filepath.Join(t.TempDir(), "ashgate-diag.zip")
	missingConfig := filepath.Join(t.TempDir(), "missing.json")

	if code := runDispatch(t,
		"logs", "export",
		"-dir", logDir,
		"-out", dest,
		"-config", missingConfig,
		"-service=false",
	); code != 0 {
		t.Fatalf("logs export exit code %d", code)
	}

	st, err := os.Stat(dest)
	if err != nil || st.Size() == 0 {
		t.Fatalf("bundle not written: %v", err)
	}
	zr, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatalf("open bundle: %v", err)
	}
	defer zr.Close()
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{"summary.md", "system.json", "config.redacted.json", "logs/ashgate.jsonl"} {
		if !names[want] {
			t.Errorf("bundle missing %s", want)
		}
	}
}

func TestLogsQueryCommand(t *testing.T) {
	logDir := t.TempDir()
	writeStructuredLogs(t, logDir)

	if cmdLogs(nil) != 2 {
		t.Error("logs without a subcommand should be a usage error")
	}
	if cmdLogs([]string{"bogus"}) != 2 {
		t.Error("unknown logs subcommand should be a usage error")
	}

	out, code := captureStdout(t, func() int {
		return cmdLogs([]string{"query", "--dir", logDir, "--level", "WARN", "--json"})
	})
	if code != 0 {
		t.Fatalf("logs query exit code %d", code)
	}
	lines := nonEmptyLines(out)
	if len(lines) != 2 { // one WARN, one ERROR
		t.Fatalf("level filter returned %d lines, want 2:\n%s", len(lines), out)
	}
	for _, line := range lines {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("--json output is not JSON: %q: %v", line, err)
		}
	}

	out, code = captureStdout(t, func() int {
		return cmdLogs([]string{"query", "-dir", logDir, "--event", "tunnel.*", "--limit", "1"})
	})
	if code != 0 {
		t.Fatalf("logs query exit code %d", code)
	}
	lines = nonEmptyLines(out)
	if len(lines) != 1 {
		t.Fatalf("limit returned %d lines:\n%s", len(lines), out)
	}
	if !strings.Contains(lines[0], "tunnel.") {
		t.Errorf("event glob output has no tunnel event: %q", lines[0])
	}

	// The same query through dispatch must work without any elevation step.
	if code := runDispatch(t, "logs", "query", "--dir", logDir, "--limit", "1"); code != 0 {
		t.Fatalf("dispatching logs query returned %d", code)
	}
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}
