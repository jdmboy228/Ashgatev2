package logging

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// helpers

func newTestLogger(t *testing.T, opts Options) *Logger {
	t.Helper()
	if opts.Dir == "" {
		opts.Dir = t.TempDir()
	}
	l, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func flush(t *testing.T, l *Logger) {
	t.Helper()
	if !l.Flush(5 * time.Second) {
		t.Fatal("Flush timed out")
	}
}

func readJSONL(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return parseLines(t, data, path)
}

func readGzJSONL(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip %s: %v", path, err)
	}
	defer gz.Close()
	data, err := io.ReadAll(gz)
	if err != nil {
		t.Fatalf("read gzip %s: %v", path, err)
	}
	return parseLines(t, data, path)
}

func parseLines(t *testing.T, data []byte, name string) []map[string]any {
	t.Helper()
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("%s: bad JSON line %q: %v", name, line, err)
		}
		out = append(out, m)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("%s: scan: %v", name, err)
	}
	return out
}

func findByEvent(lines []map[string]any, event string) []map[string]any {
	var out []map[string]any
	for _, m := range lines {
		if m["event"] == event {
			out = append(out, m)
		}
	}
	return out
}

func findOne(t *testing.T, lines []map[string]any, event string) map[string]any {
	t.Helper()
	got := findByEvent(lines, event)
	if len(got) == 0 {
		t.Fatalf("no record with event %q in %v", event, eventNames(lines))
	}
	return got[0]
}

func eventNames(lines []map[string]any) []string {
	out := make([]string, 0, len(lines))
	for _, m := range lines {
		s, _ := m["event"].(string)
		out = append(out, s)
	}
	return out
}

func num(t *testing.T, m map[string]any, key string) float64 {
	t.Helper()
	v, ok := m[key]
	if !ok {
		t.Fatalf("missing %q in %v", key, m)
	}
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("%q is %T, not a number", key, v)
	}
	return f
}

func str(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key]
	if !ok {
		t.Fatalf("missing %q in %v", key, m)
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("%q is %T, not a string", key, v)
	}
	return s
}

func wantString(t *testing.T, m map[string]any, key, want string) {
	t.Helper()
	if got := str(t, m, key); got != want {
		t.Fatalf("%s = %q, want %q", key, got, want)
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

// ---------------------------------------------------------------------------
// package-level safety

func TestPackageCallsBeforeInitAreSafe(t *testing.T) {
	old := Default()
	defaultLogger.Store(nil)
	defer defaultLogger.Store(old)

	ctx := context.Background()
	Debug(ctx, "app", "x", "debug before init")
	Info(ctx, "app", "x", "info before init")
	Warn(ctx, "app", "x", "warn before init")
	Error(ctx, "app", "x", "error before init", errors.New("boom"))
	ErrorWithStack(ctx, "app", "x", "error before init", errors.New("boom"))
	Event(ctx, slog.LevelInfo, "app", "x", "event before init")

	sub, op := StartOp(ctx, "app", "test.op", "no logger")
	if op == nil || sub == nil {
		t.Fatal("StartOp returned nil before Init")
	}
	op.End(nil)

	Flush(10 * time.Millisecond)
	if RunID() == "" || len(RunID()) != 12 {
		t.Fatalf("RunID before Init = %q", RunID())
	}
	if LogDir() == "" {
		t.Fatal("LogDir is empty before Init")
	}
	if Levels() == nil {
		t.Fatal("Levels is nil before Init")
	}
	if stats := Stats(); stats != (WriterStats{}) {
		t.Fatalf("Stats before Init = %+v", stats)
	}
	if got := WriteCrash(ctx, "g", "boom", nil); got != "" {
		t.Fatalf("WriteCrash before Init = %q", got)
	}
	// Recover must not panic when it catches nothing.
	func() { defer Recover(ctx, "no-panic") }()
	if err := Close(); err != nil {
		t.Fatalf("Close before Init: %v", err)
	}
}

// ---------------------------------------------------------------------------
// schema

func TestSchemaFields(t *testing.T) {
	l := newTestLogger(t, Options{Level: slog.LevelDebug})

	ctx := context.Background()
	ctx = WithOpID(ctx, "op-123456789")
	ctx = WithConnID(ctx, "conn-42")
	ctx = WithParentID(ctx, "parent-7")
	ctx = WithGoroutine(ctx, "worker-1")

	l.Event(ctx, slog.LevelInfo, "routing", EventRoutingRuleMatch, "rule matched",
		"target", "example.com", "count", 3, "ok", true)
	flush(t, l)

	lines := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1: %v", len(lines), eventNames(lines))
	}
	m := lines[0]

	ts := str(t, m, "ts")
	if !strings.HasSuffix(ts, "Z") {
		t.Fatalf("ts %q is not UTC", ts)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000Z", ts); err != nil {
		t.Fatalf("ts %q: %v", ts, err)
	}
	tsLocal := str(t, m, "ts_local")
	parsedLocal, err := time.Parse(time.RFC3339Nano, tsLocal)
	if err != nil {
		t.Fatalf("ts_local %q: %v", tsLocal, err)
	}
	if !strings.HasSuffix(ts, "."+ts[20:23]+"Z") {
		t.Fatalf("ts %q does not carry milliseconds", ts)
	}
	_ = parsedLocal

	wantString(t, m, "level", "INFO")
	wantString(t, m, "event", EventRoutingRuleMatch)
	wantString(t, m, "component", "routing")
	wantString(t, m, "msg", "rule matched")
	wantString(t, m, "run_id", l.RunID())
	if got := str(t, m, "run_id"); len(got) != 12 {
		t.Fatalf("run_id %q is not 12 characters", got)
	}
	wantString(t, m, "op_id", "op-123456789")
	wantString(t, m, "conn_id", "conn-42")
	wantString(t, m, "parent_id", "parent-7")
	wantString(t, m, "goroutine", "worker-1")
	if got := num(t, m, "pid"); got != float64(os.Getpid()) {
		t.Fatalf("pid = %v, want %d", got, os.Getpid())
	}
	src := str(t, m, "source")
	if !strings.Contains(src, "logging_test.go") {
		t.Fatalf("source = %q, want the test call site", src)
	}
	wantString(t, m, "target", "example.com")
	if got := num(t, m, "count"); got != 3 {
		t.Fatalf("count = %v", got)
	}
	if v, ok := m["ok"].(bool); !ok || !v {
		t.Fatalf("ok = %v", m["ok"])
	}
}

func TestSchemaDefaultsAndCollisions(t *testing.T) {
	l := newTestLogger(t, Options{})
	l.Info(context.Background(), "", "", "plain message",
		"msg", "shadowed", "level", "DEBUG", "pid", 999, "duration_ms", 0,
		"event", "evil", "component", "evil2")
	flush(t, l)

	m := findOne(t, readJSONL(t, filepath.Join(l.LogDir(), mainLogName)), "log.message")
	wantString(t, m, "event", "log.message")
	wantString(t, m, "component", "app")
	wantString(t, m, "msg", "plain message")
	wantString(t, m, "level", "INFO")
	if got := num(t, m, "pid"); got != float64(os.Getpid()) {
		t.Fatalf("reserved pid overwritten: %v", got)
	}
	wantString(t, m, "attr_msg", "shadowed")
	wantString(t, m, "attr_level", "DEBUG")
	wantString(t, m, "attr_event", "evil")
	wantString(t, m, "attr_component", "evil2")
	if got := num(t, m, "attr_pid"); got != 999 {
		t.Fatalf("attr_pid = %v", got)
	}
	if _, ok := m["duration_ms"]; !ok {
		t.Fatal("explicit duration_ms=0 was omitted")
	}
	if got := num(t, m, "duration_ms"); got != 0 {
		t.Fatalf("duration_ms = %v, want 0", got)
	}
}

func TestGroupAttrsAreFlattened(t *testing.T) {
	l := newTestLogger(t, Options{})
	l.Info(context.Background(), "app", "x", "grouped",
		slog.Group("net", slog.String("host", "example.com"), slog.Int("port", 443)))
	flush(t, l)
	m := findOne(t, readJSONL(t, filepath.Join(l.LogDir(), mainLogName)), "x")
	wantString(t, m, "net.host", "example.com")
	if got := num(t, m, "net.port"); got != 443 {
		t.Fatalf("net.port = %v", got)
	}
}

// ---------------------------------------------------------------------------
// operations

func TestStartOpEnd(t *testing.T) {
	l := newTestLogger(t, Options{Level: slog.LevelDebug})
	ctx := context.Background()

	okCtx, okOp := l.StartOp(ctx, "config", EventConfigLoadStart, "load config")
	okOp.End(nil)
	okOp.End(errors.New("second End must be ignored"))

	errCtx, errOp := l.StartOp(ctx, "subs", EventSubsFetchStart, "fetch subs")
	errOp.End(fmt.Errorf("boom: %w", io.EOF))

	toCtx, toOp := l.StartOp(ctx, "tunnel", EventTunnelConnectStart, "connect")
	toOp.End(fmt.Errorf("slow: %w", context.DeadlineExceeded))

	cancelCtx, cancelOp := l.StartOp(ctx, "tunnel", EventTunnelDisconnect, "disconnect")
	cancelOp.End(context.Canceled)

	levelCtx, levelOp := l.StartOpLevel(ctx, slog.LevelWarn, "failover", EventFailoverProbeStart, "probe")
	levelOp.End(nil)

	_ = okCtx
	_ = errCtx
	_ = toCtx
	_ = cancelCtx
	_ = levelCtx

	// StartSubOp moves the current op id to parent_id.
	parent := WithOpID(ctx, "parent-op")
	subCtx, subOp := l.StartSubOp(parent, "routing", "routing.decision", "decide")
	if got := ParentIDFrom(subCtx); got != "parent-op" {
		t.Fatalf("parent id = %q", got)
	}
	if OpIDFrom(subCtx) == "parent-op" || OpIDFrom(subCtx) == "" {
		t.Fatalf("sub op id = %q", OpIDFrom(subCtx))
	}
	subOp.End(nil)

	flush(t, l)
	lines := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))

	for _, ev := range []string{
		EventConfigLoadStart + ".start", EventConfigLoadStart + ".end",
		EventSubsFetchStart + ".start", EventSubsFetchStart + ".end",
		EventTunnelConnectStart + ".start", EventTunnelConnectStart + ".end",
		EventTunnelDisconnect + ".start", EventTunnelDisconnect + ".end",
		EventFailoverProbeStart + ".start", EventFailoverProbeStart + ".end",
		"routing.decision.start", "routing.decision.end",
	} {
		findOne(t, lines, ev)
	}

	okStart := findOne(t, lines, EventConfigLoadStart+".start")
	wantString(t, okStart, "level", "INFO")
	if str(t, okStart, "op_id") == "" {
		t.Fatal("start record has no op_id")
	}
	if src := str(t, okStart, "source"); !strings.Contains(src, "logging_test.go") {
		t.Fatalf("start source = %q, want the test call site", src)
	}
	okEnd := findOne(t, lines, EventConfigLoadStart+".end")
	if src := str(t, okEnd, "source"); !strings.Contains(src, "logging_test.go") {
		t.Fatalf("end source = %q, want the test call site", src)
	}
	wantString(t, okEnd, "result", "ok")
	wantString(t, okEnd, "level", "INFO")
	if _, present := okEnd["duration_ms"]; !present {
		t.Fatal("end record has no duration_ms")
	}

	errEnd := findOne(t, lines, EventSubsFetchStart+".end")
	wantString(t, errEnd, "result", "error")
	wantString(t, errEnd, "level", "ERROR")
	if !strings.Contains(str(t, errEnd, "err"), "boom") {
		t.Fatalf("err = %q", str(t, errEnd, "err"))
	}
	if str(t, errEnd, "err_type") == "" {
		t.Fatal("err_type missing")
	}
	chain, ok := errEnd["err_chain"].([]any)
	if !ok || len(chain) < 2 {
		t.Fatalf("err_chain = %v", errEnd["err_chain"])
	}

	toEnd := findOne(t, lines, EventTunnelConnectStart+".end")
	wantString(t, toEnd, "result", "timeout")
	wantString(t, toEnd, "level", "WARN")
	wantString(t, toEnd, "err_code", "ctx:deadline")

	cancelEnd := findOne(t, lines, EventTunnelDisconnect+".end")
	wantString(t, cancelEnd, "result", "cancelled")
	wantString(t, cancelEnd, "level", "WARN")
	wantString(t, cancelEnd, "err_code", "ctx:canceled")

	levelEnd := findOne(t, lines, EventFailoverProbeStart+".end")
	wantString(t, levelEnd, "result", "ok")
	wantString(t, levelEnd, "level", "WARN")

	subEnd := findOne(t, lines, "routing.decision.end")
	wantString(t, subEnd, "parent_id", "parent-op")
}

func TestErrorDetails(t *testing.T) {
	l := newTestLogger(t, Options{})
	ctx := context.Background()

	joinErr := errors.Join(fmt.Errorf("first: %w", io.EOF), errors.New("second"))
	l.Error(ctx, "tunnel", EventTunnelConnectFailed, "join failed", joinErr)
	l.Error(ctx, "process", "process.spawn", "win32 failed", fmt.Errorf("open: %w", syscall.Errno(5)))
	l.Error(ctx, "network", "net.dial", "timeout", fmt.Errorf("dial: %w", timeoutError{}))
	flush(t, l)

	lines := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))
	joined := findByEvent(lines, EventTunnelConnectFailed)[0]
	chain, ok := joined["err_chain"].([]any)
	if !ok {
		t.Fatalf("err_chain = %v", joined["err_chain"])
	}
	var chainStrings []string
	for _, v := range chain {
		chainStrings = append(chainStrings, v.(string))
	}
	joinedChain := strings.Join(chainStrings, "|")
	for _, want := range []string{"first: EOF", "EOF", "second"} {
		if !strings.Contains(joinedChain, want) {
			t.Fatalf("err_chain %q missing %q", joinedChain, want)
		}
	}
	if strings.Count(joinedChain, "EOF") < 2 {
		t.Fatalf("err_chain %q lost the wrapped cause", joinedChain)
	}
	if str(t, joined, "err_type") == "" {
		t.Fatal("err_type missing for errors.Join")
	}

	win := findByEvent(lines, "process.spawn")[0]
	wantString(t, win, "err_code", "win32:5")
	if str(t, win, "err_type") == "" {
		t.Fatal("err_type missing for wrapped errno")
	}

	netErr := findByEvent(lines, "net.dial")[0]
	wantString(t, netErr, "err_code", "net:timeout")
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// ---------------------------------------------------------------------------
// storage: rotation, errors.jsonl, queues, crash

func TestRotationAndGzip(t *testing.T) {
	l := newTestLogger(t, Options{
		MaxBytes:      1024,
		MaxFiles:      3,
		FlushInterval: 10 * time.Millisecond,
	})
	payload := strings.Repeat("x", 120)
	for i := 0; i < 40; i++ {
		l.Info(context.Background(), "perf", "test.line", "line", "payload", payload, "n", i)
	}
	flush(t, l)

	if got := l.Stats().Rotations; got == 0 {
		t.Fatal("no rotations recorded")
	}
	archive := filepath.Join(l.LogDir(), mainLogName+".1.gz")
	if _, err := os.Stat(archive); err != nil {
		t.Fatalf("archive %s: %v", archive, err)
	}
	archived := readGzJSONL(t, archive)
	if len(archived) == 0 {
		t.Fatal("archive is empty")
	}
	foundRotate := false
	all := archived
	if cur, err := os.Stat(filepath.Join(l.LogDir(), mainLogName)); err == nil && cur.Size() > 0 {
		all = append(all, readJSONL(t, filepath.Join(l.LogDir(), mainLogName))...)
	}
	for i := 2; i <= 3; i++ {
		p := filepath.Join(l.LogDir(), fmt.Sprintf("%s.%d.gz", mainLogName, i))
		if _, err := os.Stat(p); err == nil {
			all = append(all, readGzJSONL(t, p)...)
		}
	}
	for _, m := range all {
		if m["event"] == EventLogRotate {
			foundRotate = true
			break
		}
	}
	if !foundRotate {
		t.Fatal("log.rotate event was not written")
	}
}

func TestErrorsFileReceivesWarnAndErrorOnly(t *testing.T) {
	l := newTestLogger(t, Options{Level: slog.LevelDebug})
	ctx := context.Background()
	l.Debug(ctx, "app", "t.debug", "debug")
	l.Info(ctx, "app", "t.info", "info")
	l.Warn(ctx, "app", "t.warn", "warn")
	l.Error(ctx, "app", "t.error", "error", errors.New("bad"))
	flush(t, l)

	main := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))
	if got := len(findByEvent(main, "t.debug")); got != 1 {
		t.Fatalf("debug in main log: %d", got)
	}
	errs := readJSONL(t, filepath.Join(l.LogDir(), errorLogName))
	if got := len(findByEvent(errs, "t.debug")); got != 0 {
		t.Fatalf("DEBUG leaked into errors.jsonl: %d", got)
	}
	if got := len(findByEvent(errs, "t.info")); got != 0 {
		t.Fatalf("INFO leaked into errors.jsonl: %d", got)
	}
	if got := len(findByEvent(errs, "t.warn")); got != 1 {
		t.Fatalf("WARN missing from errors.jsonl: %d", got)
	}
	if got := len(findByEvent(errs, "t.error")); got != 1 {
		t.Fatalf("ERROR missing from errors.jsonl: %d", got)
	}
}

func TestQueueOverflowDropsNonErrorsButNeverErrors(t *testing.T) {
	dir := t.TempDir()
	w, err := newAsyncWriter(writerOptions{
		dir:           dir,
		queueSize:     1,
		prioSize:      1,
		mainMaxBytes:  1 << 20,
		mainMaxFiles:  2,
		flushInterval: time.Hour, // no background draining; the test drives it
	})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	var droppedReported int64
	w.onDropped = func(n int64) { droppedReported += n }

	first := logRecord{line: []byte(`{"event":"first"}`), level: slog.LevelInfo}
	second := logRecord{line: []byte(`{"event":"second"}`), level: slog.LevelInfo}
	w.write(first)
	w.write(second) // queue holds one; this one must be dropped
	if got := w.dropped.Load(); got != 1 {
		t.Fatalf("dropped = %d, want 1", got)
	}
	w.reportDropped()
	if droppedReported != 1 {
		t.Fatalf("dropped_count reported as %d, want 1", droppedReported)
	}
	if got := w.dropped.Load(); got != 0 {
		t.Fatalf("dropped counter not reset: %d", got)
	}
	if got := w.Stats().Dropped; got != 1 {
		t.Fatalf("cumulative dropped = %d, want 1", got)
	}

	const errorsWritten = 25
	for i := 0; i < errorsWritten; i++ {
		line := []byte(fmt.Sprintf(`{"event":"boom","n":%d}`, i))
		w.write(logRecord{line: line, level: slog.LevelError})
	}
	w.drainAll()

	lines := readJSONL(t, filepath.Join(dir, errorLogName))
	if len(lines) != errorsWritten {
		t.Fatalf("errors.jsonl has %d lines, want %d", len(lines), errorsWritten)
	}
	seen := make(map[int]struct{}, errorsWritten)
	for _, m := range lines {
		if ev, _ := m["event"].(string); ev != "boom" {
			t.Fatalf("unexpected record %v in errors.jsonl", m)
		}
		seen[int(num(t, m, "n"))] = struct{}{}
	}
	for i := 0; i < errorsWritten; i++ {
		if _, ok := seen[i]; !ok {
			t.Fatalf("ERROR %d was lost", i)
		}
	}
}

func TestWriteCrashAndRecover(t *testing.T) {
	dir := t.TempDir()
	if err := Init(Options{Dir: dir, Level: slog.LevelDebug}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = Close()
	}()

	ctx := WithOpID(WithConnID(context.Background(), "conn-crash"), "op-crash")
	Go(ctx, "crash-worker", func(context.Context) {
		panic("kaboom")
	})

	var crashPath string
	waitFor(t, 3*time.Second, func() bool {
		matches, _ := filepath.Glob(filepath.Join(dir, "crash-*.jsonl"))
		if len(matches) > 0 {
			crashPath = matches[0]
			return true
		}
		return false
	})
	// WriteCrash writes crash-*.jsonl before calling directWrite on ashgate.jsonl
	// and errors.jsonl, so wait until the panicking goroutine finishes both
	// synchronous writes before asserting their contents.
	mainPath := filepath.Join(dir, mainLogName)
	errPath := filepath.Join(dir, errorLogName)
	hasEvent := func(path, want string) bool {
		data, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		for _, line := range bytes.Split(data, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var m map[string]any
			if json.Unmarshal(line, &m) == nil && m["event"] == want {
				return true
			}
		}
		return false
	}
	waitFor(t, 3*time.Second, func() bool {
		return hasEvent(mainPath, EventRuntimePanic) && hasEvent(errPath, EventRuntimePanic)
	})
	Flush(5 * time.Second)

	crash := readJSONL(t, crashPath)
	if len(crash) != 1 {
		t.Fatalf("crash file has %d records", len(crash))
	}
	m := crash[0]
	wantString(t, m, "event", EventRuntimePanic)
	wantString(t, m, "component", "diag")
	wantString(t, m, "level", "ERROR")
	wantString(t, m, "goroutine", "crash-worker")
	wantString(t, m, "op_id", "op-crash")
	wantString(t, m, "conn_id", "conn-crash")
	if !strings.Contains(str(t, m, "msg"), "kaboom") {
		t.Fatalf("msg = %q", str(t, m, "msg"))
	}
	if !strings.Contains(str(t, m, "stack"), "goroutine") {
		t.Fatalf("stack missing: %.100q", str(t, m, "stack"))
	}

	main := readJSONL(t, mainPath)
	if got := len(findByEvent(main, EventRuntimePanic)); got != 1 {
		t.Fatalf("main log has %d runtime.panic records", got)
	}
	errs := readJSONL(t, errPath)
	if got := len(findByEvent(errs, EventRuntimePanic)); got != 1 {
		t.Fatalf("errors.jsonl has %d runtime.panic records", got)
	}
}

// ---------------------------------------------------------------------------
// levels

func TestLevelEnvironment(t *testing.T) {
	t.Setenv("ASHGATE_LOG_LEVEL", "debug")
	t.Setenv("ASHGATE_LOG_COMPONENTS", "routing=warn, tunnel=debug ,bogus=,bad")

	lc := NewLevelController()
	if !lc.Enabled("app", slog.LevelDebug) {
		t.Fatal("global DEBUG from ASHGATE_LOG_LEVEL not applied")
	}
	if lc.Enabled("routing", slog.LevelInfo) {
		t.Fatal("routing=warn did not suppress INFO")
	}
	if !lc.Enabled("routing", slog.LevelWarn) {
		t.Fatal("routing WARN was suppressed")
	}
	if !lc.Enabled("tunnel", slog.LevelDebug) {
		t.Fatal("tunnel=debug not applied")
	}

	global, comps := lc.Snapshot()
	if global != "DEBUG" || comps["routing"] != "WARN" || comps["tunnel"] != "DEBUG" {
		t.Fatalf("Snapshot = %q %v", global, comps)
	}
	if _, ok := ParseLevel("nonsense"); ok {
		t.Fatal("ParseLevel accepted nonsense")
	}
}

func TestDynamicAndPerComponentLevels(t *testing.T) {
	l := newTestLogger(t, Options{})
	lc := l.Levels()
	ctx := context.Background()

	l.Debug(ctx, "routing", "routing.rule.match", "hidden")
	flush(t, l)
	mainPath := filepath.Join(l.LogDir(), mainLogName)
	if got := len(findByEvent(readJSONL(t, mainPath), "routing.rule.match")); got != 0 {
		t.Fatalf("DEBUG record was written at INFO level: %d", got)
	}

	lc.SetComponentLevel("routing", slog.LevelDebug)
	l.Debug(ctx, "routing", "routing.rule.match", "visible")
	l.Debug(ctx, "tunnel", "tunnel.connect.start", "still hidden")
	flush(t, l)
	lines := readJSONL(t, mainPath)
	if got := len(findByEvent(lines, "routing.rule.match")); got != 1 {
		t.Fatalf("routing DEBUG = %d, want 1", got)
	}
	if got := len(findByEvent(lines, "tunnel.connect.start")); got != 0 {
		t.Fatalf("tunnel DEBUG leaked: %d", got)
	}

	lc.ClearComponentLevel("routing")
	l.Debug(ctx, "routing", "routing.rule.match", "hidden again")
	flush(t, l)
	if got := len(findByEvent(readJSONL(t, mainPath), "routing.rule.match")); got != 1 {
		t.Fatalf("cleared override still emitted: %d", got)
	}

	lc.SetLevel(slog.LevelWarn)
	l.Info(ctx, "app", "app.info", "filtered")
	l.Warn(ctx, "app", "app.warn", "kept")
	flush(t, l)
	lines = readJSONL(t, mainPath)
	if got := len(findByEvent(lines, "app.info")); got != 0 {
		t.Fatalf("INFO written at WARN level: %d", got)
	}
	findOne(t, lines, "app.warn")

	changes := findByEvent(lines, EventLogLevelChange)
	if len(changes) == 0 {
		t.Fatal("no log.level.change record")
	}
	last := changes[len(changes)-1]
	wantString(t, last, "old", "INFO")
	wantString(t, last, "new", "WARN")

	global, _ := lc.Snapshot()
	if global != "WARN" {
		t.Fatalf("Snapshot global = %q", global)
	}
}

// ---------------------------------------------------------------------------
// rate limiter

func TestRateLimiterFirstAlwaysAndSummary(t *testing.T) {
	r := NewRateLimiter(150*time.Millisecond, 4096)
	if emit, sup := r.Allow("k"); !emit || sup != 0 {
		t.Fatalf("first Allow = %v,%d", emit, sup)
	}
	for i := int64(1); i <= 3; i++ {
		emit, sup := r.Allow("k")
		if emit || sup != i {
			t.Fatalf("Allow #%d = %v,%d", i+1, emit, sup)
		}
	}
	var gotKey string
	var gotCount int64
	calls := 0
	r.FlushSummaries(func(key string, count int64, firstSeen, lastSeen time.Time) {
		calls++
		gotKey = key
		gotCount = count
		if firstSeen.IsZero() || lastSeen.Before(firstSeen) {
			t.Errorf("bad timestamps: %v %v", firstSeen, lastSeen)
		}
	})
	if calls != 1 || gotKey != "k" || gotCount != 3 {
		t.Fatalf("summary = calls %d key %q count %d", calls, gotKey, gotCount)
	}
	// A summary does not reopen the window: the key stays suppressed until
	// the window expires.
	if emit, sup := r.Allow("k"); emit || sup != 1 {
		t.Fatalf("Allow after summary = %v,%d, want false,1", emit, sup)
	}

	time.Sleep(200 * time.Millisecond)
	if emit, _ := r.Allow("k"); !emit {
		t.Fatal("first Allow after window did not emit")
	}
}

func TestRateLimiterBoundsAndPeriodicFlush(t *testing.T) {
	bounded := NewRateLimiter(time.Hour, 2)
	for _, k := range []string{"a", "b", "c", "d"} {
		bounded.Allow(k)
	}
	if got := bounded.Len(); got > 2 {
		t.Fatalf("len = %d, want <= 2", got)
	}

	r := NewRateLimiter(time.Hour, 100)
	r.Allow("x")
	r.Allow("x")
	r.Allow("x")
	summaries := make(chan int64, 1)
	stop := r.Start(10*time.Millisecond, func(key string, count int64, _ time.Time, _ time.Time) {
		if key == "x" {
			select {
			case summaries <- count:
			default:
			}
		}
	})
	defer stop()
	select {
	case count := <-summaries:
		if count != 2 {
			t.Fatalf("periodic summary count = %d", count)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("periodic flush did not emit a summary")
	}
}

// ---------------------------------------------------------------------------
// watchdog

func TestWatchdogSlowAndStalled(t *testing.T) {
	l := newTestLogger(t, Options{})
	wd := NewWatchdog(l)
	defer wd.Close()

	ctx := WithOpID(context.Background(), "op-watch")
	wd.Track(ctx, "tunnel", "slow-connect", 40*time.Millisecond)

	stopped := wd.Track(context.Background(), "tunnel", "quick-connect", 200*time.Millisecond)
	stopped()

	time.Sleep(200 * time.Millisecond)
	flush(t, l)

	lines := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))
	slow := findOne(t, lines, EventWatchdogOpSlow)
	wantString(t, slow, "op_id", "op-watch")
	wantString(t, slow, "operation", "slow-connect")
	if num(t, slow, "threshold_ms") != 40 {
		t.Fatalf("threshold_ms = %v", num(t, slow, "threshold_ms"))
	}
	stalled := findOne(t, lines, EventWatchdogGoroutineStalled)
	wantString(t, stalled, "level", "ERROR")
	if num(t, stalled, "goroutines") < 1 {
		t.Fatalf("goroutines = %v", num(t, stalled, "goroutines"))
	}
	if str(t, stalled, "stack") == "" {
		t.Fatal("stalled record has no stack")
	}
	for _, m := range findByEvent(lines, EventWatchdogOpSlow) {
		if m["operation"] == "quick-connect" {
			t.Fatal("stopped operation reported as slow")
		}
	}
}

func TestWatchdogHeartbeat(t *testing.T) {
	l := newTestLogger(t, Options{})
	wd := NewWatchdog(l)
	defer wd.Close()

	stop := wd.RegisterHeartbeat("hb-loop", 25*time.Millisecond)
	defer stop()
	time.Sleep(150 * time.Millisecond)
	flush(t, l)

	lines := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))
	var found bool
	for _, m := range findByEvent(lines, EventWatchdogGoroutineStalled) {
		if m["heartbeat"] == "hb-loop" {
			found = true
			if num(t, m, "interval_ms") != 25 {
				t.Fatalf("interval_ms = %v", num(t, m, "interval_ms"))
			}
		}
	}
	if !found {
		t.Fatalf("no heartbeat stall record: %v", eventNames(lines))
	}
}

// ---------------------------------------------------------------------------
// performance sampler

type fakeMetrics struct {
	tcp, udp, udpDrops, logQueue, logDrops int64
}

func (f fakeMetrics) ActiveTCP() int64     { return f.tcp }
func (f fakeMetrics) ActiveUDP() int64     { return f.udp }
func (f fakeMetrics) UDPQueueDrops() int64 { return f.udpDrops }
func (f fakeMetrics) LogQueueLen() int64   { return f.logQueue }
func (f fakeMetrics) LogDropped() int64    { return f.logDrops }

func TestPerfSamplerSnapshotAndAnomaly(t *testing.T) {
	l := newTestLogger(t, Options{})
	p := NewPerfSampler(l, time.Hour, fakeMetrics{tcp: 2, udp: 3, udpDrops: 4, logQueue: 5, logDrops: 6})
	p.Sample()
	flush(t, l)

	lines := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))
	snap := findOne(t, lines, EventPerfSnapshot)
	if num(t, snap, "goroutines") < 1 {
		t.Fatalf("goroutines = %v", num(t, snap, "goroutines"))
	}
	if _, ok := snap["heap_alloc_bytes"]; !ok {
		t.Fatal("heap_alloc_bytes missing")
	}
	if num(t, snap, "active_tcp") != 2 || num(t, snap, "udp_queue_drops") != 4 || num(t, snap, "log_queue_len") != 5 {
		t.Fatalf("metrics missing from snapshot: %v", snap)
	}
	anom := findOne(t, lines, EventPerfAnomaly)
	wantString(t, anom, "anomaly", "log_drops")
	wantString(t, anom, "level", "WARN")

	// Heap anomaly by threshold.
	p2 := NewPerfSampler(l, time.Hour, nil)
	p2.Limit.HeapAllocBytes = 1
	p2.Sample()
	flush(t, l)
	found := false
	for _, m := range findByEvent(readJSONL(t, filepath.Join(l.LogDir(), mainLogName)), EventPerfAnomaly) {
		if m["anomaly"] == "heap_alloc" {
			found = true
		}
	}
	if !found {
		t.Fatal("heap_alloc anomaly not emitted")
	}
}

func TestPerfSamplerStartStop(t *testing.T) {
	l := newTestLogger(t, Options{})
	p := NewPerfSampler(l, 10*time.Millisecond, nil)
	p.Start()
	p.Start() // idempotent
	time.Sleep(50 * time.Millisecond)
	p.Stop()
	p.Stop()
	flush(t, l)
	if got := len(findByEvent(readJSONL(t, filepath.Join(l.LogDir(), mainLogName)), EventPerfSnapshot)); got < 2 {
		t.Fatalf("snapshots = %d, want >= 2", got)
	}
}

// ---------------------------------------------------------------------------
// catalogue, source shortening and sanitize hooks

func TestEventCatalog(t *testing.T) {
	required := []string{
		EventAppStart, EventAppStop, EventAppSingleInstance,
		EventConfigLoadStart, EventConfigLoadEnd, EventConfigSaveStart, EventConfigSaveEnd,
		EventConfigDiff, EventDriverStart, EventDriverStop, EventDriverError,
		EventServiceStart, EventServiceStop, EventServiceCommand,
		EventKillSwitchEnable, EventKillSwitchDisable, EventKillSwitchSync,
		EventKillSwitchGuardStart, EventKillSwitchGuardStop, EventKillSwitchGuardTriggered,
		EventKillSwitchGuardDied, EventKillSwitchFirewallDisabled,
		EventUpdateCheckStart, EventUpdateCheckEnd, EventUpdateOpen,
		EventTestAPIEnabled, EventTestAPIDisabled,
		EventUIWindowOpen, EventUIWindowClose, EventUIWindowHide, EventUIWindowShow,
		EventUITabSwitch, EventUIDialogOpen, EventUIDialogClose, EventUIButtonClick,
		EventUIToggleChange, EventUIMenuClick, EventUISettingChange, EventUIRuleChange,
		EventUIProxyChange, EventUIFilterChange, EventUISortChange, EventUIErrorUnhandled,
		EventProcessDiscover, EventProcessUnknownDrop, EventRoutingRuleMatch,
		EventRoutingRuleAutoMatch, EventRoutingRuleChildInherit, EventRoutingRuleCompanion,
		EventRoutingDecision, EventRoutingDecisionSummary, EventRoutingConfigApply,
		EventRoutingRUViaProxy, EventRoutingRUBypassed, EventRoutingRUIPConflict, EventRoutingChildDownloadBlock,
		EventTunnelSessionStart, EventTunnelSessionStop, EventTunnelConnectStart,
		EventTunnelConnectEnd, EventTunnelConnectFailed, EventTunnelHandshakeEnd,
		EventTunnelDisconnect, EventTunnelTimeout, EventTunnelTrafficStats,
		EventVLESSBridgeStart, EventVLESSBridgeStop, EventVLESSBridgeRestart, EventVLESSBridgeFailed, EventVLESSXHTTPRotate,
		EventFailoverSuspect, EventFailoverCheckStart, EventFailoverCheckEnd,
		EventFailoverReconnectAttempt, EventFailoverServerSwitch, EventFailoverProbeStart,
		EventFailoverProbeEnd, EventFailoverServerReturn,
		EventSubsFetchStart, EventSubsFetchEnd, EventSubsUpdateApplied,
		EventNetAdapterChange, EventNetRouteChange,
		EventDNSBootstrapStart, EventDNSBootstrapEnd, EventDNSQueryProxy,
		EventDNSQueryDirect, EventDNSQueryFailed, EventDNSSystemRoute, EventDNSRedirected,
		EventSysPowerSuspend, EventSysPowerResume, EventSysPrivilegeDenied, EventSysWinAPIError,
		EventRuntimePanic, EventRuntimeCrashWritten,
		EventWatchdogOpSlow, EventWatchdogGoroutineStalled,
		EventPerfSnapshot, EventPerfAnomaly,
		EventLogLevelChange, EventLogRotate, EventLogBufferDropped,
		EventDiagExportStart, EventDiagExportEnd,
	}
	seen := make(map[string]struct{}, len(Catalog))
	for _, d := range Catalog {
		if _, dup := seen[d.Code]; dup {
			t.Fatalf("duplicate event code %q", d.Code)
		}
		seen[d.Code] = struct{}{}
		if d.Component == "" {
			t.Fatalf("event %q has no component", d.Code)
		}
		if d.Description == "" {
			t.Fatalf("event %q has no description", d.Code)
		}
		def, ok := LookupEvent(d.Code)
		if !ok || def != d {
			t.Fatalf("LookupEvent(%q) = %+v, %v", d.Code, def, ok)
		}
	}
	for _, code := range required {
		if _, ok := LookupEvent(code); !ok {
			t.Fatalf("catalogue is missing %q", code)
		}
	}
	if _, ok := LookupEvent("no.such.event"); ok {
		t.Fatal("LookupEvent accepted an unknown code")
	}
	if got := EventComponent("no.such.event"); got != "app" {
		t.Fatalf("EventComponent fallback = %q", got)
	}
}

func TestShortenSource(t *testing.T) {
	cases := []struct {
		file string
		line int
		want string
	}{
		{`C:\repo\ashgate-src\internal\gui\subs.go`, 412, "internal/gui/subs.go:412"},
		{"/repo/ashgate-src/internal/gui/subs.go", 412, "internal/gui/subs.go:412"},
		{"/repo/internal/tunnel/x.go", 7, "internal/tunnel/x.go:7"},
		{"ashgate/internal/logging/x.go", 9, "internal/logging/x.go:9"},
		{"/tmp/x.go", 3, "x.go:3"},
	}
	for _, c := range cases {
		if got := shortenSource(c.file, c.line); got != c.want {
			t.Fatalf("shortenSource(%q) = %q, want %q", c.file, got, c.want)
		}
	}
}

func TestSanitizeHooks(t *testing.T) {
	oldText, oldValue := SanitizeTextHook, SanitizeValueHook
	defer func() {
		SanitizeTextHook = oldText
		SanitizeValueHook = oldValue
	}()
	SanitizeTextHook = func(s string) string { return strings.ReplaceAll(s, "secret", "***") }
	SanitizeValueHook = func(key string, val any) any {
		if s, ok := val.(string); ok {
			return strings.ToUpper(s)
		}
		return val
	}

	l := newTestLogger(t, Options{})
	l.Error(context.Background(), "app", "x", "token secret leaked", fmt.Errorf("bad secret %w", io.EOF), "path", "secret.txt")
	flush(t, l)

	m := findOne(t, readJSONL(t, filepath.Join(l.LogDir(), mainLogName)), "x")
	wantString(t, m, "msg", "token *** leaked")
	if strings.Contains(str(t, m, "err"), "secret") {
		t.Fatalf("err not sanitized: %q", str(t, m, "err"))
	}
	wantString(t, m, "path", "SECRET.TXT")
}

func TestNewIDUniqueAndHex(t *testing.T) {
	seen := make(map[string]struct{}, 2000)
	for i := 0; i < 2000; i++ {
		id := NewID()
		if len(id) != 12 {
			t.Fatalf("id %q is not 12 characters", id)
		}
		for _, r := range id {
			if !strings.ContainsRune("0123456789abcdef", r) {
				t.Fatalf("id %q contains %q", id, r)
			}
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = struct{}{}
	}
}

func TestDirectories(t *testing.T) {
	for name, fn := range map[string]func() string{
		"DefaultLogDir": DefaultLogDir,
		"ServiceLogDir": ServiceLogDir,
		"UserLogDir":    UserLogDir,
	} {
		if got := fn(); got == "" {
			t.Fatalf("%s returned an empty path", name)
		}
	}
}

func TestConcurrentLoggingNoRace(t *testing.T) {
	l := newTestLogger(t, Options{QueueSize: 1024})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			ctx := WithGoroutine(context.Background(), fmt.Sprintf("g%d", g))
			for i := 0; i < 100; i++ {
				l.Info(ctx, "app", "concurrent", "line", "g", g, "i", i)
				if i%10 == 0 {
					l.Error(ctx, "app", "concurrent.error", "boom", fmt.Errorf("g%d: %w", g, io.EOF))
				}
			}
		}(g)
	}
	wg.Wait()
	flush(t, l)
	lines := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))
	if got := len(findByEvent(lines, "concurrent.error")); got != 80 {
		t.Fatalf("ERROR records = %d, want 80", got)
	}
}
