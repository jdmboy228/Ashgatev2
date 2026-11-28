package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rules"
)

// The structured-logging tests run against a real logger in a temporary
// directory: they assert the schema fields the support tooling and the
// dashboards read.

// initTestLogging installs the process logger into a temp dir and closes it
// when the test ends (before the temp dir is removed).
func initTestLogging(t *testing.T, level slog.Level) string {
	t.Helper()
	dir := t.TempDir()
	if err := logging.Init(logging.Options{Dir: dir, Level: level}); err != nil {
		t.Fatalf("logging.Init: %v", err)
	}
	t.Cleanup(func() { _ = logging.Close() })
	return dir
}

// readLogs flushes the logger and parses ashgate.jsonl.
func readLogs(t *testing.T, dir string) []map[string]any {
	t.Helper()
	logging.Flush(5 * time.Second)
	data, err := os.ReadFile(filepath.Join(dir, "ashgate.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	var out []map[string]any
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad JSON line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

// findByEvent returns the records with the given event code.
func findByEvent(lines []map[string]any, event string) []map[string]any {
	var out []map[string]any
	for _, m := range lines {
		if m["event"] == event {
			out = append(out, m)
		}
	}
	return out
}

// num returns a JSON number field as float64.
func num(t *testing.T, m map[string]any, key string) float64 {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Fatalf("field %q = %v (%T), want number", key, m[key], m[key])
	}
	return v
}

// str returns a string field.
func str(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key].(string)
	if !ok {
		t.Fatalf("field %q = %v (%T), want string", key, m[key], m[key])
	}
	return v
}

// TestRoutingDecisionLogging: the first decision for a (process, rule, action)
// tuple is logged with the rule match behind it; a repeat is suppressed and
// shows up in the summary with its count. The process is announced once.
func TestRoutingDecisionLogging(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	proc := rules.Process{PID: 4242, Started: 1700000000, Name: "direct.exe", Path: `C:\Apps\direct.exe`}
	e, _ := newEngine(t, testConfig(), fixedRes{p: proc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)
	if e.routingRL == nil {
		t.Fatal("routing limiter not started with a live logger")
	}

	dst := packet.V4(9, 9, 9, 9, 80)
	send := func(srcPort uint16) Result {
		t.Helper()
		pkt, err := packet.BuildTCP(packet.V4(10, 0, 0, 9, srcPort), dst, 0x02)
		if err != nil {
			t.Fatal(err)
		}
		return e.HandlePacket(pkt, Meta{}, true)
	}
	if res := send(41001); res.Action != ActionPass {
		t.Fatalf("first packet action = %v, want pass", res.Action)
	}
	if res := send(41002); res.Action != ActionPass {
		t.Fatalf("second packet action = %v, want pass", res.Action)
	}

	// The summarizer ticks every 30 s; flush it by hand instead of sleeping.
	e.routingRL.FlushSummaries(e.emitRoutingSummary)

	lines := readLogs(t, dir)

	decisions := findByEvent(lines, logging.EventRoutingDecision)
	if len(decisions) != 1 {
		t.Fatalf("routing.decision records = %d, want 1", len(decisions))
	}
	d := decisions[0]
	if got := str(t, d, "component"); got != "routing" {
		t.Fatalf("component = %q", got)
	}
	if got := str(t, d, "action"); got != "direct" {
		t.Fatalf("action = %q", got)
	}
	if got := str(t, d, "process"); got != "direct.exe" {
		t.Fatalf("process = %q", got)
	}
	if got := str(t, d, "path"); got != proc.Path {
		t.Fatalf("path = %q", got)
	}
	if got := num(t, d, "process_pid"); got != float64(proc.PID) {
		t.Fatalf("process_pid = %v", got)
	}
	if got := str(t, d, "match_kind"); got != "explicit" {
		t.Fatalf("match_kind = %q", got)
	}
	if got := str(t, d, "reason"); got == "" {
		t.Fatal("reason is empty")
	}
	if got := str(t, d, "proto"); got != "TCP" {
		t.Fatalf("proto = %q", got)
	}
	if got := str(t, d, "rule_key"); got != RuleKey("direct.exe") {
		t.Fatalf("rule_key = %q", got)
	}

	matches := findByEvent(lines, logging.EventRoutingRuleMatch)
	if len(matches) != 1 {
		t.Fatalf("routing.rule.match records = %d, want 1", len(matches))
	}

	sums := findByEvent(lines, logging.EventRoutingDecisionSummary)
	if len(sums) != 1 {
		t.Fatalf("routing.decision.summary records = %d, want 1", len(sums))
	}
	if got := num(t, sums[0], "count"); got != 1 {
		t.Fatalf("summary count = %v, want 1 suppressed repeat", got)
	}
	if got := str(t, sums[0], "key"); got == "" {
		t.Fatal("summary key is empty")
	}
	if _, ok := sums[0]["first_seen"].(string); !ok {
		t.Fatalf("first_seen = %v", sums[0]["first_seen"])
	}
	if _, ok := sums[0]["last_seen"].(string); !ok {
		t.Fatalf("last_seen = %v", sums[0]["last_seen"])
	}

	discovered := findByEvent(lines, logging.EventProcessDiscover)
	if len(discovered) != 1 {
		t.Fatalf("process.discover records = %d, want 1", len(discovered))
	}
	if got := str(t, discovered[0], "component"); got != "process" {
		t.Fatalf("discover component = %q", got)
	}
	if got := num(t, discovered[0], "process_pid"); got != float64(proc.PID) {
		t.Fatalf("discover process_pid = %v", got)
	}
}

// TestRoutingChildAndCompanionEvents: each match kind gets its own event.
func TestRoutingChildAndCompanionEvents(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	cfg := &config.Config{
		Proxies: []config.Proxy{{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"}},
		Rules:   []config.Rule{{Process: "helper.exe", Action: "direct"}},
		DNS:     config.DNS{Mode: "proxy"},
	}
	child := rules.Process{
		PID: 77, Name: "worker.exe", Path: `C:\Apps\worker.exe`,
		Parents: []rules.Process{{PID: 70, Name: "helper.exe", Path: `C:\Apps\helper.exe`}},
	}
	e, _ := newEngine(t, cfg, fixedRes{p: child, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	pkt, err := packet.BuildTCP(packet.V4(10, 0, 0, 9, 42001), packet.V4(9, 9, 9, 9, 80), 0x02)
	if err != nil {
		t.Fatal(err)
	}
	if res := e.HandlePacket(pkt, Meta{}, true); res.Action != ActionPass {
		t.Fatalf("action = %v", res.Action)
	}

	lines := readLogs(t, dir)
	inherits := findByEvent(lines, logging.EventRoutingRuleChildInherit)
	if len(inherits) != 1 {
		t.Fatalf("routing.rule.child_inherit records = %d, want 1", len(inherits))
	}
	if got := str(t, inherits[0], "match_kind"); got != "child" {
		t.Fatalf("match_kind = %q", got)
	}
	if got := str(t, inherits[0], "parent"); got != "helper.exe" {
		t.Fatalf("parent = %q", got)
	}
}

// TestConfigApplyLogging: every Apply reports the active rule set.
func TestConfigApplyLogging(t *testing.T) {
	dir := initTestLogging(t, slog.LevelInfo)
	cfg := testConfig()
	e, _ := newEngine(t, cfg, fixedRes{}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	lines := readLogs(t, dir)
	applies := findByEvent(lines, logging.EventRoutingConfigApply)
	if len(applies) < 2 {
		t.Fatalf("routing.config.apply records = %d, want at least 2", len(applies))
	}
	m := applies[len(applies)-1]
	if got := num(t, m, "rules_count"); got != 3 {
		t.Fatalf("rules_count = %v", got)
	}
	if got := num(t, m, "proxies_count"); got != 2 {
		t.Fatalf("proxies_count = %v", got)
	}
	if got := num(t, m, "groups_count"); got != 0 {
		t.Fatalf("groups_count = %v", got)
	}
	if got := str(t, m, "dns_mode"); got != "proxy" {
		t.Fatalf("dns_mode = %q", got)
	}
	if got, ok := m["bypass_private"].(bool); !ok || got {
		t.Fatalf("bypass_private = %v", m["bypass_private"])
	}
	if got, ok := m["kill_switch"].(bool); !ok || got {
		t.Fatalf("kill_switch = %v", m["kill_switch"])
	}
}

// TestAutoMatchLogging: a newly attributed process logs the reason and the
// rule behind the automatic match.
func TestAutoMatchLogging(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	ins := newFakeAutoInspector()
	cand := ldHeadless("Ld9BoxHeadless.exe", ldBoxHeadless, autoBase+int64(3*time.Hour))
	ins.setModules(cand.PID, `c:\ldplayer\ldplayer9`)
	snap := newAutoSnapshot()
	snap.set(append(ldLiveProcs(), cand)...)
	e := newAutoEngine(t, autoConfig(config.Rule{Process: ldRuleExe, Action: "proxy", Proxy: "socks"}), ins, snap)
	waitMatch(t, e, cand.PID)

	var auto []map[string]any
	waitAuto(t, func() bool {
		auto = findByEvent(readLogs(t, dir), logging.EventRoutingRuleAutoMatch)
		return len(auto) == 1
	})
	m := auto[0]
	if got := str(t, m, "component"); got != "routing" {
		t.Fatalf("component = %q", got)
	}
	if got := str(t, m, "reason"); got != "загружает модуль из папки программы" {
		t.Fatalf("reason = %q", got)
	}
	if got := str(t, m, "rule_key"); got != RuleKey(ldRuleExe) {
		t.Fatalf("rule_key = %q", got)
	}
	if got := num(t, m, "process_pid"); got != float64(cand.PID) {
		t.Fatalf("process_pid = %v", got)
	}
	if got := num(t, m, "ppid"); got != float64(cand.PPID) {
		t.Fatalf("ppid = %v", got)
	}
	if got := str(t, m, "action"); got != "proxy" {
		t.Fatalf("action = %q", got)
	}
	if got := str(t, m, "proxy"); got != "socks" {
		t.Fatalf("proxy = %q", got)
	}
	if got := str(t, m, "match_kind"); got != "auto" {
		t.Fatalf("match_kind = %q", got)
	}
}

// TestDecideNoAllocsWithoutLogger: with no process logger installed, the
// structured-logging calls in decide must cost no allocation; the packet path
// pays only one atomic load per call. This is the guard alloc_test.go protects.
func TestDecideNoAllocsWithoutLogger(t *testing.T) {
	_ = logging.Close()
	if logging.Default() != nil {
		t.Fatal("logger still installed")
	}
	e, _ := newEngine(t, testConfig(), fixedRes{p: rules.Process{PID: 4242, Name: "direct.exe"}, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	pkt, err := packet.BuildTCP(packet.V4(10, 0, 0, 9, 43001), packet.V4(9, 9, 9, 9, 80), 0x02)
	if err != nil {
		t.Fatal(err)
	}
	// The rule matcher itself allocates 3 times per decision on this packet;
	// that is the pre-integration count (measured on e9b80ef). The logging
	// calls must not add to it.
	const baseline = 3
	if allocs := testing.AllocsPerRun(100, func() {
		e.HandlePacket(pkt, Meta{}, true)
	}); allocs > baseline {
		t.Fatalf("HandlePacket allocated %v times without a logger, baseline %d", allocs, baseline)
	}
}

// TestDNSFailureLogging: a failed DNS exchange through the tunnel is always
// logged, with the proxy and the process behind it.
func TestDNSFailureLogging(t *testing.T) {
	dir := initTestLogging(t, slog.LevelInfo)
	dialErr := errors.New("dial tcp 127.0.0.1:1080: connection refused")
	e, _ := newEngine(t, testConfig(), fixedRes{}, &fakeDial{fail: dialErr}, nil)
	t.Cleanup(e.Close)

	flow := &udpFlow{
		app:   packet.V4(10, 0, 0, 9, 5555),
		orig:  packet.V4(8, 8, 8, 8, 53),
		relay: packet.V4(1, 1, 1, 1, 53),
		proxy: config.Proxy{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"},
		proc:  rules.Process{PID: 77, Name: "browser.exe"},
	}
	query := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}
	if err := e.forwardDNSTCP(context.Background(), flow, query); err == nil {
		t.Fatal("forwardDNSTCP error = nil")
	}

	lines := readLogs(t, dir)
	failed := findByEvent(lines, logging.EventDNSQueryFailed)
	if len(failed) != 1 {
		t.Fatalf("dns.query.failed records = %d, want 1", len(failed))
	}
	m := failed[0]
	if got := str(t, m, "level"); got != "WARN" {
		t.Fatalf("level = %q", got)
	}
	if got := str(t, m, "proxy"); got != "socks" {
		t.Fatalf("proxy = %q", got)
	}
	if got := num(t, m, "process_pid"); got != 77 {
		t.Fatalf("process_pid = %v", got)
	}
	if got := str(t, m, "dest"); got != flow.orig.String() {
		t.Fatalf("dest = %q", got)
	}
	if got := str(t, m, "err"); !strings.Contains(got, "connection refused") {
		t.Fatalf("err = %q", got)
	}
}
