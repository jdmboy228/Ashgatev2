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

	dst := packet.V4(93, 184, 216, 34, 443)
	dst2 := packet.V4(93, 184, 216, 35, 443)
	send := func(srcPort uint16, to packet.Addr) Result {
		t.Helper()
		pkt, err := packet.BuildTCP(packet.V4(10, 0, 0, 9, srcPort), to, 0x02)
		if err != nil {
			t.Fatal(err)
		}
		return e.HandlePacket(pkt, Meta{}, true)
	}
	if res := send(41001, dst); res.Action != ActionPass {
		t.Fatalf("first packet action = %v, want pass", res.Action)
	}
	// The suppressed repeat goes elsewhere: the summary must report the latest
	// destination of the tuple, not the first one.
	if res := send(41002, dst2); res.Action != ActionPass {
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
	// The destination stays readable in the live log: operators need to see
	// which site went where. Only proxy/server addresses are masked.
	if got := str(t, d, "dest"); got != dst.String() {
		t.Fatalf("decision dest = %q, want %q", got, dst.String())
	}

	matches := findByEvent(lines, logging.EventRoutingRuleMatch)
	if len(matches) != 1 {
		t.Fatalf("routing.rule.match records = %d, want 1", len(matches))
	}

	sums := findByEvent(lines, logging.EventRoutingDecisionSummary)
	if len(sums) != 1 {
		t.Fatalf("routing.decision.summary records = %d, want 1", len(sums))
	}
	s := sums[0]
	if got := num(t, s, "count"); got != 1 {
		t.Fatalf("summary count = %v, want 1 suppressed repeat", got)
	}
	// The summary carries the identity fields instead of the opaque tuple key,
	// and the destination of the latest suppressed decision, unmasked.
	if _, ok := s["key"]; ok {
		t.Errorf("summary still carries the opaque key: %v", s["key"])
	}
	if got := str(t, s, "process"); got != "direct.exe" {
		t.Fatalf("summary process = %q", got)
	}
	if got := num(t, s, "process_pid"); got != float64(proc.PID) {
		t.Fatalf("summary process_pid = %v", got)
	}
	if got := str(t, s, "rule"); got != RuleKey("direct.exe") {
		t.Fatalf("summary rule = %q", got)
	}
	if got := str(t, s, "action"); got != "direct" {
		t.Fatalf("summary action = %q", got)
	}
	if _, ok := s["proxy"]; !ok {
		t.Fatal("summary has no proxy field")
	}
	if got := str(t, s, "dest"); got != dst2.String() {
		t.Fatalf("summary dest = %q, want the latest suppressed destination %q", got, dst2.String())
	}
	if _, ok := s["first_seen"].(string); !ok {
		t.Fatalf("first_seen = %v", s["first_seen"])
	}
	if _, ok := s["last_seen"].(string); !ok {
		t.Fatalf("last_seen = %v", s["last_seen"])
	}
	for name, v := range s {
		if v == logging.Redacted {
			t.Errorf("summary field %q is redacted", name)
		}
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

// TestConfigApplyLogging: applying the same config twice reports it once; a
// changed config is reported again. The window starts a session (engine.New
// applies the config) and then applies the session config, which was the
// duplicate this guards.
func TestConfigApplyLogging(t *testing.T) {
	dir := initTestLogging(t, slog.LevelInfo)
	cfg := testConfig()
	e, _ := newEngine(t, cfg, fixedRes{}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	// New applied the config once.
	applies := findByEvent(readLogs(t, dir), logging.EventRoutingConfigApply)
	if len(applies) != 1 {
		t.Fatalf("after New: routing.config.apply records = %d, want 1", len(applies))
	}
	m := applies[0]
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

	// The same config again: applied, but not logged a second time.
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	applies = findByEvent(readLogs(t, dir), logging.EventRoutingConfigApply)
	if len(applies) != 1 {
		t.Fatalf("after identical Apply: routing.config.apply records = %d, want 1", len(applies))
	}

	// A changed config is applied and reported.
	changed := *cfg
	changed.DNS.SystemResolver = "direct"
	if err := e.Apply(&changed); err != nil {
		t.Fatal(err)
	}
	applies = findByEvent(readLogs(t, dir), logging.EventRoutingConfigApply)
	if len(applies) != 2 {
		t.Fatalf("after changed Apply: routing.config.apply records = %d, want 2", len(applies))
	}
}

// TestRulelessDecisionHasEmptyRuleKey: traffic no rule covers (system DNS, own
// traffic) must not borrow the first rule's key. A covered process still
// reports its own rule.
func TestRulelessDecisionHasEmptyRuleKey(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)

	// System DNS: Windows reports svchost (here PID 4) as the owner of the DNS
	// client's socket, and the config's first rule is curl.exe.
	dnsProc := rules.Process{PID: 4, Name: "svchost.exe", Path: `C:\Windows\System32\svchost.exe`}
	e, _ := newEngine(t, testConfig(), fixedRes{p: dnsProc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e.Close)
	dnsPkt, err := packet.BuildUDP(packet.V4(203, 0, 113, 10, 5353), packet.V4(203, 0, 113, 53, 53), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.HandlePacket(dnsPkt, Meta{}, true)

	// Own traffic goes direct without a rule.
	ownProc := rules.Process{PID: 4242, Name: "ashgate.exe", Path: `C:\Program Files\Ashgate\ashgate.exe`}
	e2, _ := newEngine(t, testConfig(), fixedRes{p: ownProc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e2.Close)
	e2.selfPID = ownProc.PID
	ownPkt, err := packet.BuildTCP(packet.V4(203, 0, 113, 11, 5151), packet.V4(203, 0, 113, 20, 443), 0x02)
	if err != nil {
		t.Fatal(err)
	}
	e2.HandlePacket(ownPkt, Meta{}, true)

	// A covered process keeps its rule key: the fix must not blank every
	// decision.
	ruleProc := rules.Process{PID: 4343, Name: "direct.exe", Path: `C:\Apps\direct.exe`}
	e3, _ := newEngine(t, testConfig(), fixedRes{p: ruleProc, ok: true}, &fakeDial{}, nil)
	t.Cleanup(e3.Close)
	rulePkt, err := packet.BuildTCP(packet.V4(203, 0, 113, 12, 5252), packet.V4(203, 0, 113, 21, 443), 0x02)
	if err != nil {
		t.Fatal(err)
	}
	e3.HandlePacket(rulePkt, Meta{}, true)

	decisions := findByEvent(readLogs(t, dir), logging.EventRoutingDecision)
	withReason := func(reason string) map[string]any {
		t.Helper()
		for _, d := range decisions {
			if got, _ := d["reason"].(string); got == reason {
				return d
			}
		}
		t.Fatalf("no routing.decision with reason %q", reason)
		return nil
	}
	if got := str(t, withReason("system DNS"), "rule_key"); got != "" {
		t.Fatalf("system DNS rule_key = %q, want empty", got)
	}
	if got := str(t, withReason("own traffic"), "rule_key"); got != "" {
		t.Fatalf("own traffic rule_key = %q, want empty", got)
	}
	if got := str(t, withReason("rule direct"), "rule_key"); got != RuleKey("direct.exe") {
		t.Fatalf("rule direct rule_key = %q, want %q", got, RuleKey("direct.exe"))
	}
}

// TestUnknownDropLogLevel: a stray unknown-process drop is noise and logs at
// INFO; a burst within one window is a WARN. The 10-second rate limit and the
// count are unchanged.
func TestUnknownDropLogLevel(t *testing.T) {
	dir := initTestLogging(t, slog.LevelDebug)
	e, _ := newEngine(t, testConfig(), fixedRes{}, &fakeDial{}, nil)
	t.Cleanup(e.Close)

	t0 := time.Unix(1700000000, 0)
	now := t0
	e.now = func() time.Time { return now }

	// One drop in a fresh window: info.
	e.unknownDrops = 0
	e.unknownLogAt = time.Time{}
	e.unknownDropLocked()

	// A burst inside the next window: still quiet until the window ends, then
	// the count crosses the warn threshold.
	e.unknownDrops = 0
	e.unknownLogAt = t0
	for i := 0; i < unknownDropWarnAt-1; i++ {
		e.unknownDropLocked()
	}
	now = t0.Add(unknownLogEvery)
	e.unknownDropLocked()

	lines := findByEvent(readLogs(t, dir), logging.EventProcessUnknownDrop)
	if len(lines) != 2 {
		t.Fatalf("process.unknown.drop records = %d, want 2", len(lines))
	}
	if got := str(t, lines[0], "level"); got != "INFO" {
		t.Fatalf("single drop level = %q, want INFO", got)
	}
	if got := num(t, lines[0], "dropped_count"); got != 1 {
		t.Fatalf("single drop count = %v, want 1", got)
	}
	if got := str(t, lines[1], "level"); got != "WARN" {
		t.Fatalf("burst level = %q, want WARN", got)
	}
	if got := num(t, lines[1], "dropped_count"); got != float64(unknownDropWarnAt) {
		t.Fatalf("burst count = %v, want %d", got, unknownDropWarnAt)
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
