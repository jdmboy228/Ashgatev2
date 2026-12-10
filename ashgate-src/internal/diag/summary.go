package diag

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ashgate/internal/logging"
)

// GenerateSummary reads every structured log under logDirs and writes
// summary.md: the first file an AI agent or an engineer should read in a
// diagnostic bundle. Every dynamic value goes through logging.SanitizeText.
//
// Records are streamed line-by-line into bounded accumulators so summarizing
// tens of megabytes of logs keeps live heap memory O(1) instead of retaining
// every decoded record in RAM.
func GenerateSummary(logDirs []string, sys SystemInfo) (string, SummaryStats, error) {
	acc := newSummaryAccumulator()
	stats, err := streamLogDirs(logDirs, func(line []byte, _ string) bool {
		cr, ok := decodeCompactLine(line)
		if !ok {
			return false
		}
		acc.add(cr, line)
		return true
	})
	if err != nil {
		return "", stats, err
	}
	stats.FirstTS = acc.firstTS
	stats.LastTS = acc.lastTS

	var b strings.Builder
	b.Grow(4096)
	writeSummaryHeader(&b, sys, stats, logDirs)
	acc.writeEventTable(&b)
	acc.writeLastErrors(&b)
	acc.writeFailoverTable(&b)
	acc.writePanics(&b, logDirs)
	acc.writeSlowest(&b)
	acc.writeAnomalies(&b)
	return b.String(), stats, nil
}

func writeSummaryHeader(b *strings.Builder, sys SystemInfo, stats SummaryStats, logDirs []string) {
	b.WriteString("# Ashgate diagnostic summary\n\n")
	b.WriteString("Read the error table first, then the failover table, then the slowest operations.\n\n")
	b.WriteString("| Field | Value |\n| --- | --- |\n")

	ash := orDash(sys.AshgateVersion)
	if sys.AshgateCommit != "" {
		ash += " (" + sys.AshgateCommit
		if sys.AshgateBuildTime != "" {
			ash += ", " + sys.AshgateBuildTime
		}
		if sys.AshgateModified {
			ash += ", modified"
		}
		ash += ")"
	}
	row(b, "Ashgate", ash)

	platform := orDash(sys.OS + "/" + sys.Arch)
	if sys.WindowsVersion != "" {
		platform += " · Windows " + sys.WindowsVersion
	}
	if sys.NumCPU > 0 {
		platform += fmt.Sprintf(" · %d CPU", sys.NumCPU)
	}
	row(b, "Platform", platform)
	row(b, "Go", orDash(sys.GoVersion))

	period := "—"
	if !stats.FirstTS.IsZero() || !stats.LastTS.IsZero() {
		period = formatTS(stats.FirstTS) + " → " + formatTS(stats.LastTS)
	}
	row(b, "Period", period)
	row(b, "Records", fmt.Sprintf("%d from %d file(s), %d corrupt/skipped line(s)",
		stats.TotalRecords, stats.FilesAnalyzed, stats.CorruptLines))
	row(b, "Run ID", orDash(sys.RunID))
	row(b, "Log level", orDash(sys.LogLevel))
	if len(sys.LogComponents) > 0 {
		row(b, "Log components", formatComponents(sys.LogComponents))
	}
	if sys.WindowsVersion != "" {
		admin := "no"
		if sys.IsAdmin {
			admin = "yes"
		}
		row(b, "Administrator", admin)
	}
	row(b, "Log dir", "`"+sys.LogDir+"`")
	if sys.ServiceLogDir != "" && !sameDir(sys.ServiceLogDir, sys.LogDir) {
		row(b, "Service log dir", "`"+sys.ServiceLogDir+"`")
	}
	for i, dir := range logDirs {
		if sameDir(dir, sys.LogDir) || sameDir(dir, sys.ServiceLogDir) {
			continue
		}
		row(b, fmt.Sprintf("Extra log dir %d", i+1), "`"+dir+"`")
	}
	if sys.CollectedAt != "" {
		row(b, "Collected", sys.CollectedAt)
	}
	b.WriteString("\n")
}

func row(b *strings.Builder, key, value string) {
	fmt.Fprintf(b, "| %s | %s |\n", key, cell(value, 300))
}

func formatComponents(components map[string]string) string {
	names := make([]string, 0, len(components))
	for name := range components {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+components[name])
	}
	return strings.Join(parts, ", ")
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

const (
	summaryLastErrorsLimit = 20
	summarySlowestLimit    = 10
)

type sequencedError struct {
	cr  compactRecord
	seq int64
}

type sequencedTimed struct {
	cr  compactRecord
	seq int64
}

type anomalySlot struct {
	event  string
	label  string
	count  int
	latest *Record
	seq    int64
}

type summaryAccumulator struct {
	seq      int64
	firstTS  time.Time
	lastTS   time.Time
	events   map[string]*eventRow
	errors   []sequencedError
	failover map[string]*failoverRow
	panics   int
	slowest  []sequencedTimed
	anoms    [4]anomalySlot
}

func newSummaryAccumulator() *summaryAccumulator {
	return &summaryAccumulator{
		events:   make(map[string]*eventRow, 32),
		errors:   make([]sequencedError, 0, summaryLastErrorsLimit+1),
		failover: make(map[string]*failoverRow, 8),
		slowest:  make([]sequencedTimed, 0, summarySlowestLimit+1),
		anoms: [4]anomalySlot{
			{event: logging.EventPerfAnomaly, label: "perf.anomaly"},
			{event: logging.EventWatchdogOpSlow, label: logging.EventWatchdogOpSlow},
			{event: logging.EventWatchdogGoroutineStalled, label: logging.EventWatchdogGoroutineStalled},
			{event: logging.EventLogBufferDropped, label: logging.EventLogBufferDropped},
		},
	}
}

func (a *summaryAccumulator) add(cr compactRecord, rawLine []byte) {
	a.seq++
	seq := a.seq
	if a.firstTS.IsZero() || cr.TS.Before(a.firstTS) {
		a.firstTS = cr.TS
	}
	if a.lastTS.IsZero() || cr.TS.After(a.lastTS) {
		a.lastTS = cr.TS
	}

	// 1. Event error/warn table + last N errors.
	switch cr.Level {
	case "WARN":
		a.addEventCount(cr.Event, cr.Component, false)
	case "ERROR":
		a.addEventCount(cr.Event, cr.Component, true)
		a.addError(cr, seq)
	}

	// 2. Failover table (only decode Fields for the 5 failover events).
	switch cr.Event {
	case logging.EventFailoverSuspect,
		logging.EventFailoverServerSwitch,
		logging.EventFailoverReconnectAttempt,
		logging.EventFailoverServerReturn:
		if rec, ok := decodeLine(rawLine); ok {
			a.addFailover(rec)
		}
	case logging.EventFailoverCheckEnd:
		switch cr.Result {
		case "error", "timeout", "cancelled":
			if rec, ok := decodeLine(rawLine); ok {
				a.addFailover(rec)
			}
		}
	}

	// 3. Panic count.
	if cr.Event == logging.EventRuntimePanic {
		a.panics++
	}

	// 4. Slowest operations (excluding tunnel.disconnect lifetime duration).
	if cr.HasDuration && cr.Event != logging.EventTunnelDisconnect {
		a.addSlowest(cr, seq)
	}

	// 5. Performance and buffer anomalies (only decode Fields for 4 events).
	for i := range a.anoms {
		if cr.Event != a.anoms[i].event {
			continue
		}
		a.anoms[i].count++
		if a.anoms[i].latest == nil || !cr.TS.Before(a.anoms[i].latest.TS) {
			if rec, ok := decodeLine(rawLine); ok {
				cp := rec
				a.anoms[i].latest = &cp
				a.anoms[i].seq = seq
			}
		}
		break
	}
}

func (a *summaryAccumulator) addEventCount(event, component string, isError bool) {
	key := event + "\x00" + component
	er := a.events[key]
	if er == nil {
		er = &eventRow{event: event, component: component}
		a.events[key] = er
	}
	if isError {
		er.errors++
	} else {
		er.warns++
	}
}

// addError retains the summaryLastErrorsLimit latest errors ordered by (TS, seq).
func (a *summaryAccumulator) addError(cr compactRecord, seq int64) {
	item := sequencedError{cr: cr, seq: seq}
	if len(a.errors) < summaryLastErrorsLimit {
		a.errors = append(a.errors, item)
		return
	}
	// Fast check: in the common chronological case, find the oldest slot once
	// and replace it if item is newer (or equal TS with higher seq).
	minIdx := 0
	for i := 1; i < len(a.errors); i++ {
		if a.errors[i].cr.TS.Before(a.errors[minIdx].cr.TS) ||
			(a.errors[i].cr.TS.Equal(a.errors[minIdx].cr.TS) && a.errors[i].seq < a.errors[minIdx].seq) {
			minIdx = i
		}
	}
	if cr.TS.After(a.errors[minIdx].cr.TS) ||
		(cr.TS.Equal(a.errors[minIdx].cr.TS) && seq > a.errors[minIdx].seq) {
		a.errors[minIdx] = item
	}
}

// addSlowest retains the top summarySlowestLimit operations by DurationMS,
// breaking ties in chronological (TS, seq) order to match sort.SliceStable.
func (a *summaryAccumulator) addSlowest(cr compactRecord, seq int64) {
	item := sequencedTimed{cr: cr, seq: seq}
	if len(a.slowest) < summarySlowestLimit {
		a.slowest = append(a.slowest, item)
		return
	}
	// Find the worst slot (smallest DurationMS; on tie, latest TS/seq).
	worstIdx := 0
	for i := 1; i < len(a.slowest); i++ {
		if slowerBeats(a.slowest[worstIdx], a.slowest[i]) {
			worstIdx = i
		}
	}
	if slowerBeats(item, a.slowest[worstIdx]) {
		a.slowest[worstIdx] = item
	}
}

func slowerBeats(a, b sequencedTimed) bool {
	if a.cr.DurationMS != b.cr.DurationMS {
		return a.cr.DurationMS > b.cr.DurationMS
	}
	if !a.cr.TS.Equal(b.cr.TS) {
		return a.cr.TS.Before(b.cr.TS)
	}
	return a.seq < b.seq
}

func (a *summaryAccumulator) getFailoverRow(server, proxy string) *failoverRow {
	key := server
	if key == "" {
		key = "(unknown)"
	}
	fr := a.failover[key]
	if fr == nil {
		fr = &failoverRow{server: key}
		a.failover[key] = fr
	}
	if fr.proxy == "" && proxy != "" {
		fr.proxy = logging.SanitizeText(proxy)
	}
	return fr
}

func (a *summaryAccumulator) addFailover(r Record) {
	switch r.Event {
	case logging.EventFailoverSuspect:
		fr := a.getFailoverRow(maskServerValue(r.field("active_server", "server", "address")),
			r.field("proxy", "proxy_name", "name"))
		fr.suspects++
	case logging.EventFailoverServerSwitch:
		fr := a.getFailoverRow(maskServerValue(r.field("to_server", "to", "server", "target", "address")),
			r.field("proxy", "proxy_name", "name"))
		fr.switches++
	case logging.EventFailoverReconnectAttempt:
		fr := a.getFailoverRow(maskServerValue(r.field("server", "address", "addr", "target")),
			r.field("proxy", "proxy_name", "name"))
		fr.attempts++
	case logging.EventFailoverCheckEnd:
		fr := a.getFailoverRow(maskServerValue(r.field("server", "address", "addr")),
			r.field("proxy", "proxy_name", "name"))
		fr.failures++
	case logging.EventFailoverServerReturn:
		fr := a.getFailoverRow(maskServerValue(r.field("to_server", "server", "to", "address")),
			r.field("proxy", "proxy_name", "name"))
		fr.returns++
	}
}

type eventRow struct {
	event     string
	component string
	errors    int
	warns     int
}

func (a *summaryAccumulator) writeEventTable(b *strings.Builder) {
	b.WriteString("## Errors and warnings by event\n\n")
	if len(a.events) == 0 {
		b.WriteString("No warnings or errors were recorded.\n\n")
		return
	}
	list := make([]*eventRow, 0, len(a.events))
	for _, er := range a.events {
		list = append(list, er)
	}
	sort.Slice(list, func(i, j int) bool {
		ti, tj := list[i].errors+list[i].warns, list[j].errors+list[j].warns
		if ti != tj {
			return ti > tj
		}
		if list[i].event != list[j].event {
			return list[i].event < list[j].event
		}
		return list[i].component < list[j].component
	})
	b.WriteString("| Event | Component | ERROR | WARN | Total |\n")
	b.WriteString("| --- | --- | ---: | ---: | ---: |\n")
	for _, er := range list {
		fmt.Fprintf(b, "| %s | %s | %d | %d | %d |\n",
			cell(er.event, 80), cell(er.component, 40), er.errors, er.warns, er.errors+er.warns)
	}
	b.WriteString("\n")
}

func (a *summaryAccumulator) writeLastErrors(b *strings.Builder) {
	b.WriteString("## Last " + fmt.Sprint(summaryLastErrorsLimit) + " errors\n\n")
	if len(a.errors) == 0 {
		b.WriteString("No errors were recorded.\n\n")
		return
	}
	sort.Slice(a.errors, func(i, j int) bool {
		if !a.errors[i].cr.TS.Equal(a.errors[j].cr.TS) {
			return a.errors[i].cr.TS.Before(a.errors[j].cr.TS)
		}
		return a.errors[i].seq < a.errors[j].seq
	})
	b.WriteString("| TS | Event | Component | op_id | conn_id | err_code | Error |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, item := range a.errors {
		r := item.cr
		text := r.Err
		if text == "" {
			text = r.Msg
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s |\n",
			formatTS(r.TS), cell(r.Event, 60), cell(r.Component, 30),
			code(r.OpID), code(r.ConnID), code(r.ErrCode), cell(text, 200))
	}
	b.WriteString("\n")
}

// code renders a correlation id as inline code so it can be copied from the
// Markdown without picking up table syntax.
func code(s string) string {
	if s == "" {
		return "—"
	}
	return "`" + strings.ReplaceAll(cell(s, 80), "`", "") + "`"
}

type failoverRow struct {
	server   string
	proxy    string
	suspects int
	switches int
	attempts int
	failures int
	returns  int
}

func (a *summaryAccumulator) writeFailoverTable(b *strings.Builder) {
	b.WriteString("## Failover and reconnects by server\n\n")
	if len(a.failover) == 0 {
		b.WriteString("No failover activity was recorded.\n\n")
		return
	}
	list := make([]*failoverRow, 0, len(a.failover))
	for _, fr := range a.failover {
		list = append(list, fr)
	}
	sort.Slice(list, func(i, j int) bool {
		ai := list[i].suspects + list[i].switches + list[i].attempts + list[i].failures + list[i].returns
		aj := list[j].suspects + list[j].switches + list[j].attempts + list[j].failures + list[j].returns
		if ai != aj {
			return ai > aj
		}
		return list[i].server < list[j].server
	})
	b.WriteString("| Server | Proxy | Suspects | Switches | Reconnect attempts | Failures | Returns |\n")
	b.WriteString("| --- | --- | ---: | ---: | ---: | ---: | ---: |\n")
	for _, fr := range list {
		fmt.Fprintf(b, "| %s | %s | %d | %d | %d | %d | %d |\n",
			cell(fr.server, 120), cell(orDash(fr.proxy), 60),
			fr.suspects, fr.switches, fr.attempts, fr.failures, fr.returns)
	}
	b.WriteString("\n")
}

type crashInfo struct {
	name      string
	ts        time.Time
	goroutine string
	panicText string
}

func (a *summaryAccumulator) writePanics(b *strings.Builder, logDirs []string) {
	b.WriteString("## Panics and crash files\n\n")
	crashes := findCrashFiles(logDirs)
	fmt.Fprintf(b, "- Panic events: %d\n", a.panics)
	fmt.Fprintf(b, "- Crash files: %d\n\n", len(crashes))
	if len(crashes) == 0 {
		b.WriteString("No crash files.\n\n")
		return
	}
	b.WriteString("| File | Time | Goroutine | Panic |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, c := range crashes {
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n",
			code(c.name), formatTS(c.ts), cell(orDash(c.goroutine), 80), cell(c.panicText, 200))
	}
	b.WriteString("\n")
}

func findCrashFiles(dirs []string) []crashInfo {
	var out []crashInfo
	seen := make(map[string]bool)
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasPrefix(name, "crash-") ||
				!(strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".jsonl.gz")) {
				continue
			}
			path := filepath.Join(dir, name)
			if seen[path] {
				continue
			}
			seen[path] = true
			info := crashInfo{name: name}
			if line, err := firstLine(path); err == nil {
				if rec, ok := decodeLine(line); ok {
					info.ts = rec.TS
					info.goroutine = rec.Goroutine
					info.panicText = rec.Recovered
					if info.panicText == "" {
						info.panicText = rec.Msg
					}
				}
			}
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ts.Equal(out[j].ts) {
			return out[i].ts.Before(out[j].ts)
		}
		return out[i].name < out[j].name
	})
	return out
}

func firstLine(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	}
	br := bufio.NewReaderSize(r, 64<<10)
	line, err := br.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, err
	}
	return []byte(strings.TrimSpace(string(line))), nil
}

func (a *summaryAccumulator) writeSlowest(b *strings.Builder) {
	fmt.Fprintf(b, "## Slowest operations (top %d)\n\n", summarySlowestLimit)
	if len(a.slowest) == 0 {
		b.WriteString("No timed operations were recorded.\n\n")
		return
	}
	sort.Slice(a.slowest, func(i, j int) bool {
		return slowerBeats(a.slowest[i], a.slowest[j])
	})
	b.WriteString("| Duration, ms | Event | Component | Result | op_id | conn_id | Message |\n")
	b.WriteString("| ---: | --- | --- | --- | --- | --- | --- |\n")
	for _, item := range a.slowest {
		r := item.cr
		fmt.Fprintf(b, "| %d | %s | %s | %s | %s | %s | %s |\n",
			r.DurationMS, cell(r.Event, 60), cell(r.Component, 30), cell(orDash(r.Result), 20),
			code(r.OpID), code(r.ConnID), cell(r.Msg, 120))
	}
	b.WriteString("\n")
}

func (a *summaryAccumulator) writeAnomalies(b *strings.Builder) {
	b.WriteString("## Performance and buffer anomalies\n\n")
	total := 0
	for i := range a.anoms {
		total += a.anoms[i].count
	}
	if total == 0 {
		b.WriteString("No performance anomalies recorded.\n\n")
		return
	}
	b.WriteString("| Kind | Count | Latest |\n| --- | ---: | --- |\n")
	for i := range a.anoms {
		ar := &a.anoms[i]
		latest := "—"
		if ar.latest != nil {
			latest = formatTS(ar.latest.TS) + " " + anomalyDetail(*ar.latest)
		}
		fmt.Fprintf(b, "| %s | %d | %s |\n", cell(ar.label, 60), ar.count, cell(latest, 200))
	}
	b.WriteString("\n")
}

func anomalyDetail(r Record) string {
	parts := make([]string, 0, 6)
	if r.Msg != "" {
		parts = append(parts, r.Msg)
	}
	for _, k := range []string{"anomaly", "dropped_count", "dropped_total", "operation", "elapsed_ms", "goroutines", "heap_alloc_bytes"} {
		if v, ok := r.Fields[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

// maskServerValue sanitizes free text and masks an address that is not
// already masked. Re-masking an already masked value ("203.0.*.*:443") would
// mangle it, so an asterisk is left alone.
func maskServerValue(s string) string {
	s = strings.TrimSpace(logging.SanitizeText(s))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "*") {
		return s
	}
	return logging.MaskServerAddr(s)
}

// cell makes one Markdown table cell: sanitized, single-line, no raw pipe.
func cell(s string, max int) string {
	s = oneLine(logging.SanitizeText(s))
	s = strings.ReplaceAll(s, "|", "\\|")
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) > max {
		return string(runes[:max]) + "…"
	}
	return s
}
