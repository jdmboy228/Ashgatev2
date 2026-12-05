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
func GenerateSummary(logDirs []string, sys SystemInfo) (string, SummaryStats, error) {
	records, stats, err := readAllRecords(logDirs)
	if err != nil {
		return "", stats, err
	}
	var b strings.Builder
	writeSummaryHeader(&b, sys, stats, logDirs)
	writeEventTable(&b, records)
	writeLastErrors(&b, records, 20)
	writeFailoverTable(&b, records)
	writePanics(&b, records, logDirs)
	writeSlowest(&b, records, 10)
	writeAnomalies(&b, records)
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

type eventRow struct {
	event     string
	component string
	errors    int
	warns     int
}

func writeEventTable(b *strings.Builder, records []Record) {
	b.WriteString("## Errors and warnings by event\n\n")
	rows := make(map[string]*eventRow)
	for _, r := range records {
		var warn, failure bool
		switch r.Level {
		case "WARN":
			warn = true
		case "ERROR":
			failure = true
		}
		if !warn && !failure {
			continue
		}
		key := r.Event + "\x00" + r.Component
		er := rows[key]
		if er == nil {
			er = &eventRow{event: r.Event, component: r.Component}
			rows[key] = er
		}
		if failure {
			er.errors++
		} else {
			er.warns++
		}
	}
	if len(rows) == 0 {
		b.WriteString("No warnings or errors were recorded.\n\n")
		return
	}
	list := make([]*eventRow, 0, len(rows))
	for _, er := range rows {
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

func writeLastErrors(b *strings.Builder, records []Record, limit int) {
	b.WriteString("## Last " + fmt.Sprint(limit) + " errors\n\n")
	errs := make([]Record, 0, limit)
	for _, r := range records {
		if r.Level == "ERROR" {
			errs = append(errs, r)
		}
	}
	if len(errs) == 0 {
		b.WriteString("No errors were recorded.\n\n")
		return
	}
	if len(errs) > limit {
		errs = errs[len(errs)-limit:]
	}
	b.WriteString("| TS | Event | Component | op_id | conn_id | err_code | Error |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, r := range errs {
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

func writeFailoverTable(b *strings.Builder, records []Record) {
	b.WriteString("## Failover and reconnects by server\n\n")
	rows := make(map[string]*failoverRow)
	get := func(server, proxy string) *failoverRow {
		key := server
		if key == "" {
			key = "(unknown)"
		}
		fr := rows[key]
		if fr == nil {
			fr = &failoverRow{server: key}
			rows[key] = fr
		}
		if fr.proxy == "" && proxy != "" {
			fr.proxy = logging.SanitizeText(proxy)
		}
		return fr
	}
	for _, r := range records {
		switch r.Event {
		case logging.EventFailoverSuspect:
			fr := get(maskServerValue(r.field("active_server", "server", "address")),
				r.field("proxy", "proxy_name", "name"))
			fr.suspects++
		case logging.EventFailoverServerSwitch:
			fr := get(maskServerValue(r.field("to_server", "to", "server", "target", "address")),
				r.field("proxy", "proxy_name", "name"))
			fr.switches++
		case logging.EventFailoverReconnectAttempt:
			fr := get(maskServerValue(r.field("server", "address", "addr", "target")),
				r.field("proxy", "proxy_name", "name"))
			fr.attempts++
		case logging.EventFailoverCheckEnd:
			switch r.Result {
			case "error", "timeout", "cancelled":
				fr := get(maskServerValue(r.field("server", "address", "addr")),
					r.field("proxy", "proxy_name", "name"))
				fr.failures++
			}
		case logging.EventFailoverServerReturn:
			fr := get(maskServerValue(r.field("to_server", "server", "to", "address")),
				r.field("proxy", "proxy_name", "name"))
			fr.returns++
		}
	}
	if len(rows) == 0 {
		b.WriteString("No failover activity was recorded.\n\n")
		return
	}
	list := make([]*failoverRow, 0, len(rows))
	for _, fr := range rows {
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

func writePanics(b *strings.Builder, records []Record, logDirs []string) {
	b.WriteString("## Panics and crash files\n\n")
	panics := 0
	for _, r := range records {
		if r.Event == logging.EventRuntimePanic {
			panics++
		}
	}
	crashes := findCrashFiles(logDirs)
	fmt.Fprintf(b, "- Panic events: %d\n", panics)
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

func writeSlowest(b *strings.Builder, records []Record, limit int) {
	fmt.Fprintf(b, "## Slowest operations (top %d)\n\n", limit)
	timed := make([]Record, 0, 32)
	for _, r := range records {
		// tunnel.disconnect carries the connection's lifetime in duration_ms,
		// not the duration of an operation: a long-lived connection is not
		// slow.
		if r.Event == logging.EventTunnelDisconnect {
			continue
		}
		if r.HasDuration {
			timed = append(timed, r)
		}
	}
	if len(timed) == 0 {
		b.WriteString("No timed operations were recorded.\n\n")
		return
	}
	sort.SliceStable(timed, func(i, j int) bool {
		return timed[i].DurationMS > timed[j].DurationMS
	})
	if len(timed) > limit {
		timed = timed[:limit]
	}
	b.WriteString("| Duration, ms | Event | Component | Result | op_id | conn_id | Message |\n")
	b.WriteString("| ---: | --- | --- | --- | --- | --- | --- |\n")
	for _, r := range timed {
		fmt.Fprintf(b, "| %d | %s | %s | %s | %s | %s | %s |\n",
			r.DurationMS, cell(r.Event, 60), cell(r.Component, 30), cell(orDash(r.Result), 20),
			code(r.OpID), code(r.ConnID), cell(r.Msg, 120))
	}
	b.WriteString("\n")
}

func writeAnomalies(b *strings.Builder, records []Record) {
	b.WriteString("## Performance and buffer anomalies\n\n")
	kinds := []struct {
		event string
		label string
	}{
		{logging.EventPerfAnomaly, "perf.anomaly"},
		{logging.EventWatchdogOpSlow, logging.EventWatchdogOpSlow},
		{logging.EventWatchdogGoroutineStalled, logging.EventWatchdogGoroutineStalled},
		{logging.EventLogBufferDropped, logging.EventLogBufferDropped},
	}
	type anomalyRow struct {
		label  string
		count  int
		latest *Record
	}
	rows := make(map[string]*anomalyRow, len(kinds))
	for _, k := range kinds {
		rows[k.label] = &anomalyRow{label: k.label}
	}
	for i := range records {
		r := &records[i]
		for _, k := range kinds {
			if r.Event != k.event {
				continue
			}
			ar := rows[k.label]
			ar.count++
			ar.latest = r // records are chronological, so the last one wins
			break
		}
	}
	total := 0
	for _, ar := range rows {
		total += ar.count
	}
	if total == 0 {
		b.WriteString("No performance anomalies recorded.\n\n")
		return
	}
	b.WriteString("| Kind | Count | Latest |\n| --- | ---: | --- |\n")
	for _, k := range kinds {
		ar := rows[k.label]
		latest := "—"
		if ar.latest != nil {
			latest = formatTS(ar.latest.TS) + " " + anomalyDetail(*ar.latest)
		}
		fmt.Fprintf(b, "| %s | %d | %s |\n", cell(k.label, 60), ar.count, cell(latest, 200))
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
