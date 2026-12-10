// Package diag builds Ashgate's diagnostic bundle and the log query engine.
//
// The bundle is a single ZIP that an AI agent or an engineer can open first:
// summary.md (errors, failover, panics, slow operations, anomalies),
// system.json, config.redacted.json and the raw structured logs. Every dynamic
// value passes through logging.SanitizeText before it reaches the summary, so
// the bundle can never leak a credential.
package diag

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"ashgate/internal/logging"
)

// timeFormatLog is the schema v1 timestamp format written by internal/logging.
const timeFormatLog = "2006-01-02T15:04:05.000Z"

// Record is one decoded structured log record (schema v1). Fields keeps the
// whole decoded object so summary sections can read event-specific attributes.
type Record struct {
	TS          time.Time
	Level       string
	Event       string
	Component   string
	RunID       string
	OpID        string
	ConnID      string
	ParentID    string
	Goroutine   string
	Result      string
	Msg         string
	Err         string
	ErrCode     string
	DurationMS  int64
	HasDuration bool
	Recovered   string
	Stack       string
	File        string // basename of the source file
	Raw         []byte // original JSON line, for --json output
	Fields      map[string]any
}

// field returns the first non-empty string attribute named by keys.
func (r Record) field(keys ...string) string {
	for _, k := range keys {
		if v, ok := r.Fields[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// QueryFilter selects log records. Empty fields do not filter.
type QueryFilter struct {
	Dirs      []string
	MinLevel  string // DEBUG, INFO, WARN or ERROR; records at or above
	Event     string // exact code or a glob with *, e.g. "tunnel.*"
	Component string
	OpID      string
	ConnID    string
	RunID     string
	Since     time.Time
	ChainID   string // op_id, conn_id or parent_id to expand into a full chain
	Limit     int    // keep the last N records (normal mode only)
	AsJSON    bool
}

// Query reads the rotated and live logs in filter.Dirs and returns matching
// records in chronological order. In chain mode every record related to
// ChainID, including transitive child operations and shared connections, is
// returned.
func Query(filter QueryFilter) ([]Record, error) {
	dirs := filter.Dirs
	if len(dirs) == 0 {
		dirs = []string{logging.LogDir()}
	}
	if filter.ChainID != "" {
		records, _, err := readAllRecords(dirs)
		if err != nil {
			return nil, err
		}
		return chainRecords(records, filter.ChainID), nil
	}
	minRank := -1
	if filter.MinLevel != "" {
		if rank, ok := parseLevelRank(filter.MinLevel); ok {
			minRank = rank
		}
	}
	out := make([]Record, 0, 64)
	_, err := streamLogDirs(dirs, func(line []byte, fileBase string) bool {
		cr, ok := decodeCompactLine(line)
		if !ok {
			return false
		}
		if !matchesCompactFilter(cr, filter, minRank) {
			return true
		}
		rawCopy := append([]byte(nil), line...)
		rec, ok := decodeLine(rawCopy)
		if !ok {
			return false
		}
		rec.File = fileBase
		out = append(out, rec)
		return true
	})
	if err != nil {
		return nil, err
	}
	sortRecords(out)
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[len(out)-filter.Limit:]
	}
	return out, nil
}

func matchesCompactFilter(cr compactRecord, f QueryFilter, minRank int) bool {
	if minRank >= 0 {
		rank, ok := parseLevelRank(cr.Level)
		if !ok || rank < minRank {
			return false
		}
	}
	if !matchEvent(f.Event, cr.Event) {
		return false
	}
	if f.Component != "" && !strings.EqualFold(f.Component, cr.Component) {
		return false
	}
	if f.OpID != "" && f.OpID != cr.OpID {
		return false
	}
	if f.ConnID != "" && f.ConnID != cr.ConnID {
		return false
	}
	if f.RunID != "" && f.RunID != cr.RunID {
		return false
	}
	if !f.Since.IsZero() && (cr.TS.IsZero() || cr.TS.Before(f.Since)) {
		return false
	}
	return true
}

// chainRecords expands id into the full correlation chain: records whose
// op_id, parent_id or conn_id equal id, then children of every collected
// operation and every record sharing a collected connection, to a fixpoint.
func chainRecords(all []Record, id string) []Record {
	keep := make([]bool, len(all))
	ops := map[string]bool{id: true}
	conns := map[string]bool{id: true}
	var include func(i int)
	include = func(i int) {
		if keep[i] {
			return
		}
		keep[i] = true
		r := all[i]
		if r.OpID != "" {
			ops[r.OpID] = true
		}
		if r.ParentID != "" {
			ops[r.ParentID] = true
		}
		if r.ConnID != "" {
			conns[r.ConnID] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for i, r := range all {
			if keep[i] {
				continue
			}
			matches := (r.OpID != "" && ops[r.OpID]) ||
				(r.ParentID != "" && ops[r.ParentID]) ||
				(r.ConnID != "" && conns[r.ConnID])
			if matches {
				include(i)
				changed = true
			}
		}
	}
	out := make([]Record, 0, len(all))
	for i, r := range all {
		if keep[i] {
			out = append(out, r)
		}
	}
	sortRecords(out)
	return out
}

// FormatResults writes records either as raw JSONL or as a readable timeline.
// In chain mode child operations are indented under their parent.
func FormatResults(w io.Writer, records []Record, asJSON bool, isChain bool) error {
	if asJSON {
		for _, r := range records {
			if _, err := w.Write(rawLine(r)); err != nil {
				return err
			}
			if _, err := w.Write([]byte("\n")); err != nil {
				return err
			}
		}
		return nil
	}
	bw := bufio.NewWriter(w)
	depths := map[string]int{}
	if isChain {
		depths = chainDepths(records)
	}
	for _, r := range records {
		if isChain {
			if d := depths[r.OpID]; d > 0 {
				if _, err := bw.WriteString(strings.Repeat("  ", d)); err != nil {
					return err
				}
			}
		}
		if _, err := bw.WriteString(formatRecordLine(r)); err != nil {
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			return err
		}
	}
	return bw.Flush()
}

func formatRecordLine(r Record) string {
	parts := make([]string, 0, 8)
	parts = append(parts, formatTS(r.TS), r.Level, r.Component, r.Event)
	var ids []string
	if r.OpID != "" {
		ids = append(ids, "op="+r.OpID)
	}
	if r.ConnID != "" {
		ids = append(ids, "conn="+r.ConnID)
	}
	if r.ParentID != "" {
		ids = append(ids, "parent="+r.ParentID)
	}
	if len(ids) > 0 {
		parts = append(parts, "["+strings.Join(ids, " ")+"]")
	}
	if r.HasDuration {
		parts = append(parts, fmt.Sprintf("dur=%dms", r.DurationMS))
	}
	if r.Result != "" {
		parts = append(parts, "res="+r.Result)
	}
	if msg := oneLine(logging.SanitizeText(r.Msg)); msg != "" {
		parts = append(parts, msg)
	}
	if r.Err != "" {
		parts = append(parts, "err="+oneLine(logging.SanitizeText(r.Err)))
	}
	return strings.Join(parts, "  ")
}

// chainDepths computes the nesting depth of every operation present in recs.
// An operation whose parent is not part of the set is a root (depth 0).
func chainDepths(recs []Record) map[string]int {
	parent := make(map[string]string, len(recs))
	present := make(map[string]bool, len(recs))
	for _, r := range recs {
		if r.OpID == "" {
			continue
		}
		present[r.OpID] = true
		if r.ParentID != "" {
			parent[r.OpID] = r.ParentID
		}
	}
	depth := make(map[string]int, len(present))
	var walk func(op string, guard int) int
	walk = func(op string, guard int) int {
		if d, ok := depth[op]; ok {
			return d
		}
		if guard > len(present)+1 {
			return 0
		}
		p, ok := parent[op]
		if !ok || p == "" || p == op || !present[p] {
			depth[op] = 0
			return 0
		}
		d := walk(p, guard+1) + 1
		depth[op] = d
		return d
	}
	for op := range present {
		walk(op, 0)
	}
	return depth
}

func rawLine(r Record) []byte {
	if len(r.Raw) > 0 {
		return r.Raw
	}
	m := map[string]any{
		"ts":        formatTS(r.TS),
		"level":     r.Level,
		"event":     r.Event,
		"component": r.Component,
		"msg":       r.Msg,
	}
	for k, v := range map[string]string{
		"run_id": r.RunID, "op_id": r.OpID, "conn_id": r.ConnID,
		"parent_id": r.ParentID, "result": r.Result, "err": r.Err,
		"err_code": r.ErrCode,
	} {
		if v != "" {
			m[k] = v
		}
	}
	if r.HasDuration {
		m["duration_ms"] = r.DurationMS
	}
	b, err := json.Marshal(m)
	if err != nil {
		return []byte("{}")
	}
	return b
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(timeFormatLog)
}

// ---------------------------------------------------------------------------
// Reading log files
// ---------------------------------------------------------------------------

type fileKind int

const (
	kindMain fileKind = iota
	kindCrash
	kindErrors
)

// SummaryStats counts what a summary run looked at.
type SummaryStats struct {
	FilesAnalyzed int
	TotalRecords  int64
	CorruptLines  int64
	FirstTS       time.Time
	LastTS        time.Time
}

type logFile struct {
	path    string
	kind    fileKind
	archive int  // rotation index; 0 for the live file
	live    bool // the current ashgate.jsonl / errors.jsonl
}

func fileKindOf(name string) (fileKind, bool) {
	switch {
	case name == "ashgate.jsonl", strings.HasPrefix(name, "ashgate.jsonl.") && strings.HasSuffix(name, ".gz"):
		return kindMain, true
	case name == "errors.jsonl", strings.HasPrefix(name, "errors.jsonl.") && strings.HasSuffix(name, ".gz"):
		return kindErrors, true
	case strings.HasPrefix(name, "crash-") &&
		(strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".jsonl.gz")):
		return kindCrash, true
	}
	return 0, false
}

func archiveIndex(name string) int {
	i := strings.LastIndex(name, ".")
	if i < 0 {
		return 0
	}
	// "ashgate.jsonl.12.gz" -> "12"
	rest := strings.TrimSuffix(name, ".gz")
	dot := strings.LastIndex(rest, ".")
	if dot < 0 {
		return 0
	}
	n := 0
	for _, c := range rest[dot+1:] {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// discoverLogFiles lists the structured logs in dir, oldest rotation first.
func discoverLogFiles(dir string) ([]logFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := make([]logFile, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		kind, ok := fileKindOf(name)
		if !ok {
			continue
		}
		live := name == "ashgate.jsonl" || name == "errors.jsonl"
		files = append(files, logFile{
			path:    filepath.Join(dir, name),
			kind:    kind,
			archive: archiveIndex(name),
			live:    live,
		})
	}
	sort.Slice(files, func(i, j int) bool {
		a, b := files[i], files[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.live != b.live {
			return !a.live // archives first
		}
		if a.archive != b.archive {
			return a.archive > b.archive // highest index is oldest
		}
		return filepath.Base(a.path) < filepath.Base(b.path)
	})
	return files, nil
}

// streamLogDirs walks every log file under dirs in chronological order,
// deduplicating lines from errors.jsonl and crash files against ashgate.jsonl
// using 16-byte SHA-256 hashes (only allocated when non-main files exist).
// onLine returns true if line decoded validly, false if corrupt. The slice
// passed to onLine is reused on the next line; callers retaining it must copy.
func streamLogDirs(dirs []string, onLine func(line []byte, fileBase string) bool) (SummaryStats, error) {
	var (
		stats      SummaryStats
		allFiles   []logFile
		dirsOK     int
		hasNonMain bool
	)
	for _, dir := range dirs {
		files, err := discoverLogFiles(dir)
		if err != nil {
			continue
		}
		dirsOK++
		for _, lf := range files {
			if lf.kind != kindMain {
				hasNonMain = true
			}
			allFiles = append(allFiles, lf)
		}
	}
	if dirsOK == 0 {
		return stats, fmt.Errorf("no log directories found")
	}
	var seen map[[16]byte]struct{}
	if hasNonMain {
		seen = make(map[[16]byte]struct{}, 256)
	}
	for _, lf := range allFiles {
		fileBase := filepath.Base(lf.path)
		opened, corrupt := streamFileLines(lf.path, func(line []byte) {
			var hashKey [16]byte
			if hasNonMain {
				sum := sha256.Sum256(line)
				copy(hashKey[:], sum[:16])
				if lf.kind != kindMain {
					if _, dup := seen[hashKey]; dup {
						return
					}
				}
			}
			if !onLine(line, fileBase) {
				stats.CorruptLines++
				return
			}
			if hasNonMain {
				seen[hashKey] = struct{}{}
			}
			stats.TotalRecords++
		})
		if !opened {
			continue
		}
		stats.FilesAnalyzed++
		stats.CorruptLines += corrupt
	}
	return stats, nil
}

// streamFileLines streams non-empty trimmed lines from a plain or gzipped file
// without buffering the whole file in memory.
func streamFileLines(path string, fn func(line []byte)) (opened bool, corrupt int64) {
	f, err := os.Open(path)
	if err != nil {
		return false, 0
	}
	defer f.Close()

	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return true, 1
		}
		defer zr.Close()
		r = zr
	}
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				fn(trimmed)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			corrupt++
			break
		}
	}
	return true, corrupt
}

// readAllRecords reads every log file under dirs in chronological order and
// drops the copies errors.jsonl and crash files duplicate from ashgate.jsonl.
func readAllRecords(dirs []string) ([]Record, SummaryStats, error) {
	var records []Record
	stats, err := streamLogDirs(dirs, func(line []byte, fileBase string) bool {
		rawCopy := append([]byte(nil), line...)
		rec, ok := decodeLine(rawCopy)
		if !ok {
			return false
		}
		rec.File = fileBase
		records = append(records, rec)
		return true
	})
	if err != nil {
		return nil, stats, err
	}
	sortRecords(records)
	if len(records) > 0 {
		stats.FirstTS = records[0].TS
		stats.LastTS = records[len(records)-1].TS
	}
	return records, stats, nil
}

// compactRecord holds the fixed schema v1 header fields decoded without a
// map[string]any allocation, used for streaming summary and query pre-filtering.
type compactRecord struct {
	TS          time.Time
	Level       string
	Event       string
	Component   string
	RunID       string
	OpID        string
	ConnID      string
	Result      string
	Msg         string
	Err         string
	ErrCode     string
	DurationMS  int64
	HasDuration bool
}

type rawCompactLine struct {
	TS         string          `json:"ts"`
	Level      string          `json:"level"`
	Event      string          `json:"event"`
	Component  string          `json:"component"`
	RunID      string          `json:"run_id"`
	OpID       string          `json:"op_id"`
	ConnID     string          `json:"conn_id"`
	Result     string          `json:"result"`
	Msg        string          `json:"msg"`
	Err        string          `json:"err"`
	ErrCode    string          `json:"err_code"`
	DurationMS json.RawMessage `json:"duration_ms"`
}

func decodeCompactLine(line []byte) (compactRecord, bool) {
	if len(line) < 2 || line[0] != '{' {
		return compactRecord{}, false
	}
	var raw rawCompactLine
	if err := json.Unmarshal(line, &raw); err != nil {
		return compactRecord{}, false
	}
	ts := parseLogTime(raw.TS)
	if ts.IsZero() {
		return compactRecord{}, false
	}
	cr := compactRecord{
		TS:        ts,
		Level:     raw.Level,
		Event:     raw.Event,
		Component: raw.Component,
		RunID:     raw.RunID,
		OpID:      raw.OpID,
		ConnID:    raw.ConnID,
		Result:    raw.Result,
		Msg:       raw.Msg,
		Err:       raw.Err,
		ErrCode:   raw.ErrCode,
	}
	if len(raw.DurationMS) > 0 {
		if n, ok := parseRawDuration(raw.DurationMS); ok {
			cr.DurationMS = n
			cr.HasDuration = true
		}
	}
	return cr, true
}

func parseRawDuration(raw json.RawMessage) (int64, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return 0, false
	}
	if b[0] == '"' && len(b) >= 2 && b[len(b)-1] == '"' {
		b = b[1 : len(b)-1]
	}
	s := string(b)
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int64(f), true
	}
	return 0, false
}

// decodeLine parses one JSONL record. A line without a parseable ts is
// treated as corrupt and skipped.
func decodeLine(line []byte) (Record, bool) {
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil || m == nil {
		return Record{}, false
	}
	ts := parseLogTime(strOf(m["ts"]))
	if ts.IsZero() {
		return Record{}, false
	}
	rec := Record{
		TS:        ts,
		Level:     strOf(m["level"]),
		Event:     strOf(m["event"]),
		Component: strOf(m["component"]),
		RunID:     strOf(m["run_id"]),
		OpID:      strOf(m["op_id"]),
		ConnID:    strOf(m["conn_id"]),
		ParentID:  strOf(m["parent_id"]),
		Goroutine: strOf(m["goroutine"]),
		Result:    strOf(m["result"]),
		Msg:       strOf(m["msg"]),
		Err:       strOf(m["err"]),
		ErrCode:   strOf(m["err_code"]),
		Recovered: strOf(m["recovered"]),
		Stack:     strOf(m["stack"]),
		Raw:       line,
		Fields:    m,
	}
	if v, ok := m["duration_ms"]; ok {
		if n, ok := numberOf(v); ok {
			rec.DurationMS = int64(n)
			rec.HasDuration = true
		}
	}
	return rec, true
}

func parseLogTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	// Fast path for schema v1 UTC timestamps: "2006-01-02T15:04:05.000Z" (24 bytes).
	if len(s) == 24 && s[4] == '-' && s[7] == '-' && s[10] == 'T' &&
		s[13] == ':' && s[16] == ':' && s[19] == '.' && s[23] == 'Z' {
		if y, ok := parseDigits(s[0:4]); ok {
			if mo, ok := parseDigits(s[5:7]); ok && mo >= 1 && mo <= 12 {
				if d, ok := parseDigits(s[8:10]); ok && d >= 1 && d <= 31 {
					if hh, ok := parseDigits(s[11:13]); ok && hh <= 23 {
						if mm, ok := parseDigits(s[14:16]); ok && mm <= 59 {
							if ss, ok := parseDigits(s[17:19]); ok && ss <= 59 {
								if ms, ok := parseDigits(s[20:23]); ok {
									t := time.Date(y, time.Month(mo), d, hh, mm, ss, ms*1_000_000, time.UTC)
									if t.Year() == y && int(t.Month()) == mo && t.Day() == d {
										return t
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if t, err := time.Parse(timeFormatLog, s); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	return time.Time{}
}

func parseDigits(s string) (int, bool) {
	v := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	return v, true
}

func sortRecords(recs []Record) {
	sort.SliceStable(recs, func(i, j int) bool {
		return recs[i].TS.Before(recs[j].TS)
	})
}

func strOf(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case json.Number:
		return s.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func numberOf(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		var f float64
		if _, err := fmt.Sscan(n, &f); err == nil {
			return f, true
		}
	}
	return 0, false
}

// parseLevelRank maps a level name to a severity rank; higher is more severe.
func parseLevelRank(name string) (int, bool) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "DEBUG", "TRACE":
		return 0, true
	case "INFO", "INFORMATION":
		return 1, true
	case "WARN", "WARNING":
		return 2, true
	case "ERROR", "ERR":
		return 3, true
	}
	return 1, false
}

// matchEvent reports whether event matches an exact code or a glob pattern.
func matchEvent(pattern, event string) bool {
	if pattern == "" {
		return true
	}
	if !strings.ContainsAny(pattern, "*?[") {
		return pattern == event
	}
	ok, err := path.Match(pattern, event)
	return err == nil && ok
}

// oneLine collapses a multi-line value into one line and trims it.
func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
