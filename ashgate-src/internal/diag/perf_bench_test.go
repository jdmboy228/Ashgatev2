package diag

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func writeSyntheticLog5MB(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()
	var buf bytes.Buffer
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	events := []struct {
		level string
		comp  string
		event string
		msg   string
		extra string
	}{
		{"DEBUG", "routing", "routing.decision", "routing decision", `,"process":"chrome.exe","process_pid":4242,"proto":"TCP","dest":"93.184.216.34:443","action":"proxy","proxy":"aeza","rule_key":"chrome.exe","reason":"rule proxy"`},
		{"INFO", "tunnel", "tunnel.connect", "tunnel connected", `,"proxy":"aeza","server":"203.0.113.x:443","dest":"93.184.216.34:443","duration_ms":42,"result":"ok"`},
		{"DEBUG", "tunnel", "tunnel.disconnect", "tunnel disconnected", `,"proxy":"aeza","server":"203.0.113.x:443","bytes_up":2048,"bytes_down":16384,"duration_ms":150,"result":"ok"`},
		{"INFO", "dns", "dns.query", "dns query completed", `,"domain":"example.com","duration_ms":18,"result":"ok"`},
		{"WARN", "failover", "failover.server.switch", "switched server", `,"proxy":"aeza","from_server":"203.0.113.x:443","to_server":"198.51.100.x:443","reason":"timeout"`},
		{"ERROR", "tunnel", "tunnel.connect.failed", "tunnel dial failed", `,"proxy":"aeza","server":"203.0.113.x:443","err":"dial tcp timeout","duration_ms":3500,"result":"timeout"`},
	}
	i := 0
	for buf.Len() < 5<<20 {
		e := events[i%4]
		if i%50 == 49 {
			e = events[5]
		} else if i%40 == 39 {
			e = events[4]
		}
		ts := base.Add(time.Duration(i) * 10 * time.Millisecond).Format(timeFormatLog)
		fmt.Fprintf(&buf, `{"ts":"%s","level":"%s","component":"%s","event":"%s","msg":"%s","seq":%d%s}`+"\n",
			ts, e.level, e.comp, e.event, e.msg, i, e.extra)
		i++
	}
	if err := os.WriteFile(filepath.Join(dir, "ashgate.jsonl"), buf.Bytes(), 0o600); err != nil {
		tb.Fatal(err)
	}
	return dir
}

func BenchmarkGenerateSummary5MB(b *testing.B) {
	dir := writeSyntheticLog5MB(b)
	sys := SystemInfo{AshgateVersion: "0.9.25", OS: "windows", Arch: "amd64", LogDir: dir}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		md, stats, err := GenerateSummary([]string{dir}, sys)
		if err != nil {
			b.Fatal(err)
		}
		if stats.TotalRecords == 0 || md == "" {
			b.Fatal("empty summary")
		}
	}
}

func BenchmarkQueryErrors5MB(b *testing.B) {
	dir := writeSyntheticLog5MB(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := Query(QueryFilter{Dirs: []string{dir}, MinLevel: "ERROR", Limit: 50})
		if err != nil {
			b.Fatal(err)
		}
		if len(res) != 50 {
			b.Fatalf("len(res) = %d, want 50", len(res))
		}
	}
}

func TestGenerateSummary5MBPeakHeap(t *testing.T) {
	dir := writeSyntheticLog5MB(t)
	sys := SystemInfo{AshgateVersion: "0.9.25", OS: "windows", Arch: "amd64", LogDir: dir}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, stats, err := GenerateSummary([]string{dir}, sys)
	if err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	t.Logf("records=%d files=%d heap_alloc_kb=%d total_alloc_delta_kb=%d",
		stats.TotalRecords, stats.FilesAnalyzed,
		after.HeapAlloc/1024,
		(after.TotalAlloc-before.TotalAlloc)/1024)
}
