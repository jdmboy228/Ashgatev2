package diag

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"ashgate/internal/logging"
)

// initExportLogging installs a process logger for the package-level logging
// calls diag.Export makes on its own.
func initExportLogging(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := logging.Init(logging.Options{
		Dir:           dir,
		Level:         slog.LevelDebug,
		MaxFiles:      5,
		FlushInterval: 5 * time.Millisecond,
	}); err != nil {
		t.Fatalf("logging.Init: %v", err)
	}
	t.Cleanup(func() {
		logging.Flush(5 * time.Second)
		_ = logging.Close()
	})
	return dir
}

func countDiagEvents(t *testing.T, dir, event string) int {
	t.Helper()
	logging.Flush(5 * time.Second)
	recs, err := Query(QueryFilter{Dirs: []string{dir}, Event: event})
	if err != nil {
		t.Fatalf("Query %s: %v", event, err)
	}
	return len(recs)
}

// Export opens diag.export itself only when the caller did not: the GUI has
// already started the operation for the HTTP request, so a second start with
// the same op_id would duplicate the record. The CLI path keeps one start and
// one end.
func TestExportReusesParentOp(t *testing.T) {
	logDir := initExportLogging(t)

	cliDest := filepath.Join(t.TempDir(), "cli.zip")
	if _, err := Export(context.Background(), ExportOptions{LogDir: logDir, DestPath: cliDest}); err != nil {
		t.Fatalf("Export: %v", err)
	}
	if got := countDiagEvents(t, logDir, "diag.export.start"); got != 1 {
		t.Fatalf("CLI export wrote %d diag.export.start, want 1", got)
	}
	if got := countDiagEvents(t, logDir, "diag.export.end"); got != 1 {
		t.Fatalf("CLI export wrote %d diag.export.end, want 1", got)
	}

	guiDest := filepath.Join(t.TempDir(), "gui.zip")
	ctx := logging.WithOpID(context.Background(), "abc123def456")
	if _, err := Export(ctx, ExportOptions{LogDir: logDir, DestPath: guiDest}); err != nil {
		t.Fatalf("Export with parent op: %v", err)
	}
	if got := countDiagEvents(t, logDir, "diag.export.start"); got != 1 {
		t.Fatalf("export under an existing op added a start: total %d, want 1", got)
	}
	if got := countDiagEvents(t, logDir, "diag.export.end"); got != 1 {
		t.Fatalf("export under an existing op added an end: total %d, want 1", got)
	}
}
