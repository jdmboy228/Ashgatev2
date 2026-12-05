package killswitch

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type mockBackend struct {
	syncCalls    [][]string
	clearCalls   int
	cleanupCalls int
	legacyCalls  int

	syncErr    error
	clearErr   error
	cleanupErr error
	legacyErr  error

	// installed tracks the mock OS filter set so tests can simulate resets/reboots.
	installed []string
	// filterSync optionally transforms the applied list returned by Sync.
	filterSync func([]string) ([]string, error)
}

func (m *mockBackend) Sync(paths []string) ([]string, error) {
	cp := append([]string(nil), paths...)
	m.syncCalls = append(m.syncCalls, cp)
	if m.filterSync != nil {
		applied, err := m.filterSync(cp)
		if err == nil {
			m.installed = append([]string(nil), applied...)
		}
		return applied, err
	}
	if m.syncErr != nil {
		return nil, m.syncErr
	}
	m.installed = cp
	return cp, nil
}

func (m *mockBackend) Clear() error {
	m.clearCalls++
	if m.clearErr != nil {
		return m.clearErr
	}
	m.installed = nil
	return nil
}

func (m *mockBackend) Cleanup() error {
	m.cleanupCalls++
	if m.cleanupErr != nil {
		return m.cleanupErr
	}
	m.installed = nil
	return nil
}

func (m *mockBackend) CleanLegacy() error {
	m.legacyCalls++
	return m.legacyErr
}

func TestBlockSyncsAndPersists(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	b := &mockBackend{}
	f := NewWithBackend(state, b)
	if err := f.Block([]string{`C:\Program Files\App\app.exe`, `C:\Tools\curl.exe`, "relative.exe"}); err != nil {
		t.Fatal(err)
	}
	if got := f.Blocked(); len(got) != 2 {
		t.Fatalf("blocked = %v, want 2 valid paths", got)
	}
	if len(b.syncCalls) != 1 || len(b.syncCalls[0]) != 2 {
		t.Fatalf("syncCalls = %v, want 1 atomic sync with 2 paths", b.syncCalls)
	}
	// Legacy migration must run on normal Block startup as well (not just Unblock/Cleanup).
	if b.legacyCalls != 1 {
		t.Fatalf("legacyCalls = %d after first Block, want 1", b.legacyCalls)
	}

	if err := f.Block([]string{`C:\Tools\curl.exe`, `C:\New\new.exe`}); err != nil {
		t.Fatal(err)
	}
	if len(b.syncCalls) != 2 || !slices.Equal(b.syncCalls[1], []string{`C:\New\new.exe`, `C:\Tools\curl.exe`}) {
		t.Fatalf("second syncCalls = %v", b.syncCalls)
	}
	// Already cleaned once: must not re-run legacy cleanup on subsequent calls.
	if b.legacyCalls != 1 {
		t.Fatalf("legacyCalls = %d after second Block, want 1", b.legacyCalls)
	}

	// A new process reads the saved set.
	b2 := &mockBackend{}
	g := NewWithBackend(state, b2)
	if got := g.Blocked(); len(got) != 2 {
		t.Fatalf("state not saved: %v", got)
	}
	if err := g.Unblock(); err != nil || len(g.Blocked()) != 0 {
		t.Fatalf("unblock: %v %v", err, g.Blocked())
	}
	if b2.clearCalls != 1 || b2.legacyCalls != 1 {
		t.Fatalf("unblock calls: clear=%d legacy=%d, want 1/1", b2.clearCalls, b2.legacyCalls)
	}
}

func TestFailedBlockPreservesState(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	b := &mockBackend{}
	f := NewWithBackend(state, b)
	if err := f.Block([]string{`C:\Apps\ok.exe`}); err != nil {
		t.Fatal(err)
	}

	b.syncErr = errors.New("wfp FwpmTransactionCommit0 failed")
	if err := f.Block([]string{`C:\Apps\new.exe`}); err == nil {
		t.Fatal("expected error from Block")
	}
	if got := f.Blocked(); !slices.Equal(got, []string{`C:\Apps\ok.exe`}) {
		t.Fatalf("failed Block corrupted memory state: %v", got)
	}
	if reloaded := NewWithBackend(state, &mockBackend{}).Blocked(); !slices.Equal(reloaded, []string{`C:\Apps\ok.exe`}) {
		t.Fatalf("failed Block corrupted persisted state: %v", reloaded)
	}
}

func TestBlockLegacyCleanupFailureDoesNotFailBlockAndRetries(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	b := &mockBackend{legacyErr: errors.New("netsh transient failure")}
	f := NewWithBackend(state, b)

	// WFP succeeded, so Block must succeed (fail-closed protection is active),
	// while leaving legacyDone=false so the next call retries legacy cleanup.
	if err := f.Block([]string{`C:\Apps\app.exe`}); err != nil {
		t.Fatalf("Block returned error on legacy cleanup failure: %v", err)
	}
	if b.legacyCalls != 1 {
		t.Fatalf("legacyCalls = %d, want 1", b.legacyCalls)
	}

	b.legacyErr = nil
	if err := f.Block([]string{`C:\Apps\app.exe`}); err != nil {
		t.Fatalf("second Block: %v", err)
	}
	if b.legacyCalls != 2 {
		t.Fatalf("legacyCalls = %d after retry, want 2", b.legacyCalls)
	}
	// Now cached as done.
	if err := f.Block([]string{`C:\Apps\app.exe`}); err != nil {
		t.Fatalf("third Block: %v", err)
	}
	if b.legacyCalls != 2 {
		t.Fatalf("legacyCalls = %d after cached clean, want 2", b.legacyCalls)
	}
}

// After a crash, a reboot, or a WFP reset the state file can name filters that
// are no longer installed in BFE. Block must always pass the full desired set
// to Backend.Sync so the backend restores any missing filters in one transaction.
func TestBlockReinstallsRulesWhenStateFileStaleAfterReboot(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	if err := os.WriteFile(state, []byte(`["C:\\Apps\\app.exe"]`), 0o644); err != nil {
		t.Fatal(err)
	}
	b := &mockBackend{} // b.installed is empty (simulating reboot/reset)
	f := NewWithBackend(state, b)
	if got := f.Blocked(); !slices.Equal(got, []string{`C:\Apps\app.exe`}) {
		t.Fatalf("state not loaded: %v", got)
	}

	if err := f.Block([]string{`C:\Apps\app.exe`}); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if len(b.syncCalls) != 1 || !slices.Equal(b.installed, []string{`C:\Apps\app.exe`}) {
		t.Fatalf("Sync not called with desired set: calls=%v installed=%v", b.syncCalls, b.installed)
	}
}

func TestTargetsRoundTrip(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	if got := LoadTargets(state); len(got) != 0 {
		t.Fatalf("no file: %v", got)
	}
	want := []string{`C:\Apps\a.exe`, `C:\Apps\b.exe`}
	if err := SaveTargets(state, want); err != nil {
		t.Fatal(err)
	}
	if got := LoadTargets(state); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v", got)
	}
}

func TestUnblockKeepsStateOnBackendError(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	b := &mockBackend{}
	f := NewWithBackend(state, b)
	if err := f.Block([]string{`C:\Apps\app.exe`}); err != nil {
		t.Fatal(err)
	}

	b.clearErr = errors.New("wfp access denied")
	if err := f.Unblock(); err == nil {
		t.Fatal("expected error from Unblock")
	}
	if got := f.Blocked(); !slices.Equal(got, []string{`C:\Apps\app.exe`}) {
		t.Fatalf("Unblock error cleared memory state: %v", got)
	}
	if reloaded := NewWithBackend(state, &mockBackend{}).Blocked(); !slices.Equal(reloaded, []string{`C:\Apps\app.exe`}) {
		t.Fatalf("Unblock error cleared persisted state: %v", reloaded)
	}

	b.clearErr = nil
	if err := f.Unblock(); err != nil {
		t.Fatalf("Unblock recovery: %v", err)
	}
	if got := f.Blocked(); len(got) != 0 {
		t.Fatalf("blocked after Unblock: %v", got)
	}
	if reloaded := NewWithBackend(state, &mockBackend{}).Blocked(); len(reloaded) != 0 {
		t.Fatalf("persisted state after Unblock: %v", reloaded)
	}
}

// Cleanup must work even when config.json, killswitch.json, and their parent
// directory do not exist at all (emergency recovery command).
func TestCleanupWorksWithoutConfigOrStateFiles(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "nonexistent", "dir")
	state := filepath.Join(missingDir, "killswitch.json")
	b := &mockBackend{installed: []string{`C:\Apps\app.exe`}}
	f := NewWithBackend(state, b)

	if err := f.Cleanup(); err != nil {
		t.Fatalf("Cleanup without state file failed: %v", err)
	}
	if b.cleanupCalls != 1 || b.legacyCalls != 1 {
		t.Fatalf("Cleanup calls: cleanup=%d legacy=%d, want 1/1", b.cleanupCalls, b.legacyCalls)
	}
	if len(b.installed) != 0 {
		t.Fatalf("Cleanup left filters: %v", b.installed)
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Cleanup should not create missing state directory, stat err=%v", err)
	}
}

func TestCleanupRemovesExistingStateFile(t *testing.T) {
	state := filepath.Join(t.TempDir(), "killswitch.json")
	b := &mockBackend{}
	f := NewWithBackend(state, b)
	if err := f.Block([]string{`C:\Apps\app.exe`}); err != nil {
		t.Fatal(err)
	}
	if err := f.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("killswitch.json still exists after Cleanup: %v", err)
	}
	if len(f.Blocked()) != 0 {
		t.Fatalf("Blocked() after Cleanup = %v", f.Blocked())
	}
}
