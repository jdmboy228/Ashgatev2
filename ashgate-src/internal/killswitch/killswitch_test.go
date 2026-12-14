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

type mockPrearmBackend struct {
	mockBackend
	armCalls    [][]string
	disarmCalls int
	armErr      error
	disarmErr   error
	dynPermits  bool
	order       []string
}

func (m *mockPrearmBackend) CleanLegacy() error {
	m.order = append(m.order, "clean_legacy")
	return m.mockBackend.CleanLegacy()
}

func (m *mockPrearmBackend) Sync(paths []string) ([]string, error) {
	m.order = append(m.order, "sync")
	applied, err := m.mockBackend.Sync(paths)
	if err == nil {
		m.dynPermits = false
	}
	return applied, err
}

func (m *mockPrearmBackend) Clear() error {
	m.order = append(m.order, "clear")
	if err := m.mockBackend.Clear(); err != nil {
		return err
	}
	m.dynPermits = false
	return nil
}

func (m *mockPrearmBackend) Cleanup() error {
	m.order = append(m.order, "cleanup")
	if err := m.mockBackend.Cleanup(); err != nil {
		return err
	}
	m.dynPermits = false
	return nil
}

func (m *mockPrearmBackend) Arm(paths []string, beforeLift func() error) ([]string, error) {
	m.order = append(m.order, "arm")
	cp := append([]string(nil), paths...)
	m.armCalls = append(m.armCalls, cp)
	if beforeLift != nil {
		if err := beforeLift(); err != nil {
			m.dynPermits = false
			return nil, err
		}
	}
	if m.armErr != nil {
		return nil, m.armErr
	}
	m.dynPermits = len(cp) > 0
	return cp, nil
}

func (m *mockPrearmBackend) Disarm() error {
	m.order = append(m.order, "disarm")
	m.disarmCalls++
	if m.disarmErr != nil {
		return m.disarmErr
	}
	m.dynPermits = false
	return nil
}

func (m *mockPrearmBackend) HasDynamicPermits() bool {
	return m.dynPermits
}

func TestFailedUnblockKeepsStandbyPermits(t *testing.T) {
	b := &mockPrearmBackend{}
	f := NewWithBackend("", b)
	if err := f.Arm([]string{`C:\Apps\app.exe`}, nil); err != nil {
		t.Fatal(err)
	}
	b.clearErr = errors.New("delete failed")
	if err := f.Unblock(); !errors.Is(err, b.clearErr) || !f.Armed() || !b.HasDynamicPermits() {
		t.Fatalf("failed clear: err=%v armed=%v permits=%v", err, f.Armed(), b.HasDynamicPermits())
	}
}

func TestFirewallArmDisarmAndState(t *testing.T) {
	// Non-prearm backend reports SupportsPrearm=false and Arm returns ErrUnsupported.
	plain := NewWithBackend(filepath.Join(t.TempDir(), "ks1.json"), &mockBackend{})
	if plain.SupportsPrearm() || plain.Armed() {
		t.Fatalf("plain backend SupportsPrearm=%v Armed=%v", plain.SupportsPrearm(), plain.Armed())
	}
	if err := plain.Arm([]string{`C:\Apps\app.exe`}, nil); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("plain Arm err = %v, want ErrUnsupported", err)
	}

	state := filepath.Join(t.TempDir(), "killswitch.json")
	b := &mockPrearmBackend{}
	f := NewWithBackend(state, b)
	if !f.SupportsPrearm() || f.Armed() {
		t.Fatalf("prearm backend SupportsPrearm=%v Armed=%v", f.SupportsPrearm(), f.Armed())
	}

	// Legacy cleanup failure aborts Arm BEFORE opening dynamic soft permits.
	b.legacyErr = errors.New("netsh failed")
	if err := f.Arm([]string{`C:\Apps\app.exe`}, nil); err == nil {
		t.Fatal("expected Arm error on legacy cleanup failure")
	}
	if len(b.armCalls) != 0 {
		t.Fatalf("pb.Arm called %d times after CleanLegacy failure", len(b.armCalls))
	}
	b.legacyErr = nil

	// Block first, then Arm: CleanLegacy runs before Arm, Blocked() and killswitch.json are cleared, Armed=true.
	if err := f.Block([]string{`C:\Apps\app.exe`}); err != nil {
		t.Fatal(err)
	}
	b.order = nil
	if err := f.Arm([]string{`C:\Apps\app.exe`, "relative.exe"}, nil); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	if !f.Armed() || len(f.Blocked()) != 0 {
		t.Fatalf("after Arm: Armed=%v Blocked=%v", f.Armed(), f.Blocked())
	}
	if got := NewWithBackend(state, &mockPrearmBackend{}).Blocked(); len(got) != 0 {
		t.Fatalf("state file not cleared after Arm: %v", got)
	}
	if len(b.armCalls) != 1 || !slices.Equal(b.armCalls[0], []string{`C:\Apps\app.exe`}) {
		t.Fatalf("armCalls = %v", b.armCalls)
	}

	// Disarm clears Armed().
	if err := f.Disarm(); err != nil {
		t.Fatalf("Disarm: %v", err)
	}
	if f.Armed() || b.disarmCalls != 1 {
		t.Fatalf("after Disarm: Armed=%v disarmCalls=%d", f.Armed(), b.disarmCalls)
	}

	// DynamicArmError helper preserves wrapped error identity.
	if NewDynamicArmError(nil) != nil {
		t.Fatal("NewDynamicArmError(nil) must return nil")
	}
	inner := errors.New("dyn session failed")
	derr := NewDynamicArmError(inner)
	if !IsDynamicArmError(derr) || !errors.Is(derr, inner) || IsDynamicArmError(inner) {
		t.Fatalf("IsDynamicArmError/Unwrap mismatch for %v", derr)
	}

	// Arm failure syncs Armed with HasDynamicPermits and preserves existing Blocked state.
	if err := f.Block([]string{`C:\Apps\app.exe`}); err != nil {
		t.Fatal(err)
	}
	b.armErr = derr
	if err := f.Arm([]string{`C:\Apps\app.exe`}, nil); !IsDynamicArmError(err) {
		t.Fatalf("Arm err = %v, want dynamicArmError", err)
	}
	if f.Armed() || !slices.Equal(f.Blocked(), []string{`C:\Apps\app.exe`}) {
		t.Fatalf("failed Arm corrupted state: Armed=%v Blocked=%v", f.Armed(), f.Blocked())
	}
	b.armErr = nil

	// Block, Unblock, Cleanup all clear Armed.
	if err := f.Arm([]string{`C:\Apps\app.exe`}, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if f.Armed() {
		t.Fatal("Armed still true after Cleanup")
	}
}
