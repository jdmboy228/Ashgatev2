//go:build windows

package netmon

import (
	"context"
	"testing"
)

// TestStartStop100CyclesNoCallbackLeak verifies that repeatedly starting and
// stopping the Windows network monitor reuses the two package-level callbacks
// instead of allocating new windows.NewCallback slots on every Start, and
// leaves no stale monitors pinned in the dispatch table.
func TestStartStop100CyclesNoCallbackLeak(t *testing.T) {
	for i := 0; i < 100; i++ {
		m, err := Start(context.Background())
		if err != nil {
			t.Fatalf("cycle %d Start: %v", i, err)
		}
		m.Stop()
		<-m.watcherDone
	}
	if got := callbacksAllocated.Load(); got != 2 {
		t.Fatalf("windows.NewCallback allocations across 100 Start/Stop cycles = %d, want 2", got)
	}
	monitorsMu.RLock()
	active := len(monitorsMap)
	monitorsMu.RUnlock()
	if active != 0 {
		t.Fatalf("active monitors remaining in dispatch table = %d, want 0", active)
	}
}
