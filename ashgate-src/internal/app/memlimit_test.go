package app

import (
	"runtime/debug"
	"testing"
)

// currentMemoryLimit reports the live soft limit without changing it.
func currentMemoryLimit() int64 { return debug.SetMemoryLimit(-1) }

func TestApplyDefaultMemoryLimitApplies(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	limit := currentMemoryLimit()
	t.Cleanup(func() { debug.SetMemoryLimit(limit) })

	applied, prev := applyDefaultMemoryLimit()
	if !applied {
		t.Fatal("default limit not applied with GOMEMLIMIT unset")
	}
	if prev != limit {
		t.Fatalf("prev = %d, want %d", prev, limit)
	}
	if got := currentMemoryLimit(); got != defaultMemoryLimit {
		t.Fatalf("limit = %d, want %d", got, defaultMemoryLimit)
	}
	if defaultMemoryLimit != 512<<20 {
		t.Fatalf("defaultMemoryLimit = %d, want 512 MiB", int64(defaultMemoryLimit))
	}
}

func TestApplyDefaultMemoryLimitRespectsEnv(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "1GiB")
	limit := currentMemoryLimit()

	applied, prev := applyDefaultMemoryLimit()
	if applied {
		t.Fatal("applied the default although GOMEMLIMIT is set")
	}
	if prev != -1 {
		t.Fatalf("prev = %d, want -1", prev)
	}
	if got := currentMemoryLimit(); got != limit {
		t.Fatalf("limit changed from %d to %d", limit, got)
	}
}
