//go:build !race

package mobile

import (
	"runtime"
	"runtime/debug"
	"sync"
	"testing"
)

func TestMobileMemoryLimitConfigured(t *testing.T) {
	got := debug.SetMemoryLimit(-1)
	if got != mobileMemoryLimitBytes {
		t.Fatalf("GOMEMLIMIT = %d, want %d (%d MiB)", got, mobileMemoryLimitBytes, mobileMemoryLimitBytes>>20)
	}
}

// TestMemoryReclaimedAfterPoolBurst models the 512 KiB http2.bufPools
// retention spike: after a burst of pooled buffers returns to sync.Pool,
// mobile's soft memory limit + FreeOSMemory must reclaim the heap instead of
// leaving GOGC=100 holding hundreds of megabytes until the next 2x allocation.
func TestMemoryReclaimedAfterPoolBurst(t *testing.T) {
	var msStart runtime.MemStats
	runtime.ReadMemStats(&msStart)

	var pool sync.Pool
	const n = 220 // 220 * 512 KiB = 110 MiB > 80 MiB soft limit
	ptrs := make([][]byte, n)
	for i := 0; i < n; i++ {
		b := make([]byte, 512<<10)
		b[0] = byte(i)
		b[len(b)-1] = byte(i)
		ptrs[i] = b
	}
	for i := 0; i < n; i++ {
		pool.Put(ptrs[i])
		ptrs[i] = nil
	}

	var msMid runtime.MemStats
	runtime.ReadMemStats(&msMid)
	if msMid.NumGC <= msStart.NumGC {
		t.Fatalf("expected GC to trigger under GOMEMLIMIT during 110 MiB burst (numGC stayed %d)", msMid.NumGC)
	}

	// sync.Pool retains objects in its victim cache for one GC cycle and
	// drops them on the second; FreeOSMemory also scavenges unused spans.
	runtime.GC()
	debug.FreeOSMemory()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if after.HeapAlloc >= mobileMemoryLimitBytes/2 {
		t.Fatalf("HeapAlloc after reclaim = %.2f MiB, want < %.2f MiB",
			float64(after.HeapAlloc)/(1024*1024), float64(mobileMemoryLimitBytes/2)/(1024*1024))
	}
}

func TestStopReclaimsRunningInstanceCleanly(t *testing.T) {
	t.Cleanup(Stop)

	mu.Lock()
	running = fakeCore{}
	runningConnID = "conn-mem"
	mu.Unlock()

	Stop()

	mu.Lock()
	r := running
	mu.Unlock()
	if r != nil {
		t.Fatal("running was not cleared by Stop()")
	}
}
