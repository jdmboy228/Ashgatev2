//go:build windows

package netmon

import (
	"context"
	"sync"
	"testing"
	"time"

	"ashgate/internal/logging"
)

// waitFor polls cond until it holds or the timeout expires.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestStartStop(t *testing.T) {
	m, err := Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if m == nil {
		t.Fatal("Start returned a nil monitor")
	}
	if len(m.handles) != 2 {
		t.Fatalf("registered %d notifications, want 2", len(m.handles))
	}
	m.Stop()
	select {
	case <-m.stopped:
	default:
		t.Fatal("Stop did not close the stopped channel")
	}
	if len(m.handles) != 0 {
		t.Fatalf("handles still recorded after Stop: %v", m.handles)
	}
	// Idempotent: a second Stop must not panic or close twice.
	m.Stop()
	m.Stop()
}

func TestCancelStopsMonitor(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	m, err := Start(ctx)
	if err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(m.Stop)
	cancel()
	waitFor(t, 2*time.Second, "the monitor to stop", func() bool {
		select {
		case <-m.stopped:
			return true
		default:
			return false
		}
	})
	waitFor(t, 2*time.Second, "the watcher goroutine to exit", func() bool {
		select {
		case <-m.watcherDone:
			return true
		default:
			return false
		}
	})
}

func TestDebounceCoalescesBurst(t *testing.T) {
	const delay = 40 * time.Millisecond
	var (
		mu    sync.Mutex
		calls int
		got   []int
		last  uint32
	)
	d := newDebouncer(delay, func(k debounceKey, ntype uint32, count int) {
		mu.Lock()
		calls++
		got = append(got, count)
		last = ntype
		mu.Unlock()
	})
	defer d.stop()

	key := debounceKey{event: logging.EventNetAdapterChange, family: addressFamilyInet, index: 7}
	for i := 0; i < 25; i++ {
		d.add(key, uint32(i%4))
	}
	waitFor(t, 2*time.Second, "the debounced record", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return calls > 0
	})
	time.Sleep(2 * delay) // a late second flush would show up here
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("emitted %d records for one burst, want 1", calls)
	}
	if got[0] != 25 {
		t.Fatalf("count = %d, want 25", got[0])
	}
	if last != 24%4 {
		t.Fatalf("notification type = %d, want %d", last, 24%4)
	}
}

func TestDebounceKeepsKeysApart(t *testing.T) {
	const delay = 30 * time.Millisecond
	var (
		mu   sync.Mutex
		seen = map[debounceKey]int{}
	)
	d := newDebouncer(delay, func(k debounceKey, _ uint32, count int) {
		mu.Lock()
		seen[k] += count
		mu.Unlock()
	})
	defer d.stop()

	a := debounceKey{event: logging.EventNetAdapterChange, family: addressFamilyInet, index: 1}
	b := debounceKey{event: logging.EventNetRouteChange, index: 2}
	d.add(a, 1)
	d.add(b, 2)
	d.add(a, 3)
	waitFor(t, 2*time.Second, "both debounced records", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return seen[a] > 0 && seen[b] > 0
	})
	mu.Lock()
	defer mu.Unlock()
	if seen[a] != 2 || seen[b] != 1 {
		t.Fatalf("counts = %v, want a=2 b=1", seen)
	}
}

func TestDebounceStopDropsPending(t *testing.T) {
	var (
		mu    sync.Mutex
		calls int
	)
	d := newDebouncer(20*time.Millisecond, func(debounceKey, uint32, int) {
		mu.Lock()
		calls++
		mu.Unlock()
	})
	d.add(debounceKey{event: logging.EventNetRouteChange, index: 1}, 0)
	d.stop()
	time.Sleep(80 * time.Millisecond)
	d.add(debounceKey{event: logging.EventNetRouteChange, index: 2}, 0)
	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if calls != 0 {
		t.Fatalf("emitted %d records after Stop, want 0", calls)
	}
}

func TestNotificationTypeName(t *testing.T) {
	names := map[uint32]string{
		0: "parameter_changed",
		1: "added",
		2: "deleted",
		3: "initial",
		9: "9",
	}
	for in, want := range names {
		if got := notificationTypeName(in); got != want {
			t.Errorf("notificationTypeName(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestFamilyName(t *testing.T) {
	if got := familyName(addressFamilyInet); got != "ipv4" {
		t.Errorf("ipv4 family name = %q", got)
	}
	if got := familyName(addressFamilyInet6); got != "ipv6" {
		t.Errorf("ipv6 family name = %q", got)
	}
	if got := familyName(addressFamilyUnspec); got != "unspec" {
		t.Errorf("unspec family name = %q", got)
	}
}
