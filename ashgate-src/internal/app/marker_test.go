package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// selfCreated is the fake creation time tests report for their own PID. A real
// FILETIME this small (about 11 microseconds after 1601) never names a live
// process, so it is distinguishable from a real one on Windows.
const selfCreated uint64 = 111111

// selfOnly identifies only the test process itself.
func selfOnly(pid int) procIdentity {
	if pid == os.Getpid() {
		return procIdentity{created: selfCreated, exists: true}
	}
	return procIdentity{}
}

// markerPID reads the PID stored in a marker file.
func markerPID(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	pid, _, ok := parseRunMarker(raw)
	if !ok {
		t.Fatalf("marker %q is not a PID", raw)
	}
	return pid
}

func TestRunMarkerMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-gui.marker")
	prev := beginRunMarkerAlive(path, selfOnly)
	if prev {
		t.Fatal("a missing marker reported a previous unclean run")
	}
	if got, want := markerPID(t, path), os.Getpid(); got != want {
		t.Fatalf("marker PID = %d, want own %d", got, want)
	}
	if _, created, ok := parseRunMarker([]byte(readMarker(t, path))); !ok || created != selfCreated {
		t.Fatalf("marker creation time = %d (ok=%t), want %d", created, ok, selfCreated)
	}
}

func TestRunMarkerLiveOtherInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-gui.marker")
	content := fmt.Sprintf("4242 %d\n", selfCreated)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := beginRunMarkerAlive(path, func(pid int) procIdentity {
		if pid == 4242 {
			return procIdentity{created: selfCreated, exists: true}
		}
		return selfOnly(pid)
	})
	if prev {
		t.Fatal("a live second instance was reported as an unclean exit")
	}
	if got := readMarker(t, path); got != content {
		t.Fatalf("live instance marker changed: %q, want %q", got, content)
	}
}

func TestRunMarkerReusedPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-gui.marker")
	if err := os.WriteFile(path, []byte("4242 100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := beginRunMarkerAlive(path, func(pid int) procIdentity {
		if pid == 4242 {
			// A live process, but it started at a different time: the PID was
			// reused after the run that left the marker ended.
			return procIdentity{created: 200, exists: true}
		}
		return selfOnly(pid)
	})
	if !prev {
		t.Fatal("a reused PID was not reported as an unclean exit")
	}
	if got, want := markerPID(t, path), os.Getpid(); got != want {
		t.Fatalf("marker PID = %d, want own %d", got, want)
	}
}

func TestRunMarkerLegacyLive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-gui.marker")
	content := "4242\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := beginRunMarkerAlive(path, func(pid int) procIdentity {
		if pid == 4242 {
			return procIdentity{created: 999, exists: true}
		}
		return selfOnly(pid)
	})
	if prev {
		t.Fatal("a live process from a legacy marker was reported as unclean")
	}
	if got := readMarker(t, path); got != content {
		t.Fatalf("legacy live marker changed: %q, want %q", got, content)
	}
}

func TestRunMarkerDeadPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-run.marker")
	if err := os.WriteFile(path, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := beginRunMarkerAlive(path, func(pid int) procIdentity {
		if pid == 4242 {
			return procIdentity{exists: false}
		}
		return selfOnly(pid)
	})
	if !prev {
		t.Fatal("a dead previous run was not reported as unclean")
	}
	if got, want := markerPID(t, path), os.Getpid(); got != want {
		t.Fatalf("marker PID = %d, want own %d", got, want)
	}
}

func TestRunMarkerCorrupt(t *testing.T) {
	for _, content := range []string{"", "garbage", "12x", "-5", "1 2 3"} {
		t.Run(strconv.Quote(content), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "run-gui.marker")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			prev := beginRunMarkerAlive(path, selfOnly)
			if !prev {
				t.Fatalf("garbage marker %q was not reported as unclean", content)
			}
			if got, want := markerPID(t, path), os.Getpid(); got != want {
				t.Fatalf("marker PID = %d, want own %d", got, want)
			}
		})
	}
}

func TestRunMarkerOwnPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-gui.marker")
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := beginRunMarkerAlive(path, selfOnly)
	if !prev {
		t.Fatal("our own leftover PID was not reported as unclean")
	}
	if got, want := markerPID(t, path), os.Getpid(); got != want {
		t.Fatalf("marker PID = %d, want own %d", got, want)
	}
}

func TestRunMarkerEndRemovesOwn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-gui.marker")
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	endRunMarker(path)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("own marker not removed: %v", err)
	}
}

func TestRunMarkerEndLeavesForeign(t *testing.T) {
	for _, content := range []string{"4242\n", "garbage", ""} {
		t.Run(strconv.Quote(content), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "run-gui.marker")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			endRunMarker(path)
			if got := readMarker(t, path); got != content {
				t.Fatalf("foreign marker changed: %q, want %q", got, content)
			}
		})
	}
}

func TestRunMarkerEndLeavesReusedPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-gui.marker")
	content := fmt.Sprintf("%d %d\n", os.Getpid(), selfCreated)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	endRunMarker(path)
	if got := readMarker(t, path); got != content {
		t.Fatalf("marker with a reused PID was removed or changed: %q", got)
	}
}

func readMarker(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	return string(raw)
}
