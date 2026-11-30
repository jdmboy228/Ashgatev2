package app

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// markerPID reads the PID stored in a marker file.
func markerPID(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("marker %q is not a PID: %v", raw, err)
	}
	return pid
}

func TestRunMarkerMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-gui.marker")
	prev := beginRunMarkerAlive(path, func(int) bool {
		t.Fatal("alive must not be called for a missing marker")
		return false
	})
	if prev {
		t.Fatal("a missing marker reported a previous unclean run")
	}
	if got, want := markerPID(t, path), os.Getpid(); got != want {
		t.Fatalf("marker PID = %d, want own %d", got, want)
	}
}

func TestRunMarkerLiveOtherInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-gui.marker")
	if err := os.WriteFile(path, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := beginRunMarkerAlive(path, func(pid int) bool { return pid == 4242 })
	if prev {
		t.Fatal("a live second instance was reported as an unclean exit")
	}
	if got, want := markerPID(t, path), 4242; got != want {
		t.Fatalf("live instance marker changed: PID = %d, want %d", got, want)
	}
}

func TestRunMarkerDeadPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run-run.marker")
	if err := os.WriteFile(path, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := beginRunMarkerAlive(path, func(pid int) bool { return false })
	if !prev {
		t.Fatal("a dead previous run was not reported as unclean")
	}
	if got, want := markerPID(t, path), os.Getpid(); got != want {
		t.Fatalf("marker PID = %d, want own %d", got, want)
	}
}

func TestRunMarkerCorrupt(t *testing.T) {
	for _, content := range []string{"", "garbage", "12x", "-5"} {
		t.Run(strconv.Quote(content), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "run-gui.marker")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			prev := beginRunMarkerAlive(path, func(int) bool { return true })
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
	prev := beginRunMarkerAlive(path, func(int) bool {
		t.Fatal("alive must not be consulted for our own PID")
		return false
	})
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
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("foreign marker removed: %v", err)
			}
			if string(raw) != content {
				t.Fatalf("foreign marker changed: %q, want %q", raw, content)
			}
		})
	}
}
