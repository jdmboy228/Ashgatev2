package app

import (
	"errors"
	"testing"
	"time"

	"ashgate/internal/gui"
	"ashgate/internal/killswitch"
)

// cleanupCalls records which effects runCleanup performed.
type cleanupCalls struct {
	quitDur          time.Duration
	removeLegacy     int
	unblock          int
	unblockPath      string
	disableAutostart int
	stopDriver       int
	removeWebView    int
}

func testCleanupDeps(calls *cleanupCalls, quitCode int, unblockErr error) cleanupDeps {
	return cleanupDeps{
		quit: func(d time.Duration) int {
			calls.quitDur = d
			return quitCode
		},
		removeLegacy: func() (bool, bool, error) {
			calls.removeLegacy++
			return false, false, nil
		},
		unblock: func(path string) error {
			calls.unblock++
			calls.unblockPath = path
			return unblockErr
		},
		disableAutostart: func() error {
			calls.disableAutostart++
			return nil
		},
		stopDriver: func() error {
			calls.stopDriver++
			return nil
		},
		removeWebView: func() {
			calls.removeWebView++
		},
	}
}

// When the window did not close, cleanup must not undo the kill switch: no
// rules removed, no driver stopped, no WebView2 profile deleted.
func TestCleanupKeepsRulesWhenWindowKeptRunning(t *testing.T) {
	cases := []struct {
		name string
		code int
	}{
		{"QuitTimeout", gui.QuitTimeout},
		{"QuitTooOld", gui.QuitTooOld},
		{"QuitDenied", gui.QuitDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := &cleanupCalls{}
			code := runCleanup("config.json", testCleanupDeps(calls, tc.code, nil))
			if code != 1 {
				t.Fatalf("code = %d, want 1", code)
			}
			if calls.quitDur != 20*time.Second {
				t.Errorf("quit timeout = %v, want 20s", calls.quitDur)
			}
			if calls.removeLegacy != 0 || calls.unblock != 0 || calls.disableAutostart != 0 ||
				calls.stopDriver != 0 || calls.removeWebView != 0 {
				t.Fatalf("cleanup ran with the window still running: %+v", calls)
			}
		})
	}
}

// When the window is closed (or was never running), the full sequence runs.
func TestCleanupWhenWindowClosed(t *testing.T) {
	cases := []struct {
		name        string
		code        int
		unblockErr  error
		wantCode    int
		wantUnblock int
	}{
		{"QuitDone", gui.QuitDone, nil, 0, 1},
		{"QuitNotRunning", gui.QuitNotRunning, nil, 0, 1},
		{"QuitDoneUnsupported", gui.QuitDone, killswitch.ErrUnsupported, 0, 1},
		{"QuitNotRunningUnsupported", gui.QuitNotRunning, killswitch.ErrUnsupported, 0, 1},
		{"QuitDoneUnblockError", gui.QuitDone, errors.New("netsh failed"), 1, 1},
		{"QuitNotRunningUnblockError", gui.QuitNotRunning, errors.New("netsh failed"), 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := &cleanupCalls{}
			code := runCleanup("config.json", testCleanupDeps(calls, tc.code, tc.unblockErr))
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d", code, tc.wantCode)
			}
			if calls.unblock != tc.wantUnblock {
				t.Errorf("unblock calls = %d, want %d", calls.unblock, tc.wantUnblock)
			}
			if calls.removeLegacy != 1 || calls.disableAutostart != 1 ||
				calls.stopDriver != 1 || calls.removeWebView != 1 {
				t.Fatalf("cleanup did not run the full sequence: %+v", calls)
			}
		})
	}
}
