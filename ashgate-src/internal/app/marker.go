package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"ashgate/internal/logging"
)

// markerPath is the run marker file for mode ("gui" or "run"). The two modes
// get separate files so a console run never overwrites the window's marker
// and the GUI never mistakes one for its own.
func markerPath(mode string) string {
	return filepath.Join(logging.LogDir(), "run-"+mode+".marker")
}

// beginRunMarker records this process's PID in the marker and reports whether
// the previous run ended without endRunMarker, that is, uncleanly. Call it
// after logging is initialized: markerPath uses logging.LogDir.
func beginRunMarker(path string) bool {
	return beginRunMarkerAlive(path, processAlive)
}

// beginRunMarkerAlive is beginRunMarker with the liveness check injected so
// tests can drive it without starting real processes.
//
// A live PID other than ours belongs to a second instance that is still
// running: its marker is left untouched and the start is not reported as
// unclean. Everything else (missing file, garbage, our own reused PID, or a
// dead PID) means the previous run did not clean up.
func beginRunMarkerAlive(path string, alive func(int) bool) bool {
	self := os.Getpid()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_ = writeRunMarker(path, self)
		return false
	}
	pid, parsed := parseRunMarker(raw)
	if err != nil || !parsed {
		// Unreadable or garbage: the next start must still say the previous
		// run did not end cleanly, then replace the bad file.
		_ = writeRunMarker(path, self)
		return true
	}
	if pid == self {
		// The tail of a previous process or a reused PID; ours now.
		_ = writeRunMarker(path, self)
		return true
	}
	if alive(pid) {
		return false
	}
	_ = writeRunMarker(path, self)
	return true
}

// endRunMarker removes the marker on a clean exit, but only when it holds this
// process's PID. A foreign or unreadable marker is left for the next start to
// report honestly.
func endRunMarker(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	pid, ok := parseRunMarker(raw)
	if !ok || pid != os.Getpid() {
		return
	}
	_ = os.Remove(path)
}

func parseRunMarker(raw []byte) (int, bool) {
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

// writeRunMarker replaces the marker with pid atomically: a temp file in the
// same directory and a rename, so a crash never leaves a half-written file.
func writeRunMarker(path string, pid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := fmt.Fprintf(f, "%d\n", pid)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		if werr != nil {
			return werr
		}
		return cerr
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
