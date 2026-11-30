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

// procIdentity identifies a running process well enough to tell it from a
// later process that reused its PID. created is the process creation time in
// 100-ns intervals (a Windows FILETIME); zero means it is unknown.
type procIdentity struct {
	created uint64
	exists  bool
}

// beginRunMarker records this process's PID and creation time in the marker
// and reports whether the previous run ended without endRunMarker, that is,
// uncleanly. Call it after logging is initialized: markerPath uses
// logging.LogDir.
func beginRunMarker(path string) bool {
	return beginRunMarkerAlive(path, processIdentity)
}

// beginRunMarkerAlive is beginRunMarker with the identity lookup injected so
// tests can drive it without starting real processes.
//
// A live process other than ours with the same creation time belongs to a
// second instance that is still running: its marker is left untouched and the
// start is not reported as unclean. Everything else (missing file, garbage,
// our own reused PID, a dead PID, or a PID reused by a process with a
// different creation time) means the previous run did not clean up.
func beginRunMarkerAlive(path string, identity func(int) procIdentity) bool {
	self := os.Getpid()
	selfID := identity(self)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_ = writeRunMarker(path, self, selfID.created)
		return false
	}
	pid, created, parsed := parseRunMarker(raw)
	if err != nil || !parsed {
		// Unreadable or garbage: the next start must still say the previous
		// run did not end cleanly, then replace the bad file.
		_ = writeRunMarker(path, self, selfID.created)
		return true
	}
	if pid == self {
		// The tail of a previous process or a reused PID; ours now.
		_ = writeRunMarker(path, self, selfID.created)
		return true
	}
	id := identity(pid)
	if !id.exists {
		_ = writeRunMarker(path, self, selfID.created)
		return true
	}
	if created != 0 && id.created != 0 && created != id.created {
		// The PID is alive, but it is a different process: the PID was reused.
		_ = writeRunMarker(path, self, selfID.created)
		return true
	}
	return false
}

// endRunMarker removes the marker on a clean exit, but only when it holds this
// process's PID (and creation time, when known). A foreign or unreadable
// marker is left for the next start to report honestly.
func endRunMarker(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	pid, created, ok := parseRunMarker(raw)
	if !ok || pid != os.Getpid() {
		return
	}
	if created != 0 {
		self := processIdentity(pid)
		if created != self.created {
			return // a different process reused our PID
		}
	}
	_ = os.Remove(path)
}

// parseRunMarker reads "<pid> <created>\n"; the older "<pid>\n" form reads as
// created 0.
func parseRunMarker(raw []byte) (int, uint64, bool) {
	fields := strings.Fields(string(raw))
	if len(fields) == 0 || len(fields) > 2 {
		return 0, 0, false
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil || pid <= 0 {
		return 0, 0, false
	}
	var created uint64
	if len(fields) == 2 {
		created, err = strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, 0, false
		}
	}
	return pid, created, true
}

// writeRunMarker replaces the marker with pid and its creation time atomically:
// a temp file in the same directory and a rename, so a crash never leaves a
// half-written file.
func writeRunMarker(path string, pid int, created uint64) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := fmt.Fprintf(f, "%d %d\n", pid, created)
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
