//go:build !windows

package app

// processAlive has no portable implementation; outside Windows the marker is
// only diagnostic, so every foreign PID counts as gone.
func processAlive(int) bool { return false }
