//go:build !windows

package app

// processIdentity has no portable implementation; outside Windows the marker
// is only diagnostic, so every PID is unknown and every foreign PID counts as
// gone.
func processIdentity(int) procIdentity { return procIdentity{} }
