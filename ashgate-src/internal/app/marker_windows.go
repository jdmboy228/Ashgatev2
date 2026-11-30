//go:build windows

package app

import (
	"errors"

	"golang.org/x/sys/windows"
)

// processIdentity reports whether pid names a running process and, when it
// does, its creation time in 100-ns intervals.
//
// The error cases are read conservatively in the marker's favour: only
// ERROR_INVALID_PARAMETER proves there is no such process. ACCESS_DENIED means
// it exists but is protected, and any other failure must not turn another
// run's marker into garbage. When the creation time cannot be read, created is
// 0 and the caller treats the time as unknown.
func processIdentity(pid int) procIdentity {
	if pid <= 0 {
		return procIdentity{}
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return procIdentity{exists: false}
		}
		return procIdentity{exists: true}
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return procIdentity{exists: true}
	}
	return procIdentity{
		exists:  true,
		created: uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime),
	}
}
