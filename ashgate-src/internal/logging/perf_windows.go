//go:build windows

package logging

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// processHandles reports how many kernel handles this process holds open. It
// issues the same NtQueryInformationProcess(ProcessHandleCount) call that
// GetProcessHandleCount makes; false means Windows could not tell.
func processHandles() (int64, bool) {
	var count uint32
	err := windows.NtQueryInformationProcess(
		windows.CurrentProcess(),
		int32(windows.ProcessHandleCount),
		unsafe.Pointer(&count),
		uint32(unsafe.Sizeof(count)),
		nil,
	)
	if err != nil {
		return 0, false
	}
	return int64(count), true
}
