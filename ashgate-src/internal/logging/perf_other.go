//go:build !windows

package logging

// processHandles has no portable implementation; the snapshot omits handles.
func processHandles() (int64, bool) {
	return 0, false
}
