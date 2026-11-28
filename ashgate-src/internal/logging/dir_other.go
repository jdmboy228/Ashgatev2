//go:build !windows

package logging

import (
	"os"
	"path/filepath"
)

// DefaultLogDir returns the per-user cache directory, with the temporary
// directory as a fallback.
func DefaultLogDir() string {
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "ashgate", "logs")
}

// ServiceLogDir is DefaultLogDir outside Windows; there is no shared service
// profile to separate.
func ServiceLogDir() string {
	return DefaultLogDir()
}

// UserLogDir is DefaultLogDir outside Windows.
func UserLogDir() string {
	return DefaultLogDir()
}
