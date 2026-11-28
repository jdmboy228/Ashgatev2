//go:build windows

package logging

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const systemSID = "S-1-5-18"

// DefaultLogDir returns the log directory for the current process. The
// LocalSystem account (the Windows service) and processes whose profile is
// the system profile cannot write to the user's LOCALAPPDATA, so they use the
// shared ProgramData directory instead.
func DefaultLogDir() string {
	if isSystemAccount() || isSystemProfile() {
		return ServiceLogDir()
	}
	return UserLogDir()
}

// ServiceLogDir returns %ProgramData%\Ashgate\logs.
func ServiceLogDir() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || base == "" {
		base = os.Getenv("ProgramData")
	}
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "Ashgate", "logs")
}

// UserLogDir returns %LOCALAPPDATA%\Ashgate\logs.
func UserLogDir() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || base == "" {
		base = os.Getenv("LOCALAPPDATA")
	}
	if base == "" {
		if cache, err := os.UserCacheDir(); err == nil {
			base = cache
		}
	}
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Ashgate", "logs")
}

func isSystemAccount() bool {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return false
	}
	return strings.EqualFold(tu.User.Sid.String(), systemSID)
}

func isSystemProfile() bool {
	base := strings.ToLower(os.Getenv("LOCALAPPDATA"))
	if base == "" {
		return true
	}
	base = filepathToSlash(base)
	return strings.Contains(base, "/system32/config/systemprofile")
}
