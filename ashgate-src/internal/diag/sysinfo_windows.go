//go:build windows

package diag

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// CollectSystemInfo describes the build, process and network state of the
// running Ashgate for system.json in the diagnostic bundle.
func CollectSystemInfo(configPath, logDir string) SystemInfo {
	info := baseSystemInfo(configPath, logDir)
	info.WindowsVersion = windowsVersion()
	info.IsAdmin = isAdminWindows()
	return info
}

func windowsVersion() string {
	v := windows.RtlGetVersion()
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}

func isAdminWindows() bool {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}
