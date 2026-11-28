//go:build !windows

package diag

// CollectSystemInfo describes the build, process and network state of the
// running Ashgate for system.json in the diagnostic bundle.
func CollectSystemInfo(configPath, logDir string) SystemInfo {
	return baseSystemInfo(configPath, logDir)
}
