//go:build windows

package killswitch

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// CheckFirewallStatus reports whether the Windows Base Filtering Engine (BFE)
// is running so WFP kill-switch filters can be enforced, and collects optional
// Windows Firewall (MpsSvc / profiles) state for an informational note.
func CheckFirewallStatus() FirewallStatus {
	bfeRunning, stage, code, err := serviceRunning("BFE")
	if err != nil {
		return FirewallStatus{Stage: stage, ErrCode: code, Err: err}
	}
	if !bfeRunning {
		return FirewallStatus{BFERunning: false}
	}
	// Optional informational check for Windows Firewall (MpsSvc + profiles).
	// If MpsSvc cannot be queried, assume running so we do not show a bogus note.
	mpsRunning, _, _, mpsErr := serviceRunning("MpsSvc")
	if mpsErr != nil {
		mpsRunning = true
	}
	return evaluateFirewallStatus(bfeRunning, mpsRunning, readRegistryDWORD)
}

// serviceRunning reports whether the named Windows service exists and is
// running. It requests only SC_MANAGER_CONNECT and SERVICE_QUERY_STATUS:
// Windows hardens BFE and MpsSvc DACLs so even elevated Administrators are
// denied SERVICE_ALL_ACCESS.
func serviceRunning(svcName string) (running bool, stage string, code uint32, err error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, "open_scm", errnoCode(err), err
	}
	defer windows.CloseServiceHandle(scm)

	name, err := windows.UTF16PtrFromString(svcName)
	if err != nil {
		return false, "open_service", errnoCode(err), err
	}
	svcHandle, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, "", 0, nil
		}
		return false, "open_service", errnoCode(err), err
	}
	defer windows.CloseServiceHandle(svcHandle)

	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svcHandle, &st); err != nil {
		return false, "query_service", errnoCode(err), err
	}
	return st.CurrentState == windows.SERVICE_RUNNING, "", 0, nil
}

// readRegistryDWORD reads HKLM\<path>\<name> with read-only KEY_QUERY_VALUE
// access, without spawning netsh or powershell. A missing key or value (such
// as an unconfigured GPO key) returns found=false, err=nil.
func readRegistryDWORD(path, name string) (uint32, bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return uint32(v), true, nil
}
