//go:build windows

package killswitch

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// CheckFirewallStatus reports whether Windows Firewall is running and
// enabled for every profile. The kill switch relies on it to block traffic,
// so a stopped service or a disabled profile is a leak.
func CheckFirewallStatus() FirewallStatus {
	running, err := firewallServiceRunning()
	if err != nil {
		return FirewallStatus{Err: err}
	}
	return evaluateFirewallStatus(running, readRegistryDWORD)
}

// firewallServiceRunning reports whether the MpsSvc service exists and is
// running. A missing service means the firewall cannot block anything.
func firewallServiceRunning() (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService("MpsSvc")
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, nil
		}
		return false, err
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return false, err
	}
	return st.State == svc.Running, nil
}

// readRegistryDWORD reads HKLM\<path>\<name> without spawning netsh or
// powershell, so the check is language-independent and fast.
func readRegistryDWORD(path, name string) (uint32, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}
