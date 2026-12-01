package killswitch

import (
	"errors"
	"strings"
	"syscall"
)

// FirewallStatus is what the kill switch needs from Windows Firewall: the
// service must run and every profile must be enabled, otherwise the block
// rules Ashgate installs are not enforced.
type FirewallStatus struct {
	ServiceRunning   bool
	DisabledProfiles []string // of "Domain", "Private", "Public"
	// Stage and ErrCode describe where CheckFirewallStatus failed when Err != nil
	// (e.g. "open_scm", "open_service", "query_service", "read_registry").
	Stage   string
	ErrCode uint32
	Err     error
}

// Active reports whether the firewall is confirmed active and can block traffic.
func (s FirewallStatus) Active() bool {
	return s.Err == nil && s.ServiceRunning && len(s.DisabledProfiles) == 0
}

// Unknown reports that the firewall state could not be checked (for example,
// access denied), so Ashgate cannot confirm whether it is on or off.
func (s FirewallStatus) Unknown() bool {
	return s.Err != nil && !errors.Is(s.Err, ErrUnsupported)
}

// Warning returns a user-facing warning only when the firewall is confirmed
// disabled (MpsSvc stopped or one or more profiles off). Check errors return ""
// here and are surfaced via Notice() instead so the UI does not alarm the user.
func (s FirewallStatus) Warning() string {
	if s.Active() || s.Err != nil {
		return ""
	}
	if !s.ServiceRunning {
		return "Служба Брандмауэра Windows (MpsSvc) остановлена — kill switch не сможет заблокировать приложения при остановке или сбое перехвата."
	}
	if len(s.DisabledProfiles) > 0 {
		return "Брандмауэр Windows выключен для профилей: " + strings.Join(s.DisabledProfiles, ", ") + " — kill switch не защищает от утечек в этих сетях."
	}
	return ""
}

// Notice returns a neutral note when Windows Firewall could not be queried, or
// "" otherwise.
func (s FirewallStatus) Notice() string {
	if !s.Unknown() {
		return ""
	}
	return "Состояние брандмауэра проверить не удалось"
}

// firewallProfiles maps the name shown to the user to the FirewallPolicy
// registry subkey of each Windows Firewall profile.
var firewallProfiles = []struct{ Name, Key string }{
	{"Domain", "DomainProfile"},
	{"Private", "StandardProfile"},
	{"Public", "PublicProfile"},
}

const (
	// firewallGPOBase holds the Group Policy value, which wins over the
	// local setting when present.
	firewallGPOBase = `SOFTWARE\Policies\Microsoft\WindowsFirewall\`
	// firewallPolicyBase holds the local EnableFirewall value.
	firewallPolicyBase = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`
)

// readDWORD reads a 32-bit registry value; found is false and err is nil when
// the key or value does not exist. Non-nil err reports an access or I/O error.
type readDWORD func(path, name string) (val uint32, found bool, err error)

// evaluateFirewallStatus builds a status from the service state and a
// registry reader. It is pure so tests can supply both without touching the
// real SCM or registry.
func evaluateFirewallStatus(serviceRunning bool, read readDWORD) FirewallStatus {
	st := FirewallStatus{ServiceRunning: serviceRunning}
	if !serviceRunning {
		return st
	}
	for _, p := range firewallProfiles {
		disabled, err := profileDisabled(read, p.Key)
		if err != nil {
			return FirewallStatus{
				ServiceRunning: serviceRunning,
				Stage:          "read_registry",
				ErrCode:        errnoCode(err),
				Err:            err,
			}
		}
		if disabled {
			st.DisabledProfiles = append(st.DisabledProfiles, p.Name)
		}
	}
	return st
}

// profileDisabled applies the GPO value first, then the local one. A value or
// key that is absent (for example, no GPO configured) is not an error and
// leaves the profile enabled, which is the Windows default.
func profileDisabled(read readDWORD, key string) (bool, error) {
	v, ok, err := read(firewallGPOBase+key, "EnableFirewall")
	if err != nil {
		return false, err
	}
	if ok {
		return v == 0, nil
	}
	v, ok, err = read(firewallPolicyBase+key, "EnableFirewall")
	if err != nil {
		return false, err
	}
	if ok {
		return v == 0, nil
	}
	return false, nil
}

func errnoCode(err error) uint32 {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return uint32(errno)
	}
	return 0
}
