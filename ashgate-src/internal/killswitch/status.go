package killswitch

import (
	"errors"
	"strings"
)

// FirewallStatus is what the kill switch needs from Windows Firewall: the
// service must run and every profile must be enabled, otherwise the block
// rules Ashgate installs are not enforced.
type FirewallStatus struct {
	ServiceRunning   bool
	DisabledProfiles []string // of "Domain", "Private", "Public"
	Err              error
}

// Active reports whether the firewall can block traffic.
func (s FirewallStatus) Active() bool {
	return s.Err == nil && s.ServiceRunning && len(s.DisabledProfiles) == 0
}

// Warning returns a user-facing warning, or "" when the firewall is fine or
// the platform has no firewall to check.
func (s FirewallStatus) Warning() string {
	if s.Active() || errors.Is(s.Err, ErrUnsupported) {
		return ""
	}
	if s.Err != nil {
		return "Не удалось проверить Брандмауэр Windows: " + s.Err.Error() + ". Kill switch может не работать."
	}
	if !s.ServiceRunning {
		return "Служба Брандмауэра Windows (MpsSvc) остановлена — kill switch не сможет заблокировать приложения при остановке или сбое перехвата."
	}
	if len(s.DisabledProfiles) > 0 {
		return "Брандмауэр Windows выключен для профилей: " + strings.Join(s.DisabledProfiles, ", ") + " — kill switch не защищает от утечек в этих сетях."
	}
	return ""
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

// readDWORD reads a 32-bit registry value; found is false when the key or
// the value does not exist.
type readDWORD func(path, name string) (val uint32, found bool)

// evaluateFirewallStatus builds a status from the service state and a
// registry reader. It is pure so tests can supply both without touching the
// real SCM or registry.
func evaluateFirewallStatus(serviceRunning bool, read readDWORD) FirewallStatus {
	st := FirewallStatus{ServiceRunning: serviceRunning}
	for _, p := range firewallProfiles {
		if profileDisabled(read, p.Key) {
			st.DisabledProfiles = append(st.DisabledProfiles, p.Name)
		}
	}
	return st
}

// profileDisabled applies the GPO value first, then the local one. A value
// that is absent (or a key that does not exist) leaves the profile enabled,
// which is the Windows default.
func profileDisabled(read readDWORD, key string) bool {
	if v, ok := read(firewallGPOBase+key, "EnableFirewall"); ok {
		return v == 0
	}
	if v, ok := read(firewallPolicyBase+key, "EnableFirewall"); ok {
		return v == 0
	}
	return false
}
