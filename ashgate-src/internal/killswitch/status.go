package killswitch

import (
	"errors"
	"strings"
	"syscall"
)

// FirewallStatus reports whether the Windows Base Filtering Engine (BFE) can
// enforce WFP kill-switch filters, plus optional informational details about
// Windows Firewall (MpsSvc and profiles).
type FirewallStatus struct {
	// BFERunning reports whether the Base Filtering Engine (BFE) service is
	// running. WFP filters require BFE; a stopped BFE means the kill switch
	// cannot block traffic.
	BFERunning bool
	// ServiceRunning reports whether Windows Firewall (MpsSvc) is running.
	// Informational only: WFP filters enforce independently of MpsSvc.
	ServiceRunning bool
	// DisabledProfiles lists Windows Firewall profiles that are turned off
	// ("Domain", "Private", "Public"). Informational only.
	DisabledProfiles []string
	// Stage and ErrCode describe where CheckFirewallStatus failed when Err != nil
	// (e.g. "open_scm", "open_service", "query_service").
	Stage   string
	ErrCode uint32
	Err     error
}

// Active reports whether BFE is confirmed running so WFP kill-switch filters
// can be enforced.
func (s FirewallStatus) Active() bool {
	return s.Err == nil && s.BFERunning
}

// Unknown reports that BFE state could not be checked (for example, access
// denied), so Ashgate cannot confirm whether WFP filtering is available.
func (s FirewallStatus) Unknown() bool {
	return s.Err != nil && !errors.Is(s.Err, ErrUnsupported)
}

// Warning returns a user-facing warning only when BFE is confirmed stopped.
// Disabled Windows Firewall (MpsSvc or profiles) is NOT a warning because WFP
// filters operate directly in BFE; it is surfaced as a grey Notice() instead.
func (s FirewallStatus) Warning() string {
	if s.Active() || s.Err != nil {
		return ""
	}
	if !s.BFERunning {
		return "Служба базовой фильтрации Windows (BFE) остановлена — kill switch не сможет заблокировать приложения при остановке или сбое перехвата."
	}
	return ""
}

// Notice returns a neutral grey informational note: either when BFE status
// could not be queried, or when Windows Firewall is disabled while BFE is
// active (reassuring the user that kill switch still works via WFP).
func (s FirewallStatus) Notice() string {
	if s.Unknown() {
		return "Состояние службы фильтрации (BFE) проверить не удалось"
	}
	if !s.Active() {
		return ""
	}
	if !s.ServiceRunning {
		return "Брандмауэр Windows (MpsSvc) выключен — kill switch продолжает работать напрямую через WFP (BFE)."
	}
	if len(s.DisabledProfiles) > 0 {
		return "Брандмауэр Windows выключен для профилей: " + strings.Join(s.DisabledProfiles, ", ") + " — kill switch продолжает работать напрямую через WFP (BFE)."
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

// readDWORD reads a 32-bit registry value; found is false and err is nil when
// the key or value does not exist. Non-nil err reports an access or I/O error.
type readDWORD func(path, name string) (val uint32, found bool, err error)

// evaluateFirewallStatus builds a status from BFE state, optional MpsSvc state,
// and an optional registry reader for Windows Firewall profiles. Pure so unit
// tests never touch real SCM or registry.
func evaluateFirewallStatus(bfeRunning, mpsRunning bool, read readDWORD) FirewallStatus {
	st := FirewallStatus{
		BFERunning:     bfeRunning,
		ServiceRunning: mpsRunning,
	}
	if !bfeRunning || !mpsRunning || read == nil {
		return st
	}
	for _, p := range firewallProfiles {
		disabled, err := profileDisabled(read, p.Key)
		if err != nil {
			// Profile check is informational only; do not turn a confirmed
			// running BFE into Unknown on a profile registry error.
			continue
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
