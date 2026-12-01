//go:build windows

package killswitch

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const legacyFirewallRulesKey = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`

var (
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procMultiByteToWideChar = kernel32.NewProc("MultiByteToWideChar")
)

// cleanLegacyFirewallRules removes any leftover Windows Firewall rules named
// "Ashgate kill switch" created by versions <= 0.9.17. In the steady state no
// legacy rules exist, so the fast registry probe returns in <1 ms without ever
// spawning netsh.exe.
func cleanLegacyFirewallRules() error {
	found, err := hasLegacyFirewallRules()
	if err != nil {
		// If the FirewallRules key is unreadable (unusual permissions), skip
		// rather than spawning netsh unconditionally on every start.
		return nil
	}
	if !found {
		return nil
	}
	if running, _, _, serr := serviceRunning("MpsSvc"); serr == nil && !running {
		// Windows Firewall is stopped, so legacy rules are not enforced and
		// netsh advfirewall would fail with "service not running".
		return nil
	}
	err = runNetsh(`advfirewall firewall delete rule name="` + RuleName + `"`)
	if err != nil && !isNoRulesError(err) {
		return err
	}
	return nil
}

// hasLegacyFirewallRules checks HKLM\...\FirewallPolicy\FirewallRules for any
// local Windows Firewall rule with Name=Ashgate kill switch.
func hasLegacyFirewallRules() (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, legacyFirewallRulesKey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer k.Close()

	names, err := k.ReadValueNames(0)
	if err != nil {
		return false, err
	}
	for _, n := range names {
		val, _, err := k.GetStringValue(n)
		if err != nil {
			continue
		}
		if matchesLegacyRuleValue(val) {
			return true, nil
		}
	}
	return false, nil
}

func matchesLegacyRuleValue(val string) bool {
	low := strings.ToLower(val)
	needle := "|name=" + strings.ToLower(RuleName)
	return strings.Contains(low, needle+"|") || strings.HasSuffix(low, needle)
}

// runNetsh runs netsh with a literal command line. Used only to remove legacy
// Windows Firewall rules left behind by versions <= 0.9.17.
func runNetsh(cmdline string) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil || dir == "" {
		dir = `C:\Windows\System32`
	}
	exe := filepath.Join(dir, "netsh.exe")
	cmd := exec.Command(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
		CmdLine:       `"` + exe + `" ` + cmdline,
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh: %w: %s", err, strings.TrimSpace(decodeConsole(out)))
	}
	return nil
}

// isNoRulesError reports netsh's response when no firewall rules exist with
// RuleName: the desired end state is already reached.
func isNoRulesError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no rules match") ||
		strings.Contains(msg, "нет правил, соответствующих") ||
		strings.Contains(msg, "правила не найдены")
}

// decodeConsole converts OEM codepage output (e.g. Russian CP866) to UTF-8.
func decodeConsole(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if utf8.Valid(b) {
		return string(b)
	}
	const cpOEM = 1
	n, _, _ := procMultiByteToWideChar.Call(
		cpOEM, 0,
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)),
		0, 0,
	)
	if n == 0 {
		runtime.KeepAlive(b)
		return string(b)
	}
	w := make([]uint16, n)
	m, _, _ := procMultiByteToWideChar.Call(
		cpOEM, 0,
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)),
		uintptr(unsafe.Pointer(&w[0])), n,
	)
	runtime.KeepAlive(b)
	if m == 0 {
		return string(b)
	}
	s := windows.UTF16ToString(w[:m])
	runtime.KeepAlive(w)
	return s
}
