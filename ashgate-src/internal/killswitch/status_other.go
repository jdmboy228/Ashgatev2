//go:build !windows

package killswitch

// CheckFirewallStatus is unavailable outside Windows.
func CheckFirewallStatus() FirewallStatus {
	return FirewallStatus{ServiceRunning: true, Err: ErrUnsupported}
}
