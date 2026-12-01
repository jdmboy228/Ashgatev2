//go:build !windows

package killswitch

func cleanLegacyFirewallRules() error { return nil }
