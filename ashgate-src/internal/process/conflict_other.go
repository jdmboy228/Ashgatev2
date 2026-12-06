//go:build !windows

package process

// ConflictItem describes one detected conflicting program, anti-cheat, or
// extra Ashgate instance.
type ConflictItem struct {
	Name     string `json:"name"`
	PID      uint32 `json:"pid,omitempty"`
	Category string `json:"category"` // "vpn_proxy", "anticheat", "dpi_tool", "ashgate"
	Label    string `json:"label"`
	Source   string `json:"source"` // "process" or "service"
}

// CompatReport summarizes detected conflicting tools, kernel anti-cheats, and
// Windows Memory Integrity (HVCI) state.
type CompatReport struct {
	Conflicts   []ConflictItem `json:"conflicts"`
	AntiCheats  []ConflictItem `json:"antiCheats"`
	HVCIEnabled *bool          `json:"hvciEnabled,omitempty"` // nil if unknown/non-Windows
}

// Conflicts is empty outside Windows.
func Conflicts() []string { return nil }

// DetectCompat returns an empty report outside Windows.
func DetectCompat() CompatReport {
	return CompatReport{
		Conflicts:  []ConflictItem{},
		AntiCheats: []ConflictItem{},
	}
}
