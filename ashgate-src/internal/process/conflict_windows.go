//go:build windows

package process

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const hvciRegPath = `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`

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

type ruleMeta struct {
	category string
	label    string
}

var processRules = map[string]ruleMeta{
	"v2rayn.exe":              {category: "vpn_proxy", label: "v2rayN"},
	"sing-box.exe":            {category: "vpn_proxy", label: "sing-box"},
	"amneziavpn.exe":          {category: "vpn_proxy", label: "AmneziaVPN"},
	"amneziavpn-service.exe":  {category: "vpn_proxy", label: "AmneziaVPN"},
	"adguard.exe":             {category: "vpn_proxy", label: "AdGuard"},
	"adguardsvc.exe":          {category: "vpn_proxy", label: "AdGuard"},
	"clash.exe":               {category: "vpn_proxy", label: "Clash / Mihomo"},
	"clash-verge.exe":         {category: "vpn_proxy", label: "Clash / Mihomo"},
	"mihomo.exe":              {category: "vpn_proxy", label: "Clash / Mihomo"},
	"flclash.exe":             {category: "vpn_proxy", label: "Clash / Mihomo"},
	"hiddify.exe":             {category: "vpn_proxy", label: "Hiddify"},
	"nekoray.exe":             {category: "vpn_proxy", label: "NekoRay / Throne"},
	"nekobox.exe":             {category: "vpn_proxy", label: "NekoRay / Throne"},
	"throne.exe":              {category: "vpn_proxy", label: "NekoRay / Throne"},
	"proxifier.exe":           {category: "vpn_proxy", label: "Proxifier"},
	"winws.exe":               {category: "dpi_tool", label: "WinDivert / DPI-фильтр"},
	"goodbyedpi.exe":          {category: "dpi_tool", label: "WinDivert / DPI-фильтр"},
	"zapret.exe":              {category: "dpi_tool", label: "WinDivert / DPI-фильтр"},
	"ashgate.exe":             {category: "ashgate", label: "Другой экземпляр Ashgate"},
	"vgtray.exe":              {category: "anticheat", label: "Riot Vanguard"},
	"vgc.exe":                 {category: "anticheat", label: "Riot Vanguard"},
	"easyanticheat.exe":       {category: "anticheat", label: "Easy Anti-Cheat"},
	"easyanticheat_eos.exe":   {category: "anticheat", label: "Easy Anti-Cheat"},
	"beservice.exe":           {category: "anticheat", label: "BattlEye"},
	"bedaisy.exe":             {category: "anticheat", label: "BattlEye"},
}

var antiCheatServices = []struct {
	name  string
	label string
}{
	{name: "vgk", label: "Riot Vanguard"},
	{name: "vgc", label: "Riot Vanguard"},
	{name: "EasyAntiCheat", label: "Easy Anti-Cheat"},
	{name: "EasyAntiCheat_EOS", label: "Easy Anti-Cheat"},
	{name: "BEService", label: "BattlEye"},
	{name: "BEDaisy", label: "BattlEye"},
}

var serviceRules = func() map[string]ruleMeta {
	m := make(map[string]ruleMeta, len(antiCheatServices))
	for _, s := range antiCheatServices {
		m[strings.ToLower(s.name)] = ruleMeta{category: "anticheat", label: s.label}
	}
	return m
}()

type processEntry struct {
	name string
	pid  uint32
}

type serviceEntry struct {
	name    string
	running bool
}

// Conflicts lists other programs that also use WinDivert or WFP and any
// extra ashgate.exe. The current process is not included.
func Conflicts() []string {
	procs := snapshotConflictProcesses()
	var out []string
	for _, p := range procs {
		cat, _, ok := classifyProcess(p.name)
		if !ok || cat == "anticheat" {
			continue
		}
		out = append(out, fmt.Sprintf("%s (PID %d)", p.name, p.pid))
	}
	return out
}

// DetectCompat checks running processes, installed/running kernel anti-cheat
// services, and HVCI (Memory Integrity) state without modifying system state.
func DetectCompat() CompatReport {
	procs := snapshotConflictProcesses()
	svcs := queryAntiCheatServices()
	hvci := readHVCIEnabled()
	return buildCompatReport(procs, svcs, hvci)
}

func classifyProcess(name string) (category, label string, ok bool) {
	meta, found := processRules[strings.ToLower(strings.TrimSpace(name))]
	if !found {
		return "", "", false
	}
	return meta.category, meta.label, true
}

func classifyService(name string) (category, label string, ok bool) {
	meta, found := serviceRules[strings.ToLower(strings.TrimSpace(name))]
	if !found {
		return "", "", false
	}
	return meta.category, meta.label, true
}

func buildCompatReport(procs []processEntry, svcs []serviceEntry, hvci *bool) CompatReport {
	report := CompatReport{
		Conflicts:   []ConflictItem{},
		AntiCheats:  []ConflictItem{},
		HVCIEnabled: hvci,
	}
	type dedupKey struct {
		category string
		label    string
	}
	seen := make(map[dedupKey]bool)

	add := func(item ConflictItem) {
		k := dedupKey{category: item.Category, label: item.Label}
		if seen[k] {
			return
		}
		seen[k] = true
		if item.Category == "anticheat" {
			report.AntiCheats = append(report.AntiCheats, item)
		} else {
			report.Conflicts = append(report.Conflicts, item)
		}
	}

	// Prefer running processes (which include PID) over services.
	for _, p := range procs {
		cat, label, ok := classifyProcess(p.name)
		if !ok {
			continue
		}
		add(ConflictItem{
			Name:     p.name,
			PID:      p.pid,
			Category: cat,
			Label:    label,
			Source:   "process",
		})
	}

	// Among services, prefer running services over stopped ones.
	for _, runningFirst := range []bool{true, false} {
		for _, s := range svcs {
			if s.running != runningFirst {
				continue
			}
			cat, label, ok := classifyService(s.name)
			if !ok {
				continue
			}
			add(ConflictItem{
				Name:     s.name,
				Category: cat,
				Label:    label,
				Source:   "service",
			})
		}
	}

	return report
}

func snapshotConflictProcesses() []processEntry {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil
	}
	self := map[uint32]struct{}{
		uint32(os.Getpid()):           {},
		windows.GetCurrentProcessId(): {},
	}
	var out []processEntry
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		_, mine := self[entry.ProcessID]
		if entry.ProcessID != 0 && !mine {
			if _, _, ok := classifyProcess(name); ok {
				out = append(out, processEntry{name: name, pid: entry.ProcessID})
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return out
}

// queryAntiCheatServices checks SCM read-only for known kernel anti-cheats.
func queryAntiCheatServices() []serviceEntry {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil
	}
	defer windows.CloseServiceHandle(scm)

	var found []serviceEntry
	for _, svc := range antiCheatServices {
		ptr, err := windows.UTF16PtrFromString(svc.name)
		if err != nil {
			continue
		}
		h, err := windows.OpenService(scm, ptr, windows.SERVICE_QUERY_STATUS)
		if err != nil {
			if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				found = append(found, serviceEntry{name: svc.name})
			}
			continue
		}
		var st windows.SERVICE_STATUS
		qerr := windows.QueryServiceStatus(h, &st)
		windows.CloseServiceHandle(h)
		if qerr != nil && !errors.Is(qerr, windows.ERROR_ACCESS_DENIED) {
			continue
		}
		found = append(found, serviceEntry{
			name:    svc.name,
			running: qerr == nil && st.CurrentState == windows.SERVICE_RUNNING,
		})
	}
	return found
}

// readHVCIEnabled performs a read-only registry lookup for Windows Memory Integrity (HVCI).
func readHVCIEnabled() *bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, hvciRegPath, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("Enabled")
	if err != nil {
		return nil
	}
	enabled := v == 1
	return &enabled
}
