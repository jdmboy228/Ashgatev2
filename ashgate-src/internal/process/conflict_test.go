//go:build windows

package process

import "testing"

func TestClassifyProcessAndService(t *testing.T) {
	procCases := []struct {
		exe      string
		wantOK   bool
		category string
		label    string
	}{
		{"v2rayN.exe", true, "vpn_proxy", "v2rayN"},
		{"V2RAYN.EXE", true, "vpn_proxy", "v2rayN"},
		{"sing-box.exe", true, "vpn_proxy", "sing-box"},
		{"AmneziaVPN.exe", true, "vpn_proxy", "AmneziaVPN"},
		{"AmneziaVPN-service.exe", true, "vpn_proxy", "AmneziaVPN"},
		{"AdGuard.exe", true, "vpn_proxy", "AdGuard"},
		{"AdGuardSvc.exe", true, "vpn_proxy", "AdGuard"},
		{"clash.exe", true, "vpn_proxy", "Clash / Mihomo"},
		{"clash-verge.exe", true, "vpn_proxy", "Clash / Mihomo"},
		{"mihomo.exe", true, "vpn_proxy", "Clash / Mihomo"},
		{"flclash.exe", true, "vpn_proxy", "Clash / Mihomo"},
		{"hiddify.exe", true, "vpn_proxy", "Hiddify"},
		{"nekoray.exe", true, "vpn_proxy", "NekoRay / Throne"},
		{"nekobox.exe", true, "vpn_proxy", "NekoRay / Throne"},
		{"throne.exe", true, "vpn_proxy", "NekoRay / Throne"},
		{"Proxifier.exe", true, "vpn_proxy", "Proxifier"},
		{"winws.exe", true, "dpi_tool", "WinDivert / DPI-фильтр"},
		{"goodbyedpi.exe", true, "dpi_tool", "WinDivert / DPI-фильтр"},
		{"zapret.exe", true, "dpi_tool", "WinDivert / DPI-фильтр"},
		{"ashgate.exe", true, "ashgate", "Другой экземпляр Ashgate"},
		{"vgtray.exe", true, "anticheat", "Riot Vanguard"},
		{"vgc.exe", true, "anticheat", "Riot Vanguard"},
		{"EasyAntiCheat.exe", true, "anticheat", "Easy Anti-Cheat"},
		{"EasyAntiCheat_EOS.exe", true, "anticheat", "Easy Anti-Cheat"},
		{"BEService.exe", true, "anticheat", "BattlEye"},
		{"BEDaisy.exe", true, "anticheat", "BattlEye"},
		{"notepad.exe", false, "", ""},
	}

	for _, tc := range procCases {
		cat, label, ok := classifyProcess(tc.exe)
		if ok != tc.wantOK || cat != tc.category || label != tc.label {
			t.Errorf("classifyProcess(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.exe, cat, label, ok, tc.category, tc.label, tc.wantOK)
		}
	}

	svcCases := []struct {
		svc      string
		wantOK   bool
		category string
		label    string
	}{
		{"vgk", true, "anticheat", "Riot Vanguard"},
		{"vgc", true, "anticheat", "Riot Vanguard"},
		{"EasyAntiCheat", true, "anticheat", "Easy Anti-Cheat"},
		{"easyanticheat_eos", true, "anticheat", "Easy Anti-Cheat"},
		{"BEService", true, "anticheat", "BattlEye"},
		{"BEDaisy", true, "anticheat", "BattlEye"},
		{"Spooler", false, "", ""},
	}

	for _, tc := range svcCases {
		cat, label, ok := classifyService(tc.svc)
		if ok != tc.wantOK || cat != tc.category || label != tc.label {
			t.Errorf("classifyService(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.svc, cat, label, ok, tc.category, tc.label, tc.wantOK)
		}
	}
}

func TestBuildCompatReportDeduplication(t *testing.T) {
	hvci := true
	procs := []processEntry{
		{name: "v2rayN.exe", pid: 101},
		{name: "AmneziaVPN.exe", pid: 201},
		{name: "AmneziaVPN-service.exe", pid: 202},
		{name: "AdGuard.exe", pid: 301},
		{name: "AdGuardSvc.exe", pid: 302},
		{name: "clash-verge.exe", pid: 401},
		{name: "mihomo.exe", pid: 402},
		{name: "sing-box.exe", pid: 501},
		{name: "Proxifier.exe", pid: 601},
		{name: "winws.exe", pid: 701},
		{name: "zapret.exe", pid: 702},
		{name: "ashgate.exe", pid: 801},
		{name: "ashgate.exe", pid: 802},
		{name: "vgtray.exe", pid: 901},
		{name: "vgc.exe", pid: 902},
		{name: "chrome.exe", pid: 999}, // ignored
	}
	svcs := []serviceEntry{
		{name: "vgk", running: true},                // deduped against vgtray.exe process
		{name: "vgc", running: false},               // deduped
		{name: "EasyAntiCheat", running: false},     // stopped
		{name: "EasyAntiCheat_EOS", running: true},  // running preferred over stopped
		{name: "BEService", running: false},
		{name: "BEDaisy", running: false},
		{name: "UnrelatedSvc", running: true},
	}

	report := buildCompatReport(procs, svcs, &hvci)

	if report.HVCIEnabled == nil || !*report.HVCIEnabled {
		t.Fatalf("HVCIEnabled = %v, want true", report.HVCIEnabled)
	}

	// Expected deduplicated conflicts: v2rayN, AmneziaVPN, AdGuard, Clash / Mihomo,
	// sing-box, Proxifier, WinDivert / DPI-фильтр, Другой экземпляр Ashgate (8 items).
	wantConflicts := []struct {
		label    string
		category string
		pid      uint32
	}{
		{"v2rayN", "vpn_proxy", 101},
		{"AmneziaVPN", "vpn_proxy", 201},
		{"AdGuard", "vpn_proxy", 301},
		{"Clash / Mihomo", "vpn_proxy", 401},
		{"sing-box", "vpn_proxy", 501},
		{"Proxifier", "vpn_proxy", 601},
		{"WinDivert / DPI-фильтр", "dpi_tool", 701},
		{"Другой экземпляр Ashgate", "ashgate", 801},
	}
	if len(report.Conflicts) != len(wantConflicts) {
		t.Fatalf("got %d conflicts (%+v), want %d", len(report.Conflicts), report.Conflicts, len(wantConflicts))
	}
	for i, w := range wantConflicts {
		got := report.Conflicts[i]
		if got.Label != w.label || got.Category != w.category || got.PID != w.pid || got.Source != "process" {
			t.Errorf("Conflicts[%d] = %+v, want label=%q category=%q pid=%d source=process",
				i, got, w.label, w.category, w.pid)
		}
	}

	// Expected deduplicated anti-cheats:
	// 1. Riot Vanguard (process vgtray.exe PID 901 beats vgk/vgc services)
	// 2. Easy Anti-Cheat (running service EasyAntiCheat_EOS beats stopped EasyAntiCheat)
	// 3. BattlEye (service BEService)
	if len(report.AntiCheats) != 3 {
		t.Fatalf("got %d antiCheats (%+v), want 3", len(report.AntiCheats), report.AntiCheats)
	}
	if report.AntiCheats[0].Label != "Riot Vanguard" || report.AntiCheats[0].Source != "process" || report.AntiCheats[0].PID != 901 {
		t.Errorf("AntiCheats[0] = %+v, want Riot Vanguard process PID 901", report.AntiCheats[0])
	}
	if report.AntiCheats[1].Label != "Easy Anti-Cheat" || report.AntiCheats[1].Source != "service" || report.AntiCheats[1].Name != "EasyAntiCheat_EOS" {
		t.Errorf("AntiCheats[1] = %+v, want Easy Anti-Cheat service EasyAntiCheat_EOS", report.AntiCheats[1])
	}
	if report.AntiCheats[2].Label != "BattlEye" || report.AntiCheats[2].Source != "service" || report.AntiCheats[2].Name != "BEService" {
		t.Errorf("AntiCheats[2] = %+v, want BattlEye service BEService", report.AntiCheats[2])
	}
}

func TestDetectCompatSmoke(t *testing.T) {
	report := DetectCompat()
	if report.Conflicts == nil || report.AntiCheats == nil {
		t.Fatalf("expected non-nil slices in CompatReport, got %+v", report)
	}
	_ = Conflicts()
}
