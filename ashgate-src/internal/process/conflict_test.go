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

func TestFilterConflictProcessesExcludesOwnAndChildTree(t *testing.T) {
	self := selfProcessInfo{pid: 1000, started: 100}
	procs := []processEntry{
		{name: "explorer.exe", pid: 500, ppid: 1, path: `c:\windows\explorer.exe`, started: 10},
		// Current Ashgate process.
		{name: "ashgate.exe", pid: 1000, ppid: 500, path: `c:\program files\ashgate\ashgate.exe`, started: 100},
		// Direct child process (e.g. killswitch-guard) with the same binary path.
		{name: "ashgate.exe", pid: 1001, ppid: 1000, path: `c:\program files\ashgate\ashgate.exe`, started: 105},
		// Direct child helper with a conflicting rule name (must still be excluded by PID tree).
		{name: "sing-box.exe", pid: 1002, ppid: 1000, path: `c:\program files\ashgate\helpers\sing-box.exe`, started: 106},
		// Multi-hop descendant (grandchild through a non-conflicting wrapper).
		{name: "wrapper.exe", pid: 1003, ppid: 1000, path: `c:\program files\ashgate\wrapper.exe`, started: 107},
		{name: "winws.exe", pid: 1004, ppid: 1003, path: `c:\program files\ashgate\winws.exe`, started: 108},
		// Independent second Ashgate instance (same exe path, unrelated parent): MUST be reported.
		{name: "ashgate.exe", pid: 2000, ppid: 500, path: `c:\program files\ashgate\ashgate.exe`, started: 95},
		// Unrelated third-party conflicting program: MUST be reported.
		{name: "v2rayN.exe", pid: 3000, ppid: 500, path: `d:\tools\v2rayn\v2rayn.exe`, started: 110},
		// Reused-PID case: ppid equals self.pid, but started BEFORE self -> NOT our child, MUST be reported.
		{name: "Proxifier.exe", pid: 4000, ppid: 1000, path: `d:\tools\proxifier\proxifier.exe`, started: 50},
		// Cyclic PPID entries: must terminate without looping and still report.
		{name: "zapret.exe", pid: 5001, ppid: 5002, started: 120},
		{name: "helper.exe", pid: 5002, ppid: 5001, started: 115},
	}

	detector := compatDetector{
		self:     func() selfProcessInfo { return self },
		procs:    func() []processEntry { return procs },
		services: func() []serviceEntry { return nil },
		hvci:     func() *bool { return nil },
	}

	report := detector.DetectCompat()
	want := []struct {
		name  string
		pid   uint32
		label string
	}{
		{"ashgate.exe", 2000, "Другой экземпляр Ashgate"},
		{"v2rayN.exe", 3000, "v2rayN"},
		{"Proxifier.exe", 4000, "Proxifier"},
		{"zapret.exe", 5001, "WinDivert / DPI-фильтр"},
	}
	if len(report.Conflicts) != len(want) {
		t.Fatalf("DetectCompat().Conflicts = %+v, want %d items", report.Conflicts, len(want))
	}
	for i, w := range want {
		got := report.Conflicts[i]
		if got.Name != w.name || got.PID != w.pid || got.Label != w.label {
			t.Errorf("Conflicts[%d] = %+v, want name=%q pid=%d label=%q", i, got, w.name, w.pid, w.label)
		}
	}

	gotList := detector.Conflicts()
	wantList := []string{
		"ashgate.exe (PID 2000)",
		"v2rayN.exe (PID 3000)",
		"Proxifier.exe (PID 4000)",
		"zapret.exe (PID 5001)",
	}
	if len(gotList) != len(wantList) {
		t.Fatalf("Conflicts() = %v, want %v", gotList, wantList)
	}
	for i := range wantList {
		if gotList[i] != wantList[i] {
			t.Errorf("Conflicts()[%d] = %q, want %q", i, gotList[i], wantList[i])
		}
	}
}

func TestCompatDetectorRescansWithoutCaching(t *testing.T) {
	self := selfProcessInfo{pid: 1000, started: 100}
	snapshots := [][]processEntry{
		{
			{name: "ashgate.exe", pid: 1000, ppid: 500, started: 100},
			{name: "ashgate.exe", pid: 1001, ppid: 1000, started: 105}, // own child (killswitch-guard)
			{name: "v2rayN.exe", pid: 3000, ppid: 500, started: 110},
		},
		{
			{name: "ashgate.exe", pid: 1000, ppid: 500, started: 100},
			{name: "ashgate.exe", pid: 1001, ppid: 1000, started: 105}, // only own child remains
		},
		{
			{name: "ashgate.exe", pid: 1000, ppid: 500, started: 100},
			{name: "ashgate.exe", pid: 1001, ppid: 1000, started: 105},
			{name: "ashgate.exe", pid: 2500, ppid: 500, started: 120}, // real second instance
		},
	}

	calls := 0
	detector := compatDetector{
		self: func() selfProcessInfo { return self },
		procs: func() []processEntry {
			idx := calls
			calls++
			return snapshots[idx]
		},
		services: func() []serviceEntry { return nil },
		hvci:     func() *bool { return nil },
	}

	r1 := detector.DetectCompat()
	if len(r1.Conflicts) != 1 || r1.Conflicts[0].Name != "v2rayN.exe" || r1.Conflicts[0].PID != 3000 {
		t.Fatalf("scan 1: got %+v, want single v2rayN.exe PID 3000", r1.Conflicts)
	}

	r2 := detector.DetectCompat()
	if len(r2.Conflicts) != 0 {
		t.Fatalf("scan 2: got %+v, want 0 conflicts when only Ashgate and its child run", r2.Conflicts)
	}

	r3 := detector.DetectCompat()
	if len(r3.Conflicts) != 1 || r3.Conflicts[0].Name != "ashgate.exe" || r3.Conflicts[0].PID != 2500 {
		t.Fatalf("scan 3: got %+v, want second ashgate.exe PID 2500", r3.Conflicts)
	}

	if calls != 3 {
		t.Fatalf("snapshot calls = %d, want 3", calls)
	}
}

func TestDetectCompatSmoke(t *testing.T) {
	report := DetectCompat()
	if report.Conflicts == nil || report.AntiCheats == nil {
		t.Fatalf("expected non-nil slices in CompatReport, got %+v", report)
	}
	_ = Conflicts()
}
