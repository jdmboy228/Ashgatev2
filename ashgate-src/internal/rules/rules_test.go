package rules

import (
	"fmt"
	"strings"
	"testing"

	"ashgate/internal/config"
)

// permutations returns every ordering of rules, so a test can prove that
// matching does not depend on the order of the slice passed to Compile.
func permutations(rules []config.Rule) [][]config.Rule {
	if len(rules) <= 1 {
		return [][]config.Rule{rules}
	}
	var out [][]config.Rule
	for i := range rules {
		rest := make([]config.Rule, 0, len(rules)-1)
		rest = append(rest, rules[:i]...)
		rest = append(rest, rules[i+1:]...)
		for _, p := range permutations(rest) {
			out = append(out, append([]config.Rule{rules[i]}, p...))
		}
	}
	return out
}

// decisionKey is every Decision field that must not depend on rule order.
// RuleIndex is deliberately left out: it points at the caller's slice.
func decisionKey(d Decision) string {
	return fmt.Sprintf("%s|%s|%s|%s|%v|%v", d.Action, d.Proxy, d.MatchKind, d.Parent, d.KillSwitch, d.TCPOnly)
}

func TestMatchShape(t *testing.T) {
	off := false
	on := true
	set := Compile([]config.Rule{
		{Enabled: &off, Process: "curl.exe", Action: "direct"},
		{Enabled: &on, Process: "curl.exe", Action: "proxy", Proxy: "second"},
		{Enabled: &on, Process: `C:/Program Files/Mozilla Firefox/firefox.exe`, Action: "direct"},
	})
	curl := Process{PID: 10, Name: "curl.exe", Path: `C:\Windows\System32\curl.exe`}
	if d := set.Match(curl); d.Action != "proxy" || d.Proxy != "second" {
		t.Fatalf("disabled first rule should be skipped, got %+v", d)
	}
	full := Process{PID: 11, Name: "firefox.exe", Path: `C:\Program Files\Mozilla Firefox\firefox.exe`}
	if d := set.Match(full); d.Action != "direct" || d.RuleIndex != 2 {
		t.Fatalf("full path: %+v", d)
	}
	other := Process{PID: 12, Name: "firefox.exe", Path: `D:\firefox.exe`}
	if d := set.Match(other); d.Action != "" {
		t.Fatalf("different path must not match a full-path rule, got %+v", d)
	}
	notCurl := Process{Name: "notcurl.exe", Path: `C:\notcurl.exe`}
	if d := set.Match(notCurl); d.Action != "" {
		t.Fatalf("prefix name matched: %+v", d)
	}
	upper := Process{Name: "CURL.EXE", Path: `\\?\C:\Windows\System32\CURL.EXE`}
	if d := set.Match(upper); d.Action != "proxy" || d.Proxy != "second" {
		t.Fatalf("case/prefix: %+v", d)
	}
	if d := set.Match(Process{Path: `C:\Windows\System32\curl.exe`}); d.Proxy != "second" {
		t.Fatalf("name from path: %+v", d)
	}
}

func TestBase(t *testing.T) {
	if got := Base(`\\?\C:\Windows\System32\curl.exe`); got != "curl.exe" {
		t.Fatal(got)
	}
	if IsPath("curl.exe") {
		t.Fatal("bare name detected as path")
	}
	if !IsPath(`C:\curl.exe`) || !IsPath("bin/curl.exe") {
		t.Fatal("path not detected")
	}
	if !IsSystemDNS("svchost.exe") || IsSystemDNS("curl.exe") {
		t.Fatal("svchost")
	}
}

func TestBareNameMatchesExe(t *testing.T) {
	s := Compile([]config.Rule{{Process: "Chrome", Action: "direct"}})
	if d := s.Match(Process{Name: "chrome.exe"}); d.Action != "direct" {
		t.Fatalf("bare name did not match: %+v", d)
	}
	if d := s.Match(Process{Name: "chrome2.exe"}); d.Action != "" {
		t.Fatalf("matched another program: %+v", d)
	}
}

func TestChildInheritsParentRule(t *testing.T) {
	off := false
	s := Compile([]config.Rule{
		{Process: "code.exe", Action: "proxy", Proxy: "v"},
		{Process: "git.exe", Action: "direct"},
		{Process: "steam.exe", Action: "proxy", Proxy: "v", Children: &off},
		{Process: "explorer.exe", Action: "proxy", Proxy: "v"},
	})
	code := Process{PID: 10, Name: "code.exe"}
	explorer := Process{PID: 2, Name: "explorer.exe"}
	node := Process{PID: 11, Name: "node.exe", Parents: []Process{{PID: 12, Name: "electron-helper.exe"}, code, explorer}}
	if d := s.Match(node); d.Action != "proxy" || d.Parent != "code.exe" {
		t.Fatalf("grandchild did not inherit: %+v", d)
	}
	git := Process{Name: "git.exe", Parents: []Process{code}}
	if d := s.Match(git); d.Action != "direct" || d.Parent != "" {
		t.Fatalf("own rule must win: %+v", d)
	}
	game := Process{Name: "game.exe", Parents: []Process{{Name: "steam.exe"}}}
	if d := s.Match(game); d.Action != "" {
		t.Fatalf("children switched off: %+v", d)
	}
	desktop := Process{Name: "notepad.exe", Parents: []Process{explorer}}
	if d := s.Match(desktop); d.Action != "" {
		t.Fatalf("rule spread through explorer: %+v", d)
	}
}

func TestWildcardMask(t *testing.T) {
	s := Compile([]config.Rule{{Process: `*\Discord\app-*\Discord.exe`, Action: "direct"}})
	if d := s.Match(Process{Name: "Discord.exe", Path: `C:\Users\u\AppData\Local\Discord\app-1.0.9187\Discord.exe`}); d.Action != "direct" {
		t.Fatalf("mask did not match: %+v", d)
	}
	if d := s.Match(Process{Name: "Discord.exe", Path: `C:\Other\Discord.exe`}); d.Action != "" {
		t.Fatalf("mask matched another folder: %+v", d)
	}
	for _, c := range []struct {
		p, s string
		ok   bool
	}{{"a*b", "ab", true}, {"a*b", "axxb", true}, {"a*b", "axxbc", false}, {"*", "", true}, {"a?c", "abc", true}, {"*\\x.exe", "c:\\x.exe", true}} {
		if Glob(c.p, c.s) != c.ok {
			t.Fatalf("Glob(%q, %q) != %v", c.p, c.s, c.ok)
		}
	}
}

func TestGroupAndKillSwitchSettings(t *testing.T) {
	off, on := false, true
	cfg := &config.Config{
		KillSwitch: true,
		Groups:     []config.Group{{Name: "Мессенджеры", Enabled: &on, Action: "proxy", Proxy: "v"}, {Name: "Off", Enabled: &off, Action: "direct"}},
		Rules: []config.Rule{
			{Process: "telegram.exe", Action: "direct", Group: "Мессенджеры", TCPOnly: true},
			{Process: "steam.exe", Action: "proxy", Proxy: "v", Group: "Off"},
			{Process: "curl.exe", Action: "proxy", Proxy: "v", KillSwitch: &off},
		},
	}
	s := Compile(cfg.EffectiveRules())
	if d := s.Match(Process{Name: "telegram.exe"}); d.Action != "proxy" || d.Proxy != "v" || !d.KillSwitch || !d.TCPOnly {
		t.Fatalf("group route or settings lost: %+v", d)
	}
	if d := s.Match(Process{Name: "steam.exe"}); d.Action != "" {
		t.Fatalf("disabled group still matched: %+v", d)
	}
	if d := s.Match(Process{Name: "curl.exe"}); d.KillSwitch {
		t.Fatalf("rule override ignored: %+v", d)
	}
}

func TestMaskSkipsServiceHost(t *testing.T) {
	s := Compile([]config.Rule{
		{Process: "svc*", Action: "proxy", Proxy: "v"},
		{Process: "svchost.exe", Action: "proxy", Proxy: "v"},
	})
	if d := s.Match(Process{Name: "svchost.exe", Path: `C:\Windows\System32\svchost.exe`}); d.Action != "" {
		t.Fatalf("rule caught svchost: %+v", d)
	}
}

func TestGlobUTF8QuestionMark(t *testing.T) {
	if !Glob("п?ивет", "привет") {
		t.Fatal("? did not match 2-byte UTF-8 rune")
	}
	if Glob("п?вет", "привет") {
		t.Fatal("? matched two runes")
	}
}

func TestShellOrSystemDoesNotInheritParentRule(t *testing.T) {
	s := Compile([]config.Rule{{Process: "code.exe", Action: "proxy", Proxy: "v"}})
	p := Process{Name: "explorer.exe", Parents: []Process{{Name: "code.exe"}}}
	if d := s.Match(p); d.Action != "" {
		t.Fatalf("shell process inherited parent rule: %+v", d)
	}
}

func TestVersionMask(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{`C:\Users\u\AppData\Local\Discord\app-1.0.9187\Discord.exe`, `C:\Users\u\AppData\Local\Discord\app-*\Discord.exe`, true},
		{`D:/Games/Slack/app-4.36.140/slack.exe`, `D:/Games/Slack/app-*/slack.exe`, true},
		{`C:\Program Files\App\app-1.0\bin\app.exe`, `C:\Program Files\App\app-*\bin\app.exe`, true},
		{`C:\Apps\Thing\app-1.0\app-2.0\thing.exe`, `C:\Apps\Thing\app-*\app-*\thing.exe`, true},
		{`C:\Program Files\App\App.exe`, "", false},
		{`C:\Apps\appdata-1\App.exe`, "", false},
		{`*\Discord\app-*\Discord.exe`, "", false},
		{`discord`, "", false},
		{`C:\Apps\app-\App.exe`, "", false},
	}
	for _, c := range cases {
		got, ok := VersionMask(c.in)
		if got != c.want || ok != c.ok {
			t.Fatalf("VersionMask(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestCompanionByFolder(t *testing.T) {
	s := Compile([]config.Rule{{Process: `C:\LDPlayer\LDPlayer9\dnplayer.exe`, Action: "proxy", Proxy: "v"}})
	// A service started the network process: no ancestor in the app's tree.
	head := Process{Name: "Ld9BoxHeadless.exe", Path: `C:\LDPlayer\LDPlayer9\Ld9BoxHeadless.exe`}
	if d := s.Match(head); d.Action != "proxy" || d.Parent != "dnplayer.exe" {
		t.Fatalf("companion in the install folder: %+v", d)
	}
	sub := Process{Name: "engine.exe", Path: `C:\LDPlayer\LDPlayer9\bin\engine.exe`}
	if d := s.Match(sub); d.Action != "proxy" {
		t.Fatalf("companion in a subfolder: %+v", d)
	}
	if d := s.Match(Process{Name: "other.exe", Path: `C:\LDPlayer\LDPlayer9x\other.exe`}); d.Action != "" {
		t.Fatalf("prefix of a folder name matched: %+v", d)
	}
	if d := s.Match(Process{Name: "other.exe", Path: `C:\Other\other.exe`}); d.Action != "" {
		t.Fatalf("unrelated folder matched: %+v", d)
	}
}

func TestCompanionRespectsChildrenSwitch(t *testing.T) {
	off := false
	s := Compile([]config.Rule{{Process: `C:\LDPlayer\LDPlayer9\dnplayer.exe`, Action: "proxy", Proxy: "v", Children: &off}})
	if d := s.Match(Process{Name: "Ld9BoxHeadless.exe", Path: `C:\LDPlayer\LDPlayer9\Ld9BoxHeadless.exe`}); d.Action != "" {
		t.Fatalf("children off still covered a companion: %+v", d)
	}
}

func TestCompanionMatch(t *testing.T) {
	s := Compile([]config.Rule{{
		Process:    `C:\LDPlayer\LDPlayer9\dnplayer.exe`,
		Companions: []string{"Ld9BoxHeadless.exe", `D:\Other\helper.exe`, `C:\LDPlayer\LDPlayer9\*.vmm`},
		Action:     "proxy", Proxy: "v",
	}})
	// The rule's own process matches exactly.
	if d := s.Match(Process{Name: "dnplayer.exe", Path: `C:\LDPlayer\LDPlayer9\dnplayer.exe`}); d.Action != "proxy" || d.MatchKind != MatchExact || d.Parent != "" {
		t.Fatalf("exact: %+v", d)
	}
	// A bare companion name matches anywhere on disk.
	if d := s.Match(Process{Name: "Ld9BoxHeadless.exe", Path: `D:\Somewhere\Ld9BoxHeadless.exe`}); d.Action != "proxy" || d.MatchKind != MatchCompanion || d.Parent != "" {
		t.Fatalf("companion by name: %+v", d)
	}
	// A companion path matches only that path.
	if d := s.Match(Process{Name: "helper.exe", Path: `D:\Other\helper.exe`}); d.MatchKind != MatchCompanion {
		t.Fatalf("companion by path: %+v", d)
	}
	if d := s.Match(Process{Name: "helper.exe", Path: `D:\Other2\helper.exe`}); d.Action != "" {
		t.Fatalf("companion path too wide: %+v", d)
	}
	// A companion mask matches by glob.
	if d := s.Match(Process{Name: "engine.vmm", Path: `C:\LDPlayer\LDPlayer9\engine.vmm`}); d.MatchKind != MatchCompanion {
		t.Fatalf("companion mask: %+v", d)
	}
	if d := s.Match(Process{Name: "chrome.exe", Path: `C:\Chrome\chrome.exe`}); d.Action != "" {
		t.Fatalf("companions caught another program: %+v", d)
	}
}

func TestChildOfCompanionInherits(t *testing.T) {
	s := Compile([]config.Rule{{
		Process:    `C:\VM\Main\main.exe`,
		Companions: []string{"vmhelper.exe"},
		Action:     "proxy", Proxy: "v",
	}})
	child := Process{Name: "worker.exe", Parents: []Process{{Name: "vmhelper.exe", Path: `D:\Elsewhere\vmhelper.exe`}}}
	if d := s.Match(child); d.Action != "proxy" || d.MatchKind != MatchChild || d.Parent != "vmhelper.exe" {
		t.Fatalf("child of a companion: %+v", d)
	}
	// A companion's children do not inherit when the rule leaves children off.
	off := false
	s = Compile([]config.Rule{{
		Process:    `C:\VM\Main\main.exe`,
		Companions: []string{"vmhelper.exe"},
		Action:     "proxy", Proxy: "v", Children: &off,
	}})
	if d := s.Match(child); d.Action != "" {
		t.Fatalf("children off still inherited: %+v", d)
	}
}

func TestCompanionFolder(t *testing.T) {
	s := Compile([]config.Rule{{
		Process:    `C:\VM\Main\main.exe`,
		Companions: []string{`C:\VM\Service\svc.exe`},
		Action:     "proxy", Proxy: "v",
	}})
	// A process in a companion's install folder is a companion by folder,
	// even when the service started it outside the app's process tree.
	if d := s.Match(Process{Name: "worker.exe", Path: `C:\VM\Service\worker.exe`}); d.Action != "proxy" || d.MatchKind != MatchFolder || d.Parent != "main.exe" {
		t.Fatalf("companion folder: %+v", d)
	}
	if d := s.Match(Process{Name: "worker.exe", Path: `C:\VM\Service\bin\worker.exe`}); d.Action != "proxy" {
		t.Fatalf("companion subfolder: %+v", d)
	}
	if d := s.Match(Process{Name: "other.exe", Path: `C:\VM\Other\other.exe`}); d.Action != "" {
		t.Fatalf("unrelated folder matched: %+v", d)
	}
	// svchost is never caught, even inside a companion folder.
	if d := s.Match(Process{Name: "svchost.exe", Path: `C:\VM\Service\svchost.exe`}); d.Action != "" {
		t.Fatalf("svchost caught by a companion folder: %+v", d)
	}
}

func TestMatchKindFolderAndChild(t *testing.T) {
	s := Compile([]config.Rule{{Process: `C:\Games\Launcher\launcher.exe`, Action: "proxy", Proxy: "v"}})
	if d := s.Match(Process{Name: "engine.exe", Path: `C:\Games\Launcher\engine.exe`}); d.MatchKind != MatchFolder {
		t.Fatalf("folder kind: %+v", d)
	}
	if d := s.Match(Process{Name: "game.exe", Parents: []Process{{Name: "launcher.exe", Path: `C:\Games\Launcher\launcher.exe`}}}); d.MatchKind != MatchChild {
		t.Fatalf("child kind: %+v", d)
	}
}

func TestPathTokens(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		// "Program", "Files", "exe", "box", "headless" are stop words; "9" is
		// numeric and "ld" is too short.
		{`C:\Program Files\ldplayer9box\Ld9BoxHeadless.exe`, []string{"ldplayer"}},
		{`C:\LDPlayer\ldmutiplayer\dnmultiplayerex.exe`, []string{"dnmultiplayerex", "ldmutiplayer", "ldplayer"}},
		// Letter/digit and camelCase boundaries, with the path's own words.
		{`C:\Apps\Foo9BarBaz.exe`, []string{"bar", "baz", "foo"}},
		// Lower-case is applied before duplicates are dropped.
		{`C:\Work\work\WORK.exe`, []string{"work"}},
		{`C:\Program Files\App\bin\12345.exe`, nil},
		{`C:\Tools\_my-tool.helper_.exe`, []string{"tool", "tools"}},
		{`  "C:/Some/Folder/MyTool.exe"  `, []string{"folder", "some", "tool"}},
		// The Windows user profile name right after \Users\ is stripped so
		// unrelated apps installed under AppData never share the username token.
		{`C:\Users\tanki\AppData\Local\Discord\app-1.0.9163\Discord.exe`, []string{"discord"}},
		{`C:\Users\tanki\AppData\Local\Microsoft\OneDrive\OneDrive.exe`, []string{"drive", "microsoft", "one"}},
		{`D:/Users/John.Doe_99/AppData/Roaming/Opera Software/Opera GX Stable/opera.exe`, []string{"opera"}},
		{`C:\Users\tanki`, nil},
	}
	for _, c := range cases {
		got := PathTokens(c.in)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Fatalf("PathTokens(%q) = %v; want %v", c.in, got, c.want)
		}
	}
	// Unrelated user-profile apps (Discord vs OneDrive) must share no tokens.
	disc := PathTokens(`C:\Users\tanki\AppData\Local\Discord\app-1.0\Discord.exe`)
	od := PathTokens(`C:\Users\tanki\AppData\Local\Microsoft\OneDrive\OneDrive.exe`)
	for _, x := range disc {
		for _, y := range od {
			if x == y {
				t.Fatalf("user-profile apps unexpectedly shared token %q (%v vs %v)", x, disc, od)
			}
		}
	}
	// The two LDPlayer programs share the "ldplayer" token although their
	// names, folders and process trees differ.
	a := PathTokens(`C:\LDPlayer\ldmutiplayer\dnmultiplayerex.exe`)
	b := PathTokens(`C:\Program Files\ldplayer9box\Ld9BoxHeadless.exe`)
	shared := false
	for _, x := range a {
		for _, y := range b {
			if x == y && x == "ldplayer" {
				shared = true
			}
		}
	}
	if !shared {
		t.Fatalf("no shared token: %v vs %v", a, b)
	}
}

func TestCompanionSharedRoots(t *testing.T) {
	// A rule naming an exe straight in Program Files names no folder of its own.
	s := Compile([]config.Rule{{Process: `C:\Program Files\tool.exe`, Action: "proxy", Proxy: "v"}})
	if d := s.Match(Process{Name: "neighbour.exe", Path: `C:\Program Files\neighbour.exe`}); d.Action != "" {
		t.Fatalf("shared root covered a neighbour: %+v", d)
	}
	// Nor does a portable exe in Downloads or on the Desktop.
	for _, dir := range []string{`C:\Users\me\Downloads`, `C:\Users\me\Desktop`, `C:\Users\me\Documents`} {
		s := Compile([]config.Rule{{Process: dir + `\portable.exe`, Action: "proxy", Proxy: "v"}})
		if d := s.Match(Process{Name: "other.exe", Path: dir + `\other.exe`}); d.Action != "" {
			t.Fatalf("%s covered a neighbour: %+v", dir, d)
		}
	}
}

func TestCompanionSkipsSystem(t *testing.T) {
	s := Compile([]config.Rule{{Process: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Action: "proxy", Proxy: "v"}})
	// services.exe is not matched itself, and the folder rule must not catch it.
	if d := s.Match(Process{Name: "services.exe", Path: `C:\Windows\System32\services.exe`}); d.Action != "" {
		t.Fatalf("system process caught by folder: %+v", d)
	}
	// A sibling in the same System32 subfolder is a real companion.
	if d := s.Match(Process{Name: "helper.exe", Path: `C:\Windows\System32\WindowsPowerShell\v1.0\helper.exe`}); d.Action != "proxy" {
		t.Fatalf("folder companion in System32 subfolder: %+v", d)
	}
}

func TestAncestorWinsOverFolder(t *testing.T) {
	s := Compile([]config.Rule{
		{Process: `C:\Games\Launcher\launcher.exe`, Action: "proxy", Proxy: "ancestor"},
		{Process: `C:\Games\Launcher\other.exe`, Action: "direct"},
	})
	// other.exe's rule names the same folder; the process is started by
	// launcher.exe, so the ancestor's rule decides first.
	game := Process{Name: "game.exe", Path: `C:\Games\Launcher\game.exe`, Parents: []Process{{Name: "launcher.exe", Path: `C:\Games\Launcher\launcher.exe`}}}
	if d := s.Match(game); d.Action != "proxy" || d.Proxy != "ancestor" || d.Parent != "launcher.exe" {
		t.Fatalf("ancestor did not win: %+v", d)
	}
}

func TestCompanionDirOfMask(t *testing.T) {
	// A mask names the folder before its first wildcard: …\Discord.
	s := Compile([]config.Rule{{Process: `C:\Users\u\AppData\Local\Discord\app-*\Discord.exe`, Action: "proxy", Proxy: "v"}})
	helper := Process{Name: "DiscordHelper.exe", Path: `C:\Users\u\AppData\Local\Discord\DiscordHelper.exe`}
	if d := s.Match(helper); d.Action != "proxy" {
		t.Fatalf("mask folder companion: %+v", d)
	}
	if d := s.Match(Process{Name: "x.exe", Path: `C:\Users\u\AppData\Local\Other\x.exe`}); d.Action != "" {
		t.Fatalf("mask folder too wide: %+v", d)
	}
}

func TestCompanionDirSharedAndNonCDrives(t *testing.T) {
	// Shared roots on any drive, per-user shared folders, OneDrive folders,
	// and UNC share roots must not produce a companion folder.
	reject := []string{
		`D:\Program Files\Common Files\tool.exe`,
		`D:\Windows\System32\tool.exe`,
		`C:\Users\alice\AppData\Local\Programs\launcher.exe`,
		`C:\Users\alice\AppData\Local\Temp\setup.exe`,
		`C:\Users\alice\AppData\Local\Microsoft\tool.exe`,
		`C:\Users\alice\AppData\Local\Packages\tool.exe`,
		`C:\Users\alice\AppData\Roaming\Microsoft\tool.exe`,
		`C:\Users\alice\OneDrive\Desktop\portable.exe`,
		`C:\Users\alice\OneDrive\Downloads\portable.exe`,
		`C:\Users\Public\tool.exe`,
		`\\fileserver\share\tool.exe`,
		`D:\Games\tool.exe`,
	}
	for _, p := range reject {
		if dir := CompanionDir(p); dir != "" {
			t.Errorf("CompanionDir(%q) = %q, want empty", p, dir)
		}
	}
	// Application-specific folders under those roots are accepted.
	accept := []struct{ in, want string }{
		{`C:\Users\alice\AppData\Local\Programs\MyApp\app.exe`, `c:\users\alice\appdata\local\programs\myapp`},
		{`D:\Games\MyGame\bin\game.exe`, `d:\games\mygame\bin`},
		{`\\fileserver\share\MyApp\app.exe`, `\\fileserver\share\myapp`},
	}
	for _, tc := range accept {
		if got := CompanionDir(tc.in); got != tc.want {
			t.Errorf("CompanionDir(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// Case-insensitive folder matching.
	s := Compile([]config.Rule{{Process: `d:\games\launcher\launcher.exe`, Action: "proxy", Proxy: "v"}})
	if d := s.Match(Process{Name: "HELPER.EXE", Path: `D:\GAMES\LAUNCHER\Bin\HELPER.EXE`}); d.Action != "proxy" || d.MatchKind != MatchFolder {
		t.Fatalf("case-insensitive folder match: %+v", d)
	}
}

func TestMatchAutoConstant(t *testing.T) {
	if MatchAuto != "auto" {
		t.Fatalf("MatchAuto = %q", MatchAuto)
	}
}

func TestExcludeCompanions(t *testing.T) {
	s := Compile([]config.Rule{{
		Process: `C:\Games\Launcher\launcher.exe`,
		Action:  "proxy", Proxy: "v",
		ExcludeCompanions: []string{"crashpad.exe", `C:\Games\Launcher\updater.exe`, `C:\Games\Launcher\tools\*.tmp`},
	}})
	// IsExcluded matches by name, path, and glob mask.
	excluded := []Process{
		{Name: "crashpad.exe", Path: `C:\Games\Launcher\crashpad.exe`},
		{Name: "updater.exe", Path: `C:\Games\Launcher\updater.exe`},
		{Name: "cache.tmp", Path: `C:\Games\Launcher\tools\cache.tmp`},
	}
	for _, p := range excluded {
		if !s.IsExcluded(0, p) {
			t.Errorf("IsExcluded(%+v) = false", p)
		}
	}
	if s.IsExcluded(0, Process{Name: "helper.exe", Path: `C:\Games\Launcher\helper.exe`}) {
		t.Fatal("a normal companion is excluded")
	}
	if s.IsExcluded(7, Process{Name: "crashpad.exe"}) {
		t.Fatal("unknown rule index excludes")
	}
	// Folder matching skips an excluded process but still covers others.
	if d := s.Match(Process{Name: "crashpad.exe", Path: `C:\Games\Launcher\crashpad.exe`}); d.Action != "" {
		t.Fatalf("excluded process matched by folder: %+v", d)
	}
	if d := s.Match(Process{Name: "updater.exe", Path: `C:\Games\Launcher\updater.exe`}); d.Action != "" {
		t.Fatalf("excluded path matched by folder: %+v", d)
	}
	if d := s.Match(Process{Name: "helper.exe", Path: `C:\Games\Launcher\helper.exe`}); d.Action != "proxy" || d.MatchKind != MatchFolder {
		t.Fatalf("normal folder companion: %+v", d)
	}
	// An explicit companion match is not affected by an exclude.
	s = Compile([]config.Rule{{
		Process:           `C:\Games\Launcher\launcher.exe`,
		Companions:        []string{"crashpad.exe"},
		ExcludeCompanions: []string{"crashpad.exe"},
		Action:            "proxy", Proxy: "v",
	}})
	if d := s.Match(Process{Name: "crashpad.exe", Path: `D:\Elsewhere\crashpad.exe`}); d.Action != "proxy" || d.MatchKind != MatchCompanion {
		t.Fatalf("exclude suppressed an explicit companion: %+v", d)
	}
}

func TestIsCommonVendor(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"NVIDIA Corporation", true},
		{"Advanced Micro Devices, Inc.", true},
		{"Electronic Arts", true},
		{"Riot Games, Inc.", true},
		{"Epic Games", true},
		{"Meta Platforms", true},
		{"AMD", true},
		{"Microsoft", true},
		{"Valve Corporation", true},
		{"  JetBrains s.r.o.  ", true},
		// Whole tokens only: no substring of a name matches a vendor.
		{"Samd LLC", false},
		{"Intelligent Systems", false},
		{"Amdocs", false},
		{"Advanced Devices Micro", false},
		{"", false},
		{"Acme Studio", false},
	}
	for _, c := range cases {
		if got := IsCommonVendor(c.in); got != c.want {
			t.Errorf("IsCommonVendor(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestIsSystemPath(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{`C:\Windows\System32\svchost.exe`, true},
		{`D:\WINDOWS\foo.exe`, true},
		{`C:\Windows`, true},
		{`C:\Windows\`, true},
		{`\\?\C:\Windows\System32\x.exe`, true},
		{`C:/Windows/System32/x.exe`, true},
		{`C:\WindowsApps\app.exe`, false},
		{`C:\Program Files\Windows\app.exe`, false},
		{`C:\Program Files\WindowsApps\app.exe`, false},
		{`C:\Users\me\windows\app.exe`, false},
		{`C:\Windows10\app.exe`, false},
		{`\\server\share\Windows\app.exe`, false},
		{``, false},
	}
	for _, c := range cases {
		if got := IsSystemPath(c.in); got != c.want {
			t.Errorf("IsSystemPath(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestIsServiceOrCOMAncestor(t *testing.T) {
	yes := []Process{
		{Name: "app.exe", Parents: []Process{{Name: "services.exe"}}},
		{Name: "app.exe", Parents: []Process{{Name: "svchost.exe"}}},
		{Name: "app.exe", Parents: []Process{{Name: "helper.exe"}, {Name: "dllhost.exe"}}},
		{Name: "app.exe", Parents: []Process{{Name: "taskeng.exe"}}},
		{Name: "app.exe", Parents: []Process{{Name: "taskhostw.exe"}}},
		{Name: "app.exe", Parents: []Process{{Name: "wmiprvse.exe"}}},
		// A parent known only by its path.
		{Name: "app.exe", Parents: []Process{{Path: `C:\Windows\System32\svchost.exe`}}},
	}
	for _, p := range yes {
		if !IsServiceOrCOMAncestor(p) {
			t.Errorf("IsServiceOrCOMAncestor(%+v) = false", p)
		}
	}
	no := []Process{
		{Name: "app.exe"},
		{Name: "app.exe", Parents: []Process{{Name: "explorer.exe"}}},
		{Name: "app.exe", Parents: []Process{{Name: "launcher.exe"}, {Name: "chrome.exe"}}},
	}
	for _, p := range no {
		if IsServiceOrCOMAncestor(p) {
			t.Errorf("IsServiceOrCOMAncestor(%+v) = true", p)
		}
	}
}

// hasToken reports that tokens contains want.
func hasToken(tokens []string, want string) bool {
	for _, t := range tokens {
		if t == want {
			return true
		}
	}
	return false
}

// Program Files (x86) used to leave an "86)" token that tied unrelated
// programs together; "Application" is no product word either.
func TestPathTokensProgramFilesPunctuation(t *testing.T) {
	const path = `C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`
	got := PathTokens(path)
	for _, bad := range []string{"86)", "application", "x86", "program", "files"} {
		if hasToken(got, bad) {
			t.Fatalf("PathTokens(%q) = %v, should not contain %q", path, got, bad)
		}
	}
	if !hasToken(got, "chrome") {
		t.Fatalf("PathTokens(%q) = %v, want chrome", path, got)
	}
	if p := ProductTokens(path); strings.Join(p, ",") != "chrome" {
		t.Fatalf("ProductTokens(%q) = %v, want [chrome] (no google)", path, p)
	}
}

// The per-user Programs folder is shared: it must not tie two unrelated
// programs together.
func TestPathTokensUserProgramsFolder(t *testing.T) {
	for _, path := range []string{
		`C:\Users\me\AppData\Local\Programs\T3Code\t3code.exe`,
		`C:\Users\me\AppData\Local\Programs\YandexMusic\YandexMusic.exe`,
	} {
		if got := PathTokens(path); hasToken(got, "programs") {
			t.Fatalf("PathTokens(%q) = %v, should not contain programs", path, got)
		}
	}
	browser := ProductTokens(`C:\Users\me\AppData\Local\Programs\YandexBrowser\YandexBrowser.exe`)
	music := ProductTokens(`C:\Users\me\AppData\Local\Programs\YandexMusic\YandexMusic.exe`)
	for _, got := range [][]string{browser, music} {
		if hasToken(got, "yandex") {
			t.Fatalf("ProductTokens = %v, vendor token yandex must be filtered", got)
		}
	}
	for _, b := range browser {
		if hasToken(music, b) {
			t.Fatalf("YandexBrowser and YandexMusic share product token %q (%v vs %v)", b, browser, music)
		}
	}
}

// Installer package folders carry a GUID whose pieces used to become tokens.
func TestPathTokensStripsGUID(t *testing.T) {
	const path = `C:\ProgramData\Package Cache\{02bd05cf-6a5f-4c2e-9a2b-1d3c4e5f6a7b}v10.1.26100.9457\setup.exe`
	got := PathTokens(path)
	if strings.Join(got, ",") != "package" {
		t.Fatalf("PathTokens(%q) = %v, want [package]", path, got)
	}
	for _, tok := range got {
		if strings.ContainsAny(tok, "{}") || tok == "02bd05cf" || strings.Contains(tok, "v10") {
			t.Fatalf("GUID pieces leaked into tokens: %v", got)
		}
	}
}

// A Store package-family folder ends with a publisher hash; it says nothing
// about the product and must not become a token.
func TestPathTokensStripsStoreFamilyTail(t *testing.T) {
	const path = `C:\Program Files\WindowsApps\Microsoft.WidgetsPlatformRuntime_1.6.19.0_x64__8wekyb3d8bbwe\WidgetService.exe`
	got := PathTokens(path)
	for _, bad := range []string{"wekyb", "bbwe", "windowsapps", "x64"} {
		if hasToken(got, bad) {
			t.Fatalf("PathTokens(%q) = %v, should not contain %q", path, got, bad)
		}
	}
	for _, want := range []string{"microsoft", "widget", "widgets", "platform"} {
		if !hasToken(got, want) {
			t.Fatalf("PathTokens(%q) = %v, want %q", path, got, want)
		}
	}
}

// Windows folder names and LocalLow are not product words.
func TestPathTokensSystemFolders(t *testing.T) {
	for _, path := range []string{
		`C:\Windows\SysWOW64\wow64.dll`,
		`C:\Windows\System32\svchost.exe`,
		`C:\Users\me\AppData\LocalLow\Acme\acme.ini`,
	} {
		got := PathTokens(path)
		for _, bad := range []string{"system", "low"} {
			if hasToken(got, bad) {
				t.Fatalf("PathTokens(%q) = %v, should not contain %q", path, got, bad)
			}
		}
	}
}

func TestCommandLineMatchesBoundaries(t *testing.T) {
	if !CommandLineMatches(`"C:\Apps\Farm\app.exe" --config x`, []string{`c:\apps\farm`}, nil) {
		t.Fatal("a complete folder on the command line should match")
	}
	if !CommandLineMatches(`C:/Apps/Farm/app.exe`, []string{`c:\apps\farm`}, nil) {
		t.Fatal("forward slashes should be normalized")
	}
	if CommandLineMatches(`C:\Apps\Farm2\data\x`, []string{`c:\apps\farm`}, nil) {
		t.Fatal("Farm must not match Farm2")
	}
	if CommandLineMatches(`C:\Other\worker.exe C:\Apps\Farm2\data`, []string{`c:\apps\farm`}, []string{`farm.exe`}) {
		t.Fatal("neither the folder nor the exe may match a longer name")
	}
	if !CommandLineMatches(`code.exe --new-window`, nil, []string{"code.exe"}) {
		t.Fatal("a bare exe on the command line should match")
	}
	if CommandLineMatches(`C:\Other\vscode.exe --x`, nil, []string{"code.exe"}) {
		t.Fatal("code.exe must not match inside vscode.exe")
	}
	if !CommandLineMatches(`"C:\Other\code.exe"`, nil, []string{"code.exe"}) {
		t.Fatal("a quoted path should end the exe name")
	}
	if CommandLineMatches("", nil, []string{"code.exe"}) {
		t.Fatal("an empty command line matches nothing")
	}
}

func TestNonVendorTokens(t *testing.T) {
	got := NonVendorTokens(`C:\Program Files\NVIDIA Corporation\NVIDIA Overlay\overlay.exe`, "NVIDIA Corporation")
	if strings.Join(got, ",") != "overlay" {
		t.Fatalf("NonVendorTokens = %v, want [overlay]", got)
	}
	all := NonVendorTokens(`C:\Apps\Acme\Tool\tool.exe`, "")
	if strings.Join(all, ",") != "acme,tool" {
		t.Fatalf("NonVendorTokens without signer = %v", all)
	}
	if got := NonVendorTokens(`C:\Apps\Acme\Tool\tool.exe`, "Acme Tool"); len(got) != 0 {
		t.Fatalf("all tokens are vendor tokens: %v", got)
	}
}

// The hierarchy is decided by how specifically a rule names the process, not
// by its position: exact path, version mask, broad path mask, exact exe name,
// name mask, companion, then install folder. Every stage is tried in every
// rule order.
func TestSpecificityHierarchy(t *testing.T) {
	const path = `C:\Users\u\AppData\Local\Discord\app-1.0.9187\Discord.exe`
	p := Process{Name: "Discord.exe", Path: path}
	nameMask := config.Rule{Process: "Discord*.exe", Action: "block"}
	exactName := config.Rule{Process: "Discord.exe", Action: "direct"}
	broad := config.Rule{Process: `*\Discord\app-*\Discord.exe`, Action: "proxy", Proxy: "broad"}
	version := config.Rule{Process: `C:\Users\u\AppData\Local\Discord\app-*\Discord.exe`, Action: "proxy", Proxy: "ver"}
	exactPath := config.Rule{Process: path, Action: "direct"}
	companion := config.Rule{Process: `C:\Other\other.exe`, Action: "proxy", Proxy: "comp", Companions: []string{"Discord.exe"}}

	stages := []struct {
		name string
		all  []config.Rule
		want string
	}{
		{"exact path", []config.Rule{nameMask, exactName, broad, version, exactPath, companion}, "direct||exact||false|false"},
		{"version mask", []config.Rule{nameMask, exactName, broad, version, companion}, "proxy|ver|exact||false|false"},
		{"broad path mask", []config.Rule{nameMask, exactName, broad, companion}, "proxy|broad|exact||false|false"},
		{"exact exe name", []config.Rule{nameMask, exactName, companion}, "direct||exact||false|false"},
		{"name mask", []config.Rule{nameMask, companion}, "block||exact||false|false"},
		{"companion", []config.Rule{companion}, "proxy|comp|companion||false|false"},
	}
	for _, st := range stages {
		for _, perm := range permutations(st.all) {
			got := decisionKey(Compile(perm).Match(p))
			if got != st.want {
				t.Fatalf("%s: order %v matched %q, want %q", st.name, ruleNames(perm), got, st.want)
			}
		}
	}
}

// ruleNames renders a rule slice for failure messages.
func ruleNames(rules []config.Rule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.Process
	}
	return out
}

// A mask with more literal text is more specific even when the shorter one
// names a stronger action; the action only breaks exact ties.
func TestSpecificityLiteralsBeatAction(t *testing.T) {
	p := Process{Name: "tool.exe", Path: `C:\Apps\Suite\Tool\tool.exe`}
	long := config.Rule{Process: `C:\Apps\Suite\*\tool.exe`, Action: "proxy", Proxy: "long"}
	short := config.Rule{Process: `*\Suite\*\tool.exe`, Action: "block"}
	for _, perm := range permutations([]config.Rule{long, short}) {
		if d := Compile(perm).Match(p); d.Action != "proxy" || d.Proxy != "long" {
			t.Fatalf("order %v: %+v", ruleNames(perm), d)
		}
	}
}

// Equally specific rules resolve the same way in any order: block, then
// direct, then proxy.
func TestSpecificityIdenticalTieBreak(t *testing.T) {
	p := Process{Name: "tool.exe", Path: `C:\Apps\Suite\Tool\tool.exe`}
	proxy := config.Rule{Process: `C:\Apps\Suite\*\tool.exe`, Action: "proxy", Proxy: "p"}
	direct := config.Rule{Process: `C:\Apps\Suite\*\tool.exe`, Action: "direct"}
	block := config.Rule{Process: `C:\Apps\Suite\*\tool.exe`, Action: "block"}
	stages := []struct {
		all  []config.Rule
		want string
	}{
		{[]config.Rule{proxy, direct, block}, "block||exact||false|false"},
		{[]config.Rule{proxy, direct}, "direct||exact||false|false"},
		{[]config.Rule{proxy}, "proxy|p|exact||false|false"},
	}
	for _, st := range stages {
		for _, perm := range permutations(st.all) {
			if got := decisionKey(Compile(perm).Match(p)); got != st.want {
				t.Fatalf("order %v matched %q, want %q", ruleNames(perm), got, st.want)
			}
		}
	}
}

// Companions rank below every primary shape and above install folders.
func TestSpecificityCompanions(t *testing.T) {
	p := Process{Name: "helper.exe", Path: `C:\Apps\Suite\bin\helper.exe`}
	nameMask := config.Rule{Process: "main.exe", Companions: []string{"helper*.exe"}, Action: "block"}
	exactName := config.Rule{Process: "main.exe", Companions: []string{"helper.exe"}, Action: "direct"}
	pathMask := config.Rule{Process: "main.exe", Companions: []string{`C:\Apps\Suite\*\helper.exe`}, Action: "proxy", Proxy: "pmask"}
	pathExact := config.Rule{Process: "main.exe", Companions: []string{`C:\Apps\Suite\bin\helper.exe`}, Action: "proxy", Proxy: "pexact"}
	stages := []struct {
		all  []config.Rule
		want string
	}{
		{[]config.Rule{nameMask, exactName, pathMask, pathExact}, "proxy|pexact|companion||false|false"},
		{[]config.Rule{nameMask, exactName, pathMask}, "proxy|pmask|companion||false|false"},
		{[]config.Rule{nameMask, exactName}, "direct||companion||false|false"},
		{[]config.Rule{nameMask}, "block||companion||false|false"},
	}
	for _, st := range stages {
		for _, perm := range permutations(st.all) {
			if got := decisionKey(Compile(perm).Match(p)); got != st.want {
				t.Fatalf("order %v matched %q, want %q", ruleNames(perm), got, st.want)
			}
		}
	}
	// A companion match outranks the install folder of another rule.
	folder := config.Rule{Process: `C:\Apps\Suite\suite.exe`, Action: "block"}
	worker := Process{Name: "worker.exe", Path: `C:\Apps\Suite\worker.exe`}
	companion := config.Rule{Process: "main.exe", Companions: []string{"worker.exe"}, Action: "direct"}
	for _, perm := range permutations([]config.Rule{folder, companion}) {
		if d := Compile(perm).Match(worker); d.Action != "direct" || d.MatchKind != MatchCompanion {
			t.Fatalf("order %v: %+v", ruleNames(perm), d)
		}
	}
}

// The deepest install folder wins, so a rule for a subfolder beats the rule
// for the suite that contains it, in any order.
func TestFolderSpecificityDeepestWins(t *testing.T) {
	suite := config.Rule{Process: `C:\Apps\Suite\suite.exe`, Action: "proxy", Proxy: "suite"}
	tool := config.Rule{Process: `C:\Apps\Suite\Tool\tool.exe`, Action: "direct"}
	deep := Process{Name: "helper.exe", Path: `C:\Apps\Suite\Tool\bin\helper.exe`}
	shallow := Process{Name: "helper.exe", Path: `C:\Apps\Suite\bin\helper.exe`}
	for _, perm := range permutations([]config.Rule{suite, tool}) {
		s := Compile(perm)
		if d := s.Match(deep); d.Action != "direct" || d.MatchKind != MatchFolder || d.Parent != "tool.exe" {
			t.Fatalf("deep, order %v: %+v", ruleNames(perm), d)
		}
		if d := s.Match(shallow); d.Action != "proxy" || d.Proxy != "suite" || d.MatchKind != MatchFolder || d.Parent != "suite.exe" {
			t.Fatalf("shallow, order %v: %+v", ruleNames(perm), d)
		}
	}
}

// At equal folder depth a rule's own folder beats a companion's folder, in
// any order.
func TestFolderSpecificityPrimaryBeatsCompanion(t *testing.T) {
	own := config.Rule{Process: `C:\Apps\Suite\app.exe`, Action: "proxy", Proxy: "own"}
	viaCompanion := config.Rule{Process: `D:\Other\b.exe`, Companions: []string{`C:\Apps\Suite\helper.exe`}, Action: "direct"}
	p := Process{Name: "worker.exe", Path: `C:\Apps\Suite\worker.exe`}
	for _, perm := range permutations([]config.Rule{own, viaCompanion}) {
		d := Compile(perm).Match(p)
		if d.Action != "proxy" || d.Proxy != "own" || d.MatchKind != MatchFolder || d.Parent != "app.exe" {
			t.Fatalf("order %v: %+v", ruleNames(perm), d)
		}
	}
}

// An inherited ancestor rule is the most specific one for the ancestor, in
// any order.
func TestAncestorSpecificity(t *testing.T) {
	nameRule := config.Rule{Process: "launcher.exe", Action: "direct"}
	pathRule := config.Rule{Process: `C:\Apps\Launcher\launcher.exe`, Action: "proxy", Proxy: "v"}
	child := Process{
		Name: "game.exe", Path: `C:\Games\game.exe`,
		Parents: []Process{{Name: "launcher.exe", Path: `C:\Apps\Launcher\launcher.exe`}},
	}
	for _, perm := range permutations([]config.Rule{nameRule, pathRule}) {
		d := Compile(perm).Match(child)
		if d.Action != "proxy" || d.Proxy != "v" || d.MatchKind != MatchChild || d.Parent != "launcher.exe" {
			t.Fatalf("order %v: %+v", ruleNames(perm), d)
		}
	}
}

// RuleIndex still points at the winner's position in the slice given to
// Compile, which the engine and the window use to look the rule up.
func TestRuleIndexIsOriginalPosition(t *testing.T) {
	exact := config.Rule{Process: `C:\Apps\a.exe`, Action: "direct"}
	mask := config.Rule{Process: `C:\Apps\*.exe`, Action: "proxy", Proxy: "v"}
	p := Process{Name: "a.exe", Path: `C:\Apps\a.exe`}
	if d := Compile([]config.Rule{mask, exact}).Match(p); d.RuleIndex != 1 || d.Action != "direct" {
		t.Fatalf("mask first: %+v", d)
	}
	if d := Compile([]config.Rule{exact, mask}).Match(p); d.RuleIndex != 0 || d.Action != "direct" {
		t.Fatalf("exact first: %+v", d)
	}
}

// NoRule is the decision for traffic no rule covers. RuleIndex -1 keeps it out
// of the per-rule statistics and leaves rule_key empty in the routing log
// instead of pointing at the first rule.
func TestNoRule(t *testing.T) {
	d := NoRule("socks")
	if d.RuleIndex != -1 {
		t.Fatalf("RuleIndex = %d, want -1", d.RuleIndex)
	}
	if d.Proxy != "socks" {
		t.Fatalf("Proxy = %q, want socks", d.Proxy)
	}
	if d.Action != "" || d.MatchKind != "" || d.Parent != "" {
		t.Fatalf("NoRule names a rule: %+v", d)
	}
	if got := NoRule(""); got.Proxy != "" || got.RuleIndex != -1 {
		t.Fatalf("NoRule(\"\") = %+v", got)
	}
}

func TestBrowserDownloadChildSkipsProxyInheritance(t *testing.T) {
	s := Compile([]config.Rule{
		{Process: "chrome.exe", Action: "proxy", Proxy: "v"},
		{Process: `C:\Program Files\Yandex\YandexBrowser\Application\browser.exe`, Action: "proxy", Proxy: "v"},
		{Process: "firefox.exe", Action: "direct"},
		{Process: `C:\Users\alice\Downloads\explicit.exe`, Action: "proxy", Proxy: "v"},
	})

	// Browser child in Downloads skips proxy inheritance.
	dl := Process{
		PID:  101,
		Name: "yandex_setup.exe",
		Path: `C:\Users\alice\Downloads\yandex_setup.exe`,
		Parents: []Process{
			{PID: 100, Name: "chrome.exe", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
		},
	}
	d := s.Match(dl)
	if d.Action != "" || d.RuleIndex != -1 || !d.SkippedDownloadChild || d.Parent != "chrome.exe" {
		t.Fatalf("Downloads child = %+v, want SkippedDownloadChild=true, Action=\"\", RuleIndex=-1, Parent=chrome.exe", d)
	}

	// Browser child in AppData\Local\Temp (detected via parent path for Yandex browser.exe) skips proxy inheritance.
	tmp := Process{
		PID:  102,
		Name: "installer.exe",
		Path: `C:\Users\alice\AppData\Local\Temp\installer.exe`,
		Parents: []Process{
			{PID: 100, Name: "browser.exe", Path: `C:\Program Files\Yandex\YandexBrowser\Application\browser.exe`},
		},
	}
	d = s.Match(tmp)
	if d.Action != "" || d.RuleIndex != -1 || !d.SkippedDownloadChild || d.Parent != "browser.exe" {
		t.Fatalf("Temp child = %+v, want SkippedDownloadChild=true, Action=\"\", RuleIndex=-1, Parent=browser.exe", d)
	}

	// Normal browser helper in Program Files still inherits proxy rule.
	helper := Process{
		PID:  103,
		Name: "chrome_helper.exe",
		Path: `C:\Program Files\Google\Chrome\Application\120.0\chrome_helper.exe`,
		Parents: []Process{
			{PID: 100, Name: "chrome.exe", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
		},
	}
	d = s.Match(helper)
	if d.Action != "proxy" || d.MatchKind != MatchChild || d.SkippedDownloadChild {
		t.Fatalf("normal Chrome helper = %+v, want inherited proxy", d)
	}

	// Explicit rule for an exe in Downloads still matches.
	explicit := Process{
		PID:  104,
		Name: "explicit.exe",
		Path: `C:\Users\alice\Downloads\explicit.exe`,
		Parents: []Process{
			{PID: 100, Name: "chrome.exe", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
		},
	}
	d = s.Match(explicit)
	if d.Action != "proxy" || d.MatchKind != MatchExact || d.SkippedDownloadChild {
		t.Fatalf("explicit Downloads rule = %+v, want MatchExact proxy", d)
	}

	// Browser with direct rule still inherits direct even from Downloads.
	ffChild := Process{
		PID:  105,
		Name: "helper.exe",
		Path: `C:\Users\alice\Downloads\helper.exe`,
		Parents: []Process{
			{PID: 100, Name: "firefox.exe", Path: `C:\Program Files\Mozilla Firefox\firefox.exe`},
		},
	}
	d = s.Match(ffChild)
	if d.Action != "direct" || d.MatchKind != MatchChild || d.SkippedDownloadChild {
		t.Fatalf("direct browser child = %+v, want direct MatchChild", d)
	}
}
