package process

import (
	"testing"

	"ashgate/internal/rules"
)

func TestIsSystemApp(t *testing.T) {
	for _, tc := range []struct {
		path    string
		session uint32
		want    bool
	}{
		{`D:\WinRoot\editor.exe`, 2, true},
		{`d:/WINROOT/System32/tool.exe`, 2, true},
		{`\\?\D:\WinRoot\bin\tool.exe`, 2, true},
		{`D:\WinRoot.old\editor.exe`, 2, false},
		{`D:\WinRootApps\editor.exe`, 2, false},
		{`D:\Apps\WinRoot\editor.exe`, 2, false},
		{`D:\Apps\editor.exe`, 0, true},
		{`D:\Apps\SVCHOST.EXE`, 2, true},
		{`D:\Apps\RuntimeBroker.exe`, 2, true},
		{`D:\Apps\ServiceHelper.exe`, 2, false},
		{`D:\Apps\MySvchost.exe`, 2, false},
	} {
		img := rules.Process{Name: rules.Base(tc.path), Path: tc.path}
		if got := isSystemApp(img, tc.session, `D:\WinRoot\`); got != tc.want {
			t.Errorf("%s session %d: got %t, want %t", tc.path, tc.session, got, tc.want)
		}
	}
}

func TestChooseDisplayName(t *testing.T) {
	for _, tc := range []struct {
		name    string
		desc    string
		product string
		path    string
		want    string
	}{
		{
			name:    "file description preferred",
			desc:    "  Example Browser  ",
			product: "Example Suite",
			path:    `D:\Apps\Browser\browser.exe`,
			want:    "Example Browser",
		},
		{
			name:    "fallback to product name when description empty",
			desc:    "   ",
			product: "  Example Messenger  ",
			path:    `D:\Apps\Chat\messenger.exe`,
			want:    "Example Messenger",
		},
		{
			name:    "fallback to exe name without suffix",
			desc:    "",
			product: "  ",
			path:    `D:\Apps\Editor\NotePadApp.EXE`,
			want:    "NotePadApp",
		},
		{
			name:    "uwp path without version info falls back to exe name",
			desc:    "",
			product: "",
			path:    `C:\Program Files\WindowsApps\Example.Widget_1.0.0_x64\WidgetApp.exe`,
			want:    "WidgetApp",
		},
		{
			name:    "non exe extension preserved",
			desc:    "",
			product: "",
			path:    `D:\Tools\runner.com`,
			want:    "runner.com",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := chooseDisplayName(tc.desc, tc.product, tc.path); got != tc.want {
				t.Errorf("chooseDisplayName(%q, %q, %q) = %q, want %q", tc.desc, tc.product, tc.path, got, tc.want)
			}
		})
	}
}

func TestDisplayNameCache(t *testing.T) {
	calls := map[string]int{}
	cache := &displayNameCache{
		read: func(path string) (company, product, desc string) {
			calls[path]++
			switch path {
			case `D:\Apps\Browser\browser.exe`:
				return "Example Corp", "Example Suite", "Example Browser"
			case `D:\Apps\Chat\chat.exe`:
				return "Example Corp", "Example Chat", ""
			default:
				return "", "", ""
			}
		},
	}

	if got := cache.Get(`D:\Apps\Browser\browser.exe`); got != "Example Browser" {
		t.Fatalf("first Get(browser) = %q, want Example Browser", got)
	}
	if got := cache.Get(`d:\apps\browser\BROWSER.EXE`); got != "Example Browser" {
		t.Fatalf("cached Get(browser) = %q, want Example Browser", got)
	}
	if calls[`D:\Apps\Browser\browser.exe`] != 1 {
		t.Fatalf("browser read count = %d, want 1", calls[`D:\Apps\Browser\browser.exe`])
	}

	if got := cache.Get(`D:\Apps\Chat\chat.exe`); got != "Example Chat" {
		t.Fatalf("Get(chat) = %q, want Example Chat", got)
	}
	if got := cache.Get(`D:\Apps\Chat\chat.exe`); got != "Example Chat" {
		t.Fatalf("cached Get(chat) = %q, want Example Chat", got)
	}
	if calls[`D:\Apps\Chat\chat.exe`] != 1 {
		t.Fatalf("chat read count = %d, want 1", calls[`D:\Apps\Chat\chat.exe`])
	}

	uwpPath := `C:\Program Files\WindowsApps\Example.Tool_1.0\ToolBox.exe`
	if got := cache.Get(uwpPath); got != "ToolBox" {
		t.Fatalf("Get(uwp) = %q, want ToolBox", got)
	}
	if got := cache.Get(uwpPath); got != "ToolBox" {
		t.Fatalf("cached Get(uwp) = %q, want ToolBox", got)
	}
	if calls[uwpPath] != 1 {
		t.Fatalf("uwp read count = %d, want 1", calls[uwpPath])
	}
}
