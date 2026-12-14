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
