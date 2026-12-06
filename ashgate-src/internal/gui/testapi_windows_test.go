//go:build windows

package gui

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modAdvapi32 = windows.NewLazySystemDLL("advapi32.dll")
	procGetAce  = modAdvapi32.NewProc("GetAce")
)

type winAceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

type winAccessAllowedAce struct {
	Header   winAceHeader
	Mask     uint32
	SidStart uint32
}

func verifyTestAPIFileACL(t *testing.T, path string) {
	t.Helper()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	elevated := windows.GetCurrentProcessToken().IsElevated()
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q): %v", path, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PRESENT == 0 {
		t.Fatal("DACL not present on test-api.json")
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("DACL is not protected (control=0x%x)", ctrl)
	}

	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("sd.DACL: dacl=%v err=%v", dacl, err)
	}
	const (
		accessAllowedAceType = 0
		fileAllAccess        = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	)
	sddl := sd.String()
	if elevated {
		if dacl.AceCount != 2 {
			t.Fatalf("AceCount = %d, want 2 (sddl=%s)", dacl.AceCount, sddl)
		}
		if !strings.HasPrefix(sddl, "O:BA") {
			t.Fatalf("elevated SDDL %q must be owned by BA", sddl)
		}
		sySID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			t.Fatal(err)
		}
		baSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			t.Fatal(err)
		}
		var gotSY, gotBA bool
		for i := uint16(0); i < dacl.AceCount; i++ {
			var acePtr unsafe.Pointer
			r1, _, callErr := procGetAce.Call(uintptr(unsafe.Pointer(dacl)), uintptr(i), uintptr(unsafe.Pointer(&acePtr)))
			if r1 == 0 {
				t.Fatalf("GetAce(%d) failed: %v", i, callErr)
			}
			ace := (*winAccessAllowedAce)(acePtr)
			if ace.Header.AceType != accessAllowedAceType {
				t.Fatalf("ACE[%d] type = %d, want %d", i, ace.Header.AceType, accessAllowedAceType)
			}
			if ace.Mask != fileAllAccess {
				t.Fatalf("ACE[%d] mask = 0x%x, want 0x%x", i, ace.Mask, fileAllAccess)
			}
			aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			switch {
			case aceSID.Equals(sySID):
				gotSY = true
			case aceSID.Equals(baSID):
				gotBA = true
			default:
				t.Fatalf("unexpected ACE SID %s in elevated DACL (%s)", aceSID.String(), sddl)
			}
		}
		if !gotSY || !gotBA {
			t.Fatalf("elevated DACL missing SY or BA (gotSY=%v gotBA=%v, sddl=%s)", gotSY, gotBA, sddl)
		}
		for _, forbidden := range []string{";WD)", ";BU)", ";AU)", ";IU)"} {
			if strings.Contains(sddl, forbidden) {
				t.Fatalf("SDDL %q grants forbidden principal %s", sddl, forbidden)
			}
		}
		return
	}

	if dacl.AceCount != 1 {
		t.Fatalf("AceCount = %d, want 1 (sddl=%s)", dacl.AceCount, sddl)
	}
	var acePtr unsafe.Pointer
	r1, _, callErr := procGetAce.Call(uintptr(unsafe.Pointer(dacl)), 0, uintptr(unsafe.Pointer(&acePtr)))
	if r1 == 0 {
		t.Fatalf("GetAce failed: %v", callErr)
	}
	ace := (*winAccessAllowedAce)(acePtr)
	if ace.Header.AceType != accessAllowedAceType {
		t.Fatalf("ACE type = %d, want %d", ace.Header.AceType, accessAllowedAceType)
	}
	if ace.Mask != fileAllAccess {
		t.Fatalf("ACE mask = 0x%x, want 0x%x", ace.Mask, fileAllAccess)
	}
	aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !aceSID.Equals(tu.User.Sid) {
		t.Fatalf("ACE SID = %s, want current user SID %s", aceSID.String(), tu.User.Sid.String())
	}

	for _, forbidden := range []string{";WD)", ";BU)", ";AU)", ";IU)", ";SY)", ";BA)"} {
		if strings.Contains(sddl, forbidden) {
			t.Fatalf("SDDL %q grants forbidden principal %s", sddl, forbidden)
		}
	}
}

func TestTestAPIAdminSDDL(t *testing.T) {
	sddl, err := testAPISDDL(true)
	if err != nil {
		t.Fatal(err)
	}
	if sddl != "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)" {
		t.Fatalf("testAPISDDL(true) = %q", sddl)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		t.Fatalf("sd.Owner: %v", err)
	}
	baSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	if !owner.Equals(baSID) {
		t.Fatalf("owner = %s, want BA (%s)", owner.String(), baSID.String())
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 2 {
		t.Fatalf("DACL unexpected: dacl=%v err=%v", dacl, err)
	}
}

func TestWriteTestAPIFileOverwritesAndRejectsJunction(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "Ashgate")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	apiPath := filepath.Join(realDir, "test-api.json")
	// Pre-create file with inherited ACL, then overwrite via writeTestAPIFile.
	if err := os.WriteFile(apiPath, []byte(`{"old":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeTestAPIFile(apiPath, []byte(`{"new":true}`+"\n")); err != nil {
		t.Fatalf("writeTestAPIFile overwrite: %v", err)
	}
	verifyTestAPIFileACL(t, apiPath)

	// Junction parent must be rejected.
	victim := t.TempDir()
	jDir := filepath.Join(base, "JunctionAshgate")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", jDir, victim).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	jPath := filepath.Join(jDir, "test-api.json")
	if err := writeTestAPIFile(jPath, []byte(`{}`)); err == nil {
		t.Fatal("writeTestAPIFile accepted NTFS junction parent")
	}
	if _, err := os.Stat(filepath.Join(victim, "test-api.json")); !os.IsNotExist(err) {
		t.Fatalf("writeTestAPIFile wrote through junction, stat err = %v", err)
	}
}
