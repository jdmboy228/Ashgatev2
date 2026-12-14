package securepath

import (
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func trusted(s *windows.SID) bool {
	return s.IsWellKnown(windows.WinBuiltinAdministratorsSid) || s.IsWellKnown(windows.WinLocalSystemSid) ||
		// Windows Modules Installer owns Program Files.
		s.String() == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
}

// An administrator must never execute a helper or restore a backup from
// a directory whose entries an unelevated account can replace.
func Protected(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	return protectedDescriptor(sd)
}

func protectedDescriptor(sd *windows.SECURITY_DESCRIPTOR) bool {
	owner, _, err := sd.Owner()
	if err != nil || !trusted(owner) {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return false
	}
	const deleteChild = 0x40
	const modify = windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | deleteChild | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &a) != nil {
			return false
		}
		if a.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || a.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if a.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || a.Mask&modify != 0 && !trusted((*windows.SID)(unsafe.Pointer(&a.SidStart))) {
			return false
		}
	}
	return true
}

// Tree rejects junctions and writable ancestors, including a writable parent
// that could otherwise rename an admin-only directory.
func Tree(dir string) bool {
	if !filepath.IsAbs(dir) || len(filepath.VolumeName(dir)) != 2 || dir == filepath.Dir(dir) {
		return false
	}
	for p := dir; p != filepath.Dir(p); p = filepath.Dir(p) {
		if !Protected(p) {
			return false
		}
	}
	return true
}

func Create(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	return windows.CreateDirectory(p, &sa)
}
