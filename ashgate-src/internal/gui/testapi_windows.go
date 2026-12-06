//go:build windows

package gui

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ashgate/internal/config"
)

// testAPIAdminSDDL locks test-api.json to Built-in Administrators (owner &
// full control) and SYSTEM (full control) only, so non-elevated processes
// cannot read the scoped test token.
const testAPIAdminSDDL = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)"

func defaultTestAPIPath() (string, error) {
	dir, err := config.ProtectedDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "test-api.json"), nil
}

func testAPISDDL(elevated bool) (string, error) {
	if elevated {
		return testAPIAdminSDDL, nil
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("current token user: %w", err)
	}
	if tu == nil || tu.User.Sid == nil {
		return "", errors.New("current token user SID is missing")
	}
	return "D:P(A;;FA;;;" + tu.User.Sid.String() + ")", nil
}

func checkDirNotReparsePoint(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing reparse point on test API directory %q", dir)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("test API parent path is not a directory %q", dir)
	}
	return nil
}

func writeAllHandle(h windows.Handle, data []byte) error {
	for len(data) > 0 {
		var n uint32
		if err := windows.WriteFile(h, data, &n, nil); err != nil {
			return err
		}
		if n == 0 {
			return errors.New("short write to test API file")
		}
		data = data[n:]
	}
	return windows.FlushFileBuffers(h)
}

func applyProtectedDACL(h windows.Handle, path string, owner *windows.SID, dacl *windows.ACL) error {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing reparse point on test API file %q", path)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if owner != nil {
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	return windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		info,
		owner,
		nil,
		dacl,
		nil,
	)
}

func writeTestAPIFile(path string, data []byte) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if !noAncestorReparse(dir) {
		return fmt.Errorf("refusing reparse point on test API directory %q", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkDirNotReparsePoint(dir); err != nil {
		return err
	}
	if isReparsePoint(clean) {
		return fmt.Errorf("refusing reparse point on test API file %q", clean)
	}

	elevated := windows.GetCurrentProcessToken().IsElevated()
	sddl, err := testAPISDDL(elevated)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build test API security descriptor: %w", err)
	}
	var owner *windows.SID
	if elevated {
		owner, _, err = sd.Owner()
		if err != nil {
			return fmt.Errorf("extract test API owner: %w", err)
		}
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract test API DACL: %w", err)
	}
	if dacl == nil {
		return errors.New("test API security descriptor missing DACL")
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf("test-api.json.%s.tmp", hex.EncodeToString(rnd[:])))
	tmpP, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	access := uint32(windows.GENERIC_WRITE | windows.READ_CONTROL | windows.WRITE_DAC | windows.FILE_READ_ATTRIBUTES)
	if owner != nil {
		access |= windows.WRITE_OWNER
	}
	hTmp, err := windows.CreateFile(
		tmpP,
		access,
		0,
		&sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("create temp test API file: %w", err)
	}

	writeErr := writeAllHandle(hTmp, data)
	if writeErr == nil {
		writeErr = applyProtectedDACL(hTmp, tmp, owner, dacl)
	}
	if cerr := windows.CloseHandle(hTmp); writeErr == nil {
		writeErr = cerr
	}
	if writeErr != nil {
		_ = os.Remove(tmp)
		return writeErr
	}

	if isReparsePoint(clean) {
		_ = os.Remove(tmp)
		return fmt.Errorf("refusing reparse point on test API file %q", clean)
	}

	var renameErr error
	for i := 0; i < 5; i++ {
		renameErr = os.Rename(tmp, clean)
		if renameErr == nil {
			break
		}
		time.Sleep(time.Duration(i+1) * 10 * time.Millisecond)
	}
	if renameErr != nil {
		_ = os.Remove(tmp)
		return renameErr
	}

	cleanP, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return err
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	finalAccess := uint32(windows.READ_CONTROL | windows.WRITE_DAC | windows.FILE_READ_ATTRIBUTES)
	if owner != nil {
		finalAccess |= windows.WRITE_OWNER
	}
	hFinal, err := windows.CreateFile(
		cleanP,
		finalAccess,
		share,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open test API file for ACL: %w", err)
	}
	defer windows.CloseHandle(hFinal)
	if err := applyProtectedDACL(hFinal, clean, owner, dacl); err != nil {
		return fmt.Errorf("set test API file DACL: %w", err)
	}
	return nil
}
