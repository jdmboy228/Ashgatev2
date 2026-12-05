//go:build windows

package gui

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	comdlg32         = windows.NewLazySystemDLL("comdlg32.dll")
	pGetOpenFileName = comdlg32.NewProc("GetOpenFileNameW")
	pGetSaveFileName = comdlg32.NewProc("GetSaveFileNameW")
	pCommDlgError    = comdlg32.NewProc("CommDlgExtendedError")
)

// openExe asks for an application file. An empty path means the user cancelled.
func openExe(owner uintptr) (string, error) {
	buf := make([]uint16, 32768)
	filter := utf16Multi("Программы (*.exe)", "*.exe", "Все файлы", "*.*")
	title, err := windows.UTF16PtrFromString("Выбор приложения")
	if err != nil {
		return "", err
	}
	ofn := OpenFileName{
		StructSize: uint32(unsafe.Sizeof(OpenFileName{})),
		Owner:      owner,
		Filter:     &filter[0],
		File:       &buf[0],
		MaxFile:    uint32(len(buf)),
		Flags:      0x00080000 | 0x00001000 | 0x00000800 | 0x00000008,
		Title:      title,
	}
	r, _, _ := pGetOpenFileName.Call(uintptr(unsafe.Pointer(&ofn)))
	runtime.KeepAlive(&ofn)
	runtime.KeepAlive(filter)
	runtime.KeepAlive(title)
	runtime.KeepAlive(buf)
	if r == 0 {
		// Zero means the user closed the dialog. The thread's last error is
		// stale here and said nothing about the dialog.
		if code, _, _ := pCommDlgError.Call(); code != 0 {
			return "", fmt.Errorf("окно выбора файла не открылось (код %#x)", code)
		}
		return "", nil
	}
	return windows.UTF16ToString(buf), nil
}

// saveZip asks where to save a diagnostic ZIP, seeded with defaultName. An
// empty path means the user cancelled.
func saveZip(owner uintptr, defaultName string) (string, error) {
	buf := make([]uint16, 32768)
	if defaultName != "" {
		if seed, err := windows.UTF16FromString(defaultName); err == nil && len(seed) <= len(buf) {
			copy(buf, seed)
		}
	}
	filter := utf16Multi("Архивы ZIP (*.zip)", "*.zip", "Все файлы", "*.*")
	title, err := windows.UTF16PtrFromString("Экспорт логов")
	if err != nil {
		return "", err
	}
	defExt, err := windows.UTF16PtrFromString("zip")
	if err != nil {
		return "", err
	}
	const (
		ofnOverwritePrompt = 0x00000002
		ofnPathMustExist   = 0x00000800
		ofnNoChangeDir     = 0x00000008
	)
	ofn := OpenFileName{
		StructSize:  uint32(unsafe.Sizeof(OpenFileName{})),
		Owner:       owner,
		Filter:      &filter[0],
		File:        &buf[0],
		MaxFile:     uint32(len(buf)),
		Flags:       ofnOverwritePrompt | ofnPathMustExist | ofnNoChangeDir,
		Title:       title,
		DefExt:      defExt,
		FilterIndex: 1,
	}
	r, _, _ := pGetSaveFileName.Call(uintptr(unsafe.Pointer(&ofn)))
	runtime.KeepAlive(&ofn)
	runtime.KeepAlive(filter)
	runtime.KeepAlive(title)
	runtime.KeepAlive(defExt)
	runtime.KeepAlive(buf)
	if r == 0 {
		// Zero means the user closed the dialog unless the common dialog
		// reported a real error.
		if code, _, _ := pCommDlgError.Call(); code != 0 {
			return "", fmt.Errorf("окно сохранения не открылось (код %#x)", code)
		}
		return "", nil
	}
	return windows.UTF16ToString(buf), nil
}

func utf16Multi(parts ...string) []uint16 {
	var out []uint16
	for _, p := range parts {
		u, err := windows.UTF16FromString(p)
		if err != nil {
			continue
		}
		out = append(out, u...)
	}
	return append(out, 0)
}
