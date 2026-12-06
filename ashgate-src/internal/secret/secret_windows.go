//go:build windows

package secret

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	prefix        = "dpapi:"
	machinePrefix = "dpapi-lm:"
)

var emptyByte byte

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{Size: 0, Data: &emptyByte}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func take(out *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...)
}

func protect(plain, ent []byte, machine bool) ([]byte, error) {
	var out windows.DataBlob
	flags := uint32(windows.CRYPTPROTECT_UI_FORBIDDEN)
	if machine {
		flags |= windows.CRYPTPROTECT_LOCAL_MACHINE
	}
	if err := windows.CryptProtectData(blob(plain), nil, blob(ent), 0, nil, flags, &out); err != nil {
		return nil, err
	}
	return take(&out), nil
}

func unprotect(sealed, ent []byte, machine bool) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(sealed), nil, blob(ent), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		if machine {
			return nil, errors.New("не удалось расшифровать: данные повреждены или сохранены на другом компьютере")
		}
		return nil, errors.New("не удалось расшифровать: данные сохранены другим пользователем Windows")
	}
	return take(&out), nil
}
