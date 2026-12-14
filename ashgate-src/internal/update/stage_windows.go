package update

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"ashgate/internal/securepath"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func installRoot() (string, error) {
	const key = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{1F695E51-8E7F-4B83-8E84-13113971A2C5}_is1`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err == nil {
		defer k.Close()
		dir, _, err := k.GetStringValue("InstallLocation")
		if err != nil || !securepath.Tree(filepath.Clean(dir)) {
			return "", errors.New("небезопасная папка установки Ashgate в реестре")
		}
		return filepath.Clean(dir), nil
	}
	if !errors.Is(err, registry.ErrNotExist) {
		return "", err
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	if !securepath.Tree(base) {
		return "", errors.New("небезопасная папка Program Files")
	}
	dir := filepath.Join(base, "Ashgate")
	if err = os.Mkdir(dir, 0755); err != nil && !os.IsExist(err) {
		return "", err
	}
	if !securepath.Protected(dir) {
		return "", errors.New("небезопасные права папки Ashgate")
	}
	return dir, nil
}

func stageDirectory() (string, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return "", errors.New("для обновления нужны права администратора")
	}
	dir, err := installRoot()
	if err != nil {
		return "", err
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return "", err
	}
	stage := filepath.Join(dir, fmt.Sprintf(".ashgate-%x", id))
	if err = securepath.Create(stage); err != nil {
		return "", fmt.Errorf("не удалось создать защищённую папку: %w", err)
	}
	return stage, nil
}
