package windivert

import (
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"ashgate/internal/securepath"
	"golang.org/x/sys/windows"
)

// Official WinDivert 2.2.2-A x64 pair. scripts/package.* checks the upstream archive.
//
//go:embed WinDivert.dll.bin
var dllBytes []byte

//go:embed WinDivert64.sys.bin
var sysBytes []byte

type asset struct {
	name   string
	data   []byte
	digest [32]byte
}

var assets = []asset{
	{"WinDivert.dll", dllBytes, sha256.Sum256(dllBytes)},
	{"WinDivert64.sys", sysBytes, sha256.Sum256(sysBytes)},
}

func (a asset) matches(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, int64(len(a.data))+1))
	return err == nil && n == int64(len(a.data)) && [32]byte(h.Sum(nil)) == a.digest
}

// Stage writes a fresh pair only inside an already secured staging directory.
func Stage(dir string) error {
	for _, a := range assets {
		if err := a.write(filepath.Join(dir, a.name)); err != nil {
			return err
		}
	}
	return nil
}

func (a asset) write(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(a.data)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if !a.matches(path) {
		return fmt.Errorf("SHA-256 не совпадает: %s", a.name)
	}
	return nil
}

func validPair(dir string, protected func(string) bool) bool {
	for _, a := range assets {
		p := filepath.Join(dir, a.name)
		if !protected(p) || !a.matches(p) {
			return false
		}
	}
	return true
}

func selectPair(dir string, tree, protected func(string) bool, fallback func() (string, error)) (string, error) {
	if tree(dir) && validPair(dir, protected) {
		return dir, nil
	}
	return fallback()
}

func extract() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	if !securepath.Tree(base) {
		return "", errors.New("небезопасные права Program Files")
	}
	dir := base
	for _, part := range []string{"Ashgate", "windivert", fmt.Sprintf("%x-%x", assets[0].digest[:8], assets[1].digest[:8])} {
		dir = filepath.Join(dir, part)
		if part == "Ashgate" {
			// Preserve the normal Program Files read/execute inheritance for the installer.
			err = os.Mkdir(dir, 0755)
		} else {
			err = securepath.Create(dir)
		}
		if err != nil && !os.IsExist(err) {
			return "", err
		}
		if !securepath.Protected(dir) {
			return "", fmt.Errorf("небезопасные права: %s", dir)
		}
	}
	for _, a := range assets {
		path := filepath.Join(dir, a.name)
		if securepath.Protected(path) && a.matches(path) {
			continue
		}
		// Never truncate an existing file (it could be a hard link).
		tmp, err := os.MkdirTemp(dir, ".extract-")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(tmp)
		src := filepath.Join(tmp, a.name)
		if err = a.write(src); err != nil {
			return "", err
		}
		if err = os.Rename(src, path); err != nil && !(securepath.Protected(path) && a.matches(path)) {
			return "", err
		}
	}
	if !validPair(dir, securepath.Protected) {
		return "", errors.New("проверка прав или SHA-256 не пройдена")
	}
	return dir, nil
}

// Prepare checks both files, including the driver opened by the DLL itself.
// Recheck at load time even if the GUI already warmed the cache.
func Prepare() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir, err := selectPair(filepath.Dir(exe), securepath.Tree, securepath.Protected, extract)
	if err != nil {
		return "", fmt.Errorf("не удалось подготовить WinDivert. Запустите Ashgate от администратора или переустановите в Program Files. Проверьте права и карантин антивируса: %w", err)
	}
	return filepath.Join(dir, assets[0].name), nil
}
