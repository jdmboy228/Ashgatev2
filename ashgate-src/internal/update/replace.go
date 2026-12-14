package update

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Guard shutdown is asynchronous. Let Windows release the mapped image
// without terminating the guard or touching any other Ashgate process.
func renameImage(from, to string) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := os.Rename(from, to)
		if err == nil || time.Now().After(deadline) || (!errors.Is(err, os.ErrPermission) && !errors.Is(err, syscall.Errno(32))) {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Keep the installed name valid even if the machine loses power between
// operations. Both renames stay on the installation volume.
func replace(dir string, start func() error) error {
	root := filepath.Dir(dir)
	live := filepath.Join(root, "ashgate.exe")
	old := filepath.Join(root, "ashgate.old.exe")
	link := filepath.Join(dir, "previous.exe")
	_, statErr := os.Lstat(live)
	fresh := os.IsNotExist(statErr)
	if !fresh {
		if err := os.Link(live, link); err != nil {
			return fmt.Errorf("не удалось сохранить предыдущую версию: %w", err)
		}
		if err := os.Rename(link, old); err != nil {
			return fmt.Errorf("не удалось обновить резервную копию: %w", err)
		}
	}
	if err := renameImage(filepath.Join(dir, "new.exe"), live); err != nil {
		return fmt.Errorf("не удалось заменить программу: %w", err)
	}
	if err := start(); err != nil {
		if errors.Is(err, errStillRunning) {
			return err
		}
		if fresh {
			if e := os.Remove(live); e != nil {
				return fmt.Errorf("%w: %v", errRollback, e)
			}
			return err
		}
		if e := renameImage(old, live); e != nil {
			return fmt.Errorf("%w: %v", errRollback, e)
		}
		return fmt.Errorf("восстановлена предыдущая версия: %w", err)
	}
	return nil
}

var errStillRunning = errors.New("новая версия не подтвердила запуск и не закрылась. Резервная копия сохранена в ashgate.old.exe")
var errRollback = errors.New("ошибка отката, сохранена ashgate.old.exe")

var driverNames = [...]string{"WinDivert.dll", "WinDivert64.sys"}

// Back up changed files on the same volume. A loaded, unchanged driver
// must never be renamed. Keep backups if the new GUI cannot be stopped.
func replaceBundle(dir string, start func() error) (result error) {
	root := filepath.Dir(dir)
	type change struct{ path, backup string }
	var changed []change
	defer func() {
		if errors.Is(result, errStillRunning) || errors.Is(result, errRollback) {
			return
		}
		for i := len(changed) - 1; i >= 0; i-- {
			c := changed[i]
			if result == nil {
				if c.backup != "" {
					os.Remove(c.backup)
				}
				continue
			}
			var err error
			if c.backup == "" {
				err = os.Remove(c.path)
			} else {
				err = renameImage(c.backup, c.path)
			}
			if err != nil {
				result = errors.Join(result, errRollback, err)
			}
		}
	}()
	for _, name := range driverNames {
		src, dst := filepath.Join(dir, name), filepath.Join(root, name)
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		c := change{path: dst}
		if info, e := os.Lstat(dst); e == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("недопустимый файл %s", name)
			}
			if info.Size() == int64(len(data)) {
				old, e := os.ReadFile(dst)
				if e != nil {
					return e
				}
				if bytes.Equal(data, old) {
					continue
				}
			}
			c.backup = src + ".old"
			if err = os.Link(dst, c.backup); err != nil {
				return err
			}
		} else if !os.IsNotExist(e) {
			return e
		}
		if err = renameImage(src, dst); err != nil {
			if c.backup != "" {
				os.Remove(c.backup)
			}
			return err
		}
		changed = append(changed, c)
	}
	return replace(dir, start)
}
