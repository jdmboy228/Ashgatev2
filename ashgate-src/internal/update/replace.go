package update

import (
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
	if err := os.Link(live, link); err != nil {
		return fmt.Errorf("не удалось сохранить предыдущую версию: %w", err)
	}
	if err := os.Rename(link, old); err != nil {
		return fmt.Errorf("не удалось обновить резервную копию: %w", err)
	}
	if err := renameImage(filepath.Join(dir, "new.exe"), live); err != nil {
		return fmt.Errorf("не удалось заменить программу: %w", err)
	}
	if err := start(); err != nil {
		if errors.Is(err, errStillRunning) {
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
