//go:build windows

package windivert

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ashgate/internal/logging"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// StopDriver unloads the WinDivert driver after the last handle is closed.
// WinDivert.dll starts the driver and marks its service for deletion, but
// the driver itself stays loaded, and WinDivert64.sys locked, until someone
// stops the service or Windows restarts: uninstalling Ashgate then left its
// folder and the service behind, and a reinstall asked for a restart.
// Only a driver loaded from this exe's folder is stopped, so another
// program's WinDivert is left alone. If a handle is still open somewhere,
// Windows unloads the driver once it closes.
func StopDriver() (err error) {
	var attempted bool
	defer func() {
		if err == nil {
			if attempted {
				logging.Info(context.Background(), "windivert", logging.EventDriverStop, "WinDivert driver stopped")
			}
			return
		}
		logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError, "WinDivert driver service call failed",
			"operation", "windivert.stop_driver", "err", err)
		logging.Error(context.Background(), "windivert", logging.EventDriverError, "WinDivert driver failed to unload", err)
	}()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService("WinDivert")
	if err != nil {
		return nil // not loaded
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Dir(strings.TrimPrefix(cfg.BinaryPathName, `\??\`)), filepath.Dir(exe)) {
		return nil
	}
	attempted = true
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		st, qerr := s.Query()
		if qerr != nil || st.State == svc.Stopped {
			return nil
		}
	}
	return errors.New("драйвер WinDivert не выгрузился за 5 секунд")
}
