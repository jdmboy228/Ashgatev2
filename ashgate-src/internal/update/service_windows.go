package update

import (
	"errors"
	"path/filepath"
	"strings"

	"ashgate/internal/service"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// GUI startup normally migrates the legacy service to the autostart task.
// Only operate on a remaining running service for this exact installation.
func ActiveService(exe, config string) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(service.Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return false, err
	}
	if st.State == svc.Stopped {
		return false, nil
	}
	cfg, err := s.Config()
	if err != nil {
		return false, err
	}
	args, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
	if st.State != svc.Running || err != nil || !matchesService(args, exe, config) {
		return false, errors.New("не удалось подтвердить путь и состояние службы Ashgate")
	}
	return true, nil
}

func matchesService(args []string, exe, config string) bool {
	return len(args) == 4 && strings.EqualFold(filepath.Clean(args[0]), exe) && args[1] == "run" && args[2] == "-config" && strings.EqualFold(filepath.Clean(args[3]), config)
}
