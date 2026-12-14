package killswitch

import (
	"encoding/json"
	"os"
	"path/filepath"

	"ashgate/internal/atomicfile"
)

// GuardCommand is the hidden ashgate.exe command that runs the guard.
const GuardCommand = "killswitch-guard"

// targetsFile holds the programs the guard blocks if Ashgate dies.
func targetsFile(state string) string {
	return filepath.Join(filepath.Dir(state), "killswitch-targets.json")
}

// SaveTargets records what the guard must block. Ashgate rewrites it while
// capture runs, as rules and running children change.
func SaveTargets(state string, paths []string) error {
	data, _ := json.Marshal(paths)
	return atomicfile.Write(targetsFile(state), data)
}

// LoadTargets is the list SaveTargets wrote last. The window blocks it the
// moment capture fails, before it has the time to look for programs again.
func LoadTargets(state string) []string {
	list, _ := loadTargets(state)
	return list
}

func loadTargets(state string) ([]string, error) {
	data, err := os.ReadFile(targetsFile(state))
	if err != nil {
		return nil, err
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		// A type error can leave a partially decoded list.
		return nil, err
	}
	return list, nil
}

// StatePath is the file that records the installed firewall rules, next to
// the config.
func StatePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "killswitch.json")
}
