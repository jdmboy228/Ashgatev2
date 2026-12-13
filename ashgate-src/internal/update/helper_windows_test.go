package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Only the synthetic test binary is started. No GUI, service, or WFP APIs.
func TestHelperReadiness(t *testing.T) {
	if Resuming() {
		if os.Getenv("FAKE_START") == "ok" {
			Ready()
			time.Sleep(1500 * time.Millisecond)
		}
		return
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"exit", "ok"} {
		t.Setenv("FAKE_START", mode)
		cmd := exec.Command(exe, "-test.run=^TestHelperReadiness$")
		cmd.Dir = t.TempDir()
		done, err := launch(cmd, 5*time.Second)
		if done != nil {
			<-done
		}
		if (err == nil) != (mode == "ok") || (done != nil) != (mode == "ok") {
			t.Fatalf("%s alive=%v err=%v", mode, done != nil, err)
		}
	}
}

func TestMatchService(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "Ashgate & test", "ashgate.exe")
	cfg := filepath.Join(root, "settings.json")
	if !matchesService([]string{exe, "run", "-config", cfg}, exe, cfg) {
		t.Fatal("matching service rejected")
	}
	for _, args := range [][]string{{exe, "gui", "-config", cfg}, {exe, "run", "-config", cfg + ".other"}, {exe + ".other", "run", "-config", cfg}, nil} {
		if matchesService(args, exe, cfg) {
			t.Fatal("foreign service accepted")
		}
	}
}
