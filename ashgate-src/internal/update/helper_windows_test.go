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

func TestRemoveExitedHelperWaitsForExit(t *testing.T) {
	dir := t.TempDir()
	image := filepath.Join(dir, "apply.exe")
	if err := os.WriteFile(image, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	done, cleaned := make(chan struct{}), make(chan struct{})
	go func() { removeExitedHelper(done, dir); close(cleaned) }()
	if _, err := os.Stat(image); err != nil {
		t.Fatal(err)
	}
	close(done)
	<-cleaned
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("staging retained: %v", err)
	}
}

// Run only this test in the child. No real helper, service or GUI is started.
func TestHelperHandshakeFailureReapsChild(t *testing.T) {
	if Resuming() {
		if os.Args[len(os.Args)-1] == "confirm" {
			Ready()
		}
		time.Sleep(30 * time.Second)
		return
	}
	for _, mode := range []string{"timeout", "confirm"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "confirmed"), 0700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHandshakeFailureReapsChild$", "--", mode)
			timeout := 100 * time.Millisecond
			if mode == "confirm" {
				timeout = 10 * time.Second
			}
			if err := confirmHelper(cmd, dir, "digest", timeout); err == nil || cmd.ProcessState == nil || cmd.ProcessState.Success() {
				t.Fatalf("unreaped helper: %v %v", cmd.ProcessState, err)
			}
		})
	}
}
