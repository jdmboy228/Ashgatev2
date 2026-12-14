package update

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Exercise the actual PowerShell entry point and embedded verifier offline.
// Run without the UAC batch preamble. Stub the network and stop at the very
// first system query if verification ever lets an invalid release through.
func TestBatchRejectsInvalidSignatureBeforeReplacement(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "installed")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	files := []string{"ashgate.exe", "ashgate.old.exe", "WinDivert.dll", "WinDivert64.sys"}
	for _, name := range files {
		if err := os.WriteFile(filepath.Join(target, name), []byte("original "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	payload := []byte("unsigned release")
	sum := fmt.Sprintf("%x  ashgate.exe\n", sha256.Sum256(payload))
	for name, data := range map[string][]byte{
		"ashgate.exe":        payload,
		"ashgate.exe.sha256": []byte(sum),
		"ashgate.exe.sig":    []byte(base64.StdEncoding.EncodeToString(make([]byte, 64))),
	} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	script := batchSource(t)
	script = strings.Replace(script, "$programRoot = [Environment]::GetFolderPath('ProgramFiles')", "$programRoot = $env:TEST_ROOT", 1)
	script = strings.Replace(script, `$go = Join-Path $programRoot 'Go\bin\go.exe'`, "$go = $env:TEST_GO", 1)
	script = `function Invoke-RestMethod { return @{version='0.9.32'} }
function Invoke-WebRequest {
 param($Uri,$OutFile,[switch]$UseBasicParsing,$ErrorAction)
 [IO.File]::Copy((Join-Path $env:TEST_ROOT ([IO.Path]::GetFileName($Uri))),$OutFile)
}
function Get-CimInstance { exit 91 }
function Get-Process { exit 92 }
function Stop-Process { exit 93 }
function Start-Process { exit 94 }
` + script
	path := filepath.Join(root, "fixture.ps1")
	if err := os.WriteFile(path, []byte("\ufeff"+script), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "TEST_ROOT="+root, "TEST_GO="+filepath.Join(runtime.GOROOT(), "bin", "go.exe"), "ASHGATE_UPDATE_TARGET="+target, "ASHGATE_UPDATE_PUBLIC_KEY=ignored")
	out, err := cmd.CombinedOutput()
	if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), "ERR_ED25519_SIGNATURE") {
		t.Fatalf("expected verification failure, got %v: %s", err, out)
	}
	for _, name := range files {
		b, err := os.ReadFile(filepath.Join(target, name))
		if err != nil || string(b) != "original "+name {
			t.Fatalf("%s changed on rejection: %v", name, err)
		}
	}
}
