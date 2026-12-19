//go:build windows && e2e

// Package e2e is the Windows end-to-end suite. Each Test* is one job of
// .github/workflows/windows-e2e.yml and drives the Ashgate that the job
// installed from Setup.exe. Build with: go test -c -tags e2e ./e2e
package e2e

import (
	"fmt"
	"os"
	"testing"

	"ashgate/e2e/harness"
)

func TestMain(m *testing.M) {
	if err := harness.EnableWERDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "WER setup:", err)
		os.Exit(1)
	}
	code := m.Run()
	// Never leave the CI-only debugging policy or a running app behind.
	if err := harness.SetDebugPolicy(false); err != nil {
		fmt.Fprintln(os.Stderr, "debug policy:", err)
		code = 1
	}
	pf := os.Getenv("ProgramFiles")
	harness.EnsureQuit(pf + `\Ashgate\ashgate.exe`)
	os.Exit(code)
}

func mustSockets(t testing.TB, pids ...uint32) []harness.Sock {
	t.Helper()
	var socks []harness.Sock
	var err error
	if len(pids) == 0 {
		socks, err = harness.Sockets()
	} else {
		socks, err = harness.SocketsOf(pids...)
	}
	if err != nil {
		t.Fatalf("socket tables: %v", err)
	}
	return socks
}

func mustReadFile(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
