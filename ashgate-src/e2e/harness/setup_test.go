//go:build windows && e2e

package harness

import (
	"errors"
	"os/exec"
	"testing"
)

func TestClientResult(t *testing.T) {
	refusal := exec.Command("cmd.exe", "/d", "/c", "exit 1").Run()
	for _, tc := range []struct {
		name, out string
		runErr    error
		valid, ok bool
	}{
		{"success", `{"ok":true}`, nil, true, true},
		{"refused", `{"ok":false,"error":"refused"}`, refusal, true, false},
		{"launch", `{"ok":false}`, errors.New("launch failed"), false, false},
		{"malformed", "{", refusal, false, false},
		{"missing status", "{}", refusal, false, false},
		{"wrong exit", `{"ok":true}`, refusal, false, false},
		{"unknown command", `{"ok":false,"error":"unknown command test"}`, refusal, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := clientResult([]byte(tc.out), tc.runErr)
			if (err == nil) != tc.valid || r.OK != tc.ok {
				t.Fatalf("result %s, error %v", r, err)
			}
		})
	}
}
