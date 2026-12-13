package update

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceAndRollback(t *testing.T) {
	for _, fail := range []bool{false, true} {
		root := t.TempDir()
		stage, err := os.MkdirTemp(root, "stage & % ! ' ")
		if err != nil {
			t.Fatal(err)
		}
		live := filepath.Join(root, "ashgate.exe")
		backup := filepath.Join(root, "ashgate.old.exe")
		for p, s := range map[string]string{live: "old", backup: "stale", filepath.Join(stage, "new.exe"): "new"} {
			if err := os.WriteFile(p, []byte(s), 0600); err != nil {
				t.Fatal(err)
			}
		}
		check := func(p, s string) {
			b, e := os.ReadFile(p)
			if e != nil || string(b) != s {
				t.Fatalf("%s got %q %v", p, b, e)
			}
		}
		err = replace(stage, func() error {
			check(live, "new")
			check(backup, "old")
			if fail {
				return errors.New("startup failed")
			}
			return nil
		})
		if (err != nil) != fail {
			t.Fatal(err)
		}
		if fail {
			check(live, "old")
		} else {
			check(live, "new")
			check(backup, "old")
		}
	}
}
