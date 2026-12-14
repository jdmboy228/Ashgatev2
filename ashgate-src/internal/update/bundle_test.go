package update

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBundleRollback(t *testing.T) {
	for _, mode := range []string{"success", "start failure", "missing second driver", "first install failure", "unchanged"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			dir, err := os.MkdirTemp(root, "stage")
			if err != nil {
				t.Fatal(err)
			}
			write := func(dir, name, data string) {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			check := func(name, want string) {
				t.Helper()
				b, e := os.ReadFile(filepath.Join(root, name))
				if want == "" && os.IsNotExist(e) {
					return
				}
				if e != nil || string(b) != want {
					t.Fatalf("%s got %q want %q (%v)", name, b, want, e)
				}
			}
			fresh := mode == "first install failure"
			if !fresh {
				write(root, "ashgate.exe", "old")
				write(root, driverNames[0], "oldDLL")
			}
			write(dir, "new.exe", "new")
			write(dir, driverNames[0], "newDLL")
			if mode != "missing second driver" {
				write(dir, driverNames[1], "newSYS")
			}
			if mode == "unchanged" {
				write(root, driverNames[1], "newSYS")
			}
			before, _ := os.Stat(filepath.Join(root, driverNames[1]))
			success := mode == "success" || mode == "unchanged"
			err = replaceBundle(dir, func() error {
				check("ashgate.exe", "new")
				check(driverNames[0], "newDLL")
				check(driverNames[1], "newSYS")
				if !success {
					return errors.New("startup")
				}
				return nil
			})
			if (err == nil) != success {
				t.Fatal(err)
			}
			switch {
			case success:
				check("ashgate.old.exe", "old")
				check("ashgate.exe", "new")
				if before != nil {
					after, e := os.Stat(filepath.Join(root, driverNames[1]))
					if e != nil || !os.SameFile(before, after) {
						t.Fatal("unchanged driver replaced")
					}
				}
			case fresh:
				check("ashgate.exe", "")
				check(driverNames[0], "")
				check(driverNames[1], "")
			default:
				check("ashgate.exe", "old")
				check(driverNames[0], "oldDLL")
				check(driverNames[1], "")
			}
		})
	}
}
