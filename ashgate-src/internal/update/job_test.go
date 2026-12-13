package update

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestJobCheckedInvalidatesStagedVersion(t *testing.T) {
	for _, next := range []Result{{Latest: "2", Available: true, Installable: true}, {}} {
		dir := t.TempDir()
		j := Job{version: "1", dir: dir, digest: "hash", status: Status{Phase: "ready", Version: "1"}}
		j.Checked(Result{Latest: "1", Available: true, Installable: true})
		if s, err := j.Start(context.Background(), "1"); err != nil || s.Phase != "ready" {
			t.Fatalf("same release: %+v %v", s, err)
		}
		j.Checked(next)
		if _, err := os.Stat(dir); !os.IsNotExist(err) || j.digest != "" || j.dir != "" {
			t.Fatal("old stage retained")
		}
		if _, err := j.Start(context.Background(), "1"); !errors.Is(err, errVersionChanged) {
			t.Fatal(err)
		}
		for _, v := range []string{"1", "2", ""} {
			if _, err := j.Apply(v, func(string, string) error { t.Fatal("stale apply"); return nil }); err == nil {
				t.Fatal("expected rejection")
			}
		}
	}
}

func TestJobRecheckDuringDownloadAndApply(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j := Job{version: "1", cancel: cancel, status: Status{Phase: "downloading", Version: "1"}}
	next := Result{Latest: "2", Available: true, Installable: true}
	j.Checked(next)
	if ctx.Err() == nil {
		t.Fatal("old download not cancelled")
	}
	if _, err := j.Start(context.Background(), "2"); !errors.Is(err, errVersionChanged) {
		t.Fatal("reused old download")
	}
	ready := Job{version: "1", dir: t.TempDir(), digest: "hash", status: Status{Phase: "ready", Version: "1"}}
	if _, err := ready.Apply("2", nil); !errors.Is(err, errVersionChanged) {
		t.Fatal(err)
	}
	status, err := ready.Apply("1", func(dir, digest string) error {
		if ready.Checked(next) == nil {
			t.Fatal("advertised another version during apply")
		}
		if _, e := os.Stat(dir); e != nil || digest != "hash" {
			t.Fatal("active stage invalidated")
		}
		return nil
	})
	if err != nil || status.Version != "1" || status.Phase != "applying" {
		t.Fatalf("%+v %v", status, err)
	}
}
