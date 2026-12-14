package windivert

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestEmbeddedRelease(t *testing.T) {
	for i, want := range []string{"c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2", "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"} {
		if fmt.Sprintf("%x", assets[i].digest) != want {
			t.Fatal(assets[i].name)
		}
	}
}

func TestSelectVerifiedPair(t *testing.T) {
	dir := t.TempDir()
	if err := Stage(dir); err != nil {
		t.Fatal(err)
	}
	good := func(string) bool { return true }
	bad := func(string) bool { return false }
	check := func(tree, file func(string) bool, want string) {
		t.Helper()
		got, err := selectPair(dir, tree, file, func() (string, error) { return "cache", nil })
		if err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	check(good, good, dir)
	check(bad, good, "cache")
	check(good, bad, "cache")
	for _, a := range assets {
		p := filepath.Join(dir, a.name)
		b := append([]byte(nil), a.data...)
		b[0] ^= 1
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		check(good, good, "cache")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		check(good, good, "cache")
		if err := a.write(p); err != nil {
			t.Fatal(err)
		}
	}
}
