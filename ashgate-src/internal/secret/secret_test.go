package secret

import (
	"runtime"
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	s, err := Seal([]byte("https://sub.example.com/sub/token"))
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := "plain:"
	if runtime.GOOS == "windows" {
		wantPrefix = "dpapi:"
	}
	if !strings.HasPrefix(s, wantPrefix) {
		t.Fatalf("Seal prefix = %q, want %q", s, wantPrefix)
	}
	got, err := Open(s)
	if err != nil || string(got) != "https://sub.example.com/sub/token" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := Open("other:abc"); err == nil {
		t.Fatal("opened an unknown format")
	}
}

func TestSealMachineOpen(t *testing.T) {
	const msg = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443"
	s, err := SealMachine([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := "plain-lm:"
	if runtime.GOOS == "windows" {
		wantPrefix = "dpapi-lm:"
	}
	if !strings.HasPrefix(s, wantPrefix) {
		t.Fatalf("SealMachine prefix = %q, want %q", s, wantPrefix)
	}
	got, err := Open(s)
	if err != nil || string(got) != msg {
		t.Fatalf("%q %v", got, err)
	}

	// Empty payload round-trips cleanly.
	empty, err := SealMachine(nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotEmpty, err := Open(empty); err != nil || len(gotEmpty) != 0 {
		t.Fatalf("empty round-trip: %q %v", gotEmpty, err)
	}
}

func TestOpenRejectsCorruptAndPrefixSwap(t *testing.T) {
	for _, bad := range []string{
		"",
		"plaintext",
		"dpapi:not-valid-base64!!!",
		"dpapi-lm:not-valid-base64!!!",
		"plain:not-valid-base64!!!",
		"plain-lm:not-valid-base64!!!",
	} {
		if _, err := Open(bad); err == nil {
			t.Errorf("Open(%q) succeeded, want error", bad)
		}
	}

	// On Windows, tampering with the DPAPI payload or swapping the prefix
	// (different entropy) must fail CryptUnprotectData.
	if runtime.GOOS == "windows" {
		userBlob, err := Seal([]byte("secret-user"))
		if err != nil {
			t.Fatal(err)
		}
		machBlob, err := SealMachine([]byte("secret-machine"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open("dpapi-lm:" + strings.TrimPrefix(userBlob, "dpapi:")); err == nil {
			t.Error("opened user blob with machine prefix/entropy")
		}
		if _, err := Open("dpapi:" + strings.TrimPrefix(machBlob, "dpapi-lm:")); err == nil {
			t.Error("opened machine blob with user prefix/entropy")
		}
		// Flip last base64 character (or middle) to corrupt ciphertext.
		corrupt := machBlob[:len(machBlob)-6] + "AAAAAA"
		if corrupt == machBlob {
			corrupt = machBlob[:len(machBlob)-6] + "BBBBBB"
		}
		if _, err := Open(corrupt); err == nil {
			t.Error("opened tampered machine blob")
		}
	}
}

func TestIsSealed(t *testing.T) {
	for _, s := range []string{
		"dpapi:abc",
		"dpapi-lm:abc",
		"plain:abc",
		"plain-lm:abc",
	} {
		if !IsSealed(s) {
			t.Errorf("IsSealed(%q) = false, want true", s)
		}
	}
	for _, s := range []string{
		"",
		"hunter2",
		"vless://uuid@host:443",
		"dpapi",
		"dpapi-lm",
		"other:abc",
	} {
		if IsSealed(s) {
			t.Errorf("IsSealed(%q) = true, want false", s)
		}
	}
}
