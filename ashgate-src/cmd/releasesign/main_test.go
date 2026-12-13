package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// syntheticKeyPair builds a deterministic synthetic Ed25519 test keypair from
// a fixed byte pattern (never generates real keys).
func syntheticKeyPair(marker byte) (seedB64, pubB64 string, pub ed25519.PublicKey) {
	seed := bytes.Repeat([]byte{marker}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub = priv.Public().(ed25519.PublicKey)
	return base64.StdEncoding.EncodeToString(seed), base64.StdEncoding.EncodeToString(pub), pub
}

func mapGetenv(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestCheckKeysSuccessAndFailures(t *testing.T) {
	seedA, pubA, _ := syntheticKeyPair(0x11)
	_, pubB, _ := syntheticKeyPair(0x22)
	fullPriv64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, ed25519.PrivateKeySize))

	t.Run("matching keys", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := run([]string{"check-keys"}, mapGetenv(map[string]string{
			envPrivateKey: seedA,
			envPublicKey:  pubA,
		}), &out, &errBuf)
		if err != nil {
			t.Fatalf("check-keys failed: %v", err)
		}
		if !strings.Contains(out.String(), pubA) {
			t.Fatalf("expected stdout to include public key %q, got %q", pubA, out.String())
		}
		if strings.Contains(out.String(), seedA) || strings.Contains(errBuf.String(), seedA) {
			t.Fatal("private key leaked into output")
		}
	})

	t.Run("mismatched public key", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := run([]string{"check-keys"}, mapGetenv(map[string]string{
			envPrivateKey: seedA,
			envPublicKey:  pubB,
		}), &out, &errBuf)
		if err == nil {
			t.Fatal("expected mismatch error, got nil")
		}
		if strings.Contains(err.Error(), seedA) {
			t.Fatalf("private key leaked in error: %v", err)
		}
	})

	cases := []struct {
		name string
		priv string
		pub  string
	}{
		{"missing private key", "", pubA},
		{"missing public key", seedA, ""},
		{"64-byte private key instead of 32-byte seed", fullPriv64, pubA},
		{"invalid private base64", "not-base64!!!", pubA},
		{"invalid public base64", seedA, "not-base64!!!"},
		{"multiline public key", seedA, pubA[:10] + "\n" + pubA[10:]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			err := run([]string{"check-keys"}, mapGetenv(map[string]string{
				envPrivateKey: tc.priv,
				envPublicKey:  tc.pub,
			}), &out, &errBuf)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.priv != "" && strings.Contains(err.Error(), tc.priv) {
				t.Fatalf("private key leaked in error: %v", err)
			}
		})
	}
}

func TestSignAndVerifyExactContract(t *testing.T) {
	seedB64, pubB64, pub := syntheticKeyPair(0x42)
	dir := t.TempDir()
	binPath := filepath.Join(dir, "ashgate.exe")
	payloadBytes := []byte("synthetic ashgate windows amd64 test binary payload\n")
	if err := os.WriteFile(binPath, payloadBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	tag := "v0.9.28"
	var out, errBuf bytes.Buffer
	err := run([]string{"sign", "-file", binPath, "-tag", tag}, mapGetenv(map[string]string{
		envPrivateKey: seedB64,
		envPublicKey:  pubB64,
	}), &out, &errBuf)
	if err != nil {
		t.Fatalf("sign failed: %v", err)
	}

	// Verify exact .sha256 format: lowercase hex + two spaces + ashgate.exe + LF.
	sumBytes, err := os.ReadFile(binPath + ".sha256")
	if err != nil {
		t.Fatalf("read .sha256: %v", err)
	}
	expectedDigest := sha256.Sum256(payloadBytes)
	expectedSumLine := hex.EncodeToString(expectedDigest[:]) + "  ashgate.exe\n"
	if string(sumBytes) != expectedSumLine {
		t.Fatalf(".sha256 mismatch:\ngot:  %q\nwant: %q", string(sumBytes), expectedSumLine)
	}
	if bytes.ContainsRune(sumBytes, '\r') {
		t.Fatal(".sha256 must use LF only, found CR")
	}

	// Independently verify Ed25519 signature over the exact contract payload:
	// UTF-8 "Ashgate windows-amd64 vX.Y.Z\n" + full .sha256 file including LF.
	sigRaw, err := os.ReadFile(binPath + ".sig")
	if err != nil {
		t.Fatalf("read .sig: %v", err)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(sigRaw)))
	if err != nil {
		t.Fatalf("decode .sig base64: %v", err)
	}
	if len(sig) != ed25519.SignatureSize {
		t.Fatalf("signature length = %d, want %d", len(sig), ed25519.SignatureSize)
	}
	contractMessage := append([]byte("Ashgate windows-amd64 "+tag+"\n"), sumBytes...)
	if !ed25519.Verify(pub, contractMessage, sig) {
		t.Fatal("independent Ed25519 verification against exact contract payload failed")
	}

	// Verify CLI subcommand succeeds with ONLY the public key (no private key in env).
	out.Reset()
	errBuf.Reset()
	err = run([]string{"verify", "-file", binPath, "-tag", tag}, mapGetenv(map[string]string{
		envPublicKey: pubB64,
	}), &out, &errBuf)
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
}

func TestVerifyRejectsTamperingAndBadFormats(t *testing.T) {
	seedB64, pubB64, _ := syntheticKeyPair(0x55)
	_, otherPubB64, _ := syntheticKeyPair(0x66)
	tag := "v1.2.3"

	makeSigned := func(t *testing.T) (dir, binPath string) {
		t.Helper()
		dir = t.TempDir()
		binPath = filepath.Join(dir, "ashgate.exe")
		if err := os.WriteFile(binPath, []byte("synthetic binary v1.2.3"), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if err := run([]string{"sign", "-file", binPath, "-tag", tag}, mapGetenv(map[string]string{
			envPrivateKey: seedB64,
			envPublicKey:  pubB64,
		}), &out, &errBuf); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return dir, binPath
	}

	t.Run("wrong tag", func(t *testing.T) {
		_, binPath := makeSigned(t)
		var out, errBuf bytes.Buffer
		if err := run([]string{"verify", "-file", binPath, "-tag", "v1.2.4"}, mapGetenv(map[string]string{
			envPublicKey: pubB64,
		}), &out, &errBuf); err == nil {
			t.Fatal("expected verify to reject wrong tag")
		}
	})

	t.Run("wrong public key", func(t *testing.T) {
		_, binPath := makeSigned(t)
		var out, errBuf bytes.Buffer
		if err := run([]string{"verify", "-file", binPath, "-tag", tag}, mapGetenv(map[string]string{
			envPublicKey: otherPubB64,
		}), &out, &errBuf); err == nil {
			t.Fatal("expected verify to reject wrong public key")
		}
	})

	t.Run("tampered binary", func(t *testing.T) {
		_, binPath := makeSigned(t)
		if err := os.WriteFile(binPath, []byte("tampered binary"), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if err := run([]string{"verify", "-file", binPath, "-tag", tag}, mapGetenv(map[string]string{
			envPublicKey: pubB64,
		}), &out, &errBuf); err == nil {
			t.Fatal("expected verify to reject tampered binary")
		}
	})

	t.Run("CRLF in sha256", func(t *testing.T) {
		_, binPath := makeSigned(t)
		sumBytes, err := os.ReadFile(binPath + ".sha256")
		if err != nil {
			t.Fatal(err)
		}
		crlf := bytes.ReplaceAll(sumBytes, []byte("\n"), []byte("\r\n"))
		if err := os.WriteFile(binPath+".sha256", crlf, 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if err := run([]string{"verify", "-file", binPath, "-tag", tag}, mapGetenv(map[string]string{
			envPublicKey: pubB64,
		}), &out, &errBuf); err == nil {
			t.Fatal("expected verify to reject CRLF .sha256")
		}
	})

	t.Run("uppercase hex in sha256", func(t *testing.T) {
		_, binPath := makeSigned(t)
		sumBytes, err := os.ReadFile(binPath + ".sha256")
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.SplitN(string(sumBytes), "  ", 2)
		upper := strings.ToUpper(parts[0]) + "  " + parts[1]
		if err := os.WriteFile(binPath+".sha256", []byte(upper), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if err := run([]string{"verify", "-file", binPath, "-tag", tag}, mapGetenv(map[string]string{
			envPublicKey: pubB64,
		}), &out, &errBuf); err == nil {
			t.Fatal("expected verify to reject uppercase hex .sha256")
		}
	})

	t.Run("corrupted signature", func(t *testing.T) {
		_, binPath := makeSigned(t)
		badSig := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x00}, ed25519.SignatureSize)) + "\n"
		if err := os.WriteFile(binPath+".sig", []byte(badSig), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if err := run([]string{"verify", "-file", binPath, "-tag", tag}, mapGetenv(map[string]string{
			envPublicKey: pubB64,
		}), &out, &errBuf); err == nil {
			t.Fatal("expected verify to reject corrupted signature")
		}
	})
}

func TestTagValidation(t *testing.T) {
	seedB64, pubB64, _ := syntheticKeyPair(0x77)
	dir := t.TempDir()
	binPath := filepath.Join(dir, "ashgate.exe")
	if err := os.WriteFile(binPath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	badTags := []string{"", "1.2.3", "v1.2", "v1.2.3.4", "v1.2.3-rc.1", "V1.2.3", "vv1.2.3", "v1.2.3\n"}
	for _, tag := range badTags {
		var out, errBuf bytes.Buffer
		err := run([]string{"sign", "-file", binPath, "-tag", tag}, mapGetenv(map[string]string{
			envPrivateKey: seedB64,
			envPublicKey:  pubB64,
		}), &out, &errBuf)
		if err == nil {
			t.Errorf("expected sign to reject invalid tag %q", tag)
		}
	}
}
