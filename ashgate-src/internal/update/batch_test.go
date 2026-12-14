package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func batchSource(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "tools", "update.bat"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func TestBatchPublicKey(t *testing.T) {
	script := batchSource(t)
	pins := regexp.MustCompile(`(?m)^const publicKey = "([^"]+)"$`).FindAllStringSubmatch(script, -1)
	if len(pins) != 1 || pins[0][1] != PublicKey {
		t.Fatal("BAT and Go must pin the same release key")
	}
	raw, err := base64.StdEncoding.DecodeString(PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		t.Fatal("invalid Ed25519 public key")
	}
	// The release workflow checks its signing configuration against the pins.
	// Neither client loads its key from this variable.
	if expected, ok := os.LookupEnv("ASHGATE_UPDATE_PUBLIC_KEY"); ok && strings.TrimSpace(expected) != PublicKey {
		t.Fatal("configured release key does not match the client pins")
	}
	if strings.Contains(strings.ToUpper(script), "ASHGATE_UPDATE_PUBLIC_KEY") {
		t.Fatal("BAT must ignore external keys")
	}
}
