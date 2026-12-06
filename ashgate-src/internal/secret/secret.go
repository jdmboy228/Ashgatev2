// Package secret seals small values at rest. On Windows it uses DPAPI:
// user-scoped ("dpapi:") for legacy blobs and machine-scoped ("dpapi-lm:")
// for shared configuration readable by both the elevated GUI and LocalSystem.
package secret

import (
	"encoding/base64"
	"errors"
	"strings"
)

// entropy ties sealed values to Ashgate: another program must also know it
// to open them through DPAPI.
var (
	entropy        = []byte("ashgate/subscription/v1")
	machineEntropy = []byte("ashgate/config/v1")
)

// Seal returns plain encrypted for this user, as text for config.json.
func Seal(plain []byte) (string, error) {
	out, err := protect(plain, entropy, false)
	if err != nil {
		return "", err
	}
	return prefix + base64.StdEncoding.EncodeToString(out), nil
}

// SealMachine returns plain encrypted for this machine, as text for
// %ProgramData%\Ashgate\config.json, so both the elevated GUI and LocalSystem
// can open it.
func SealMachine(plain []byte) (string, error) {
	out, err := protect(plain, machineEntropy, true)
	if err != nil {
		return "", err
	}
	return machinePrefix + base64.StdEncoding.EncodeToString(out), nil
}

// Open reverses Seal and SealMachine.
func Open(sealed string) ([]byte, error) {
	if rest, ok := strings.CutPrefix(sealed, machinePrefix); ok {
		raw, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			return nil, errors.New("секрет повреждён")
		}
		return unprotect(raw, machineEntropy, true)
	}
	if rest, ok := strings.CutPrefix(sealed, prefix); ok {
		raw, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			return nil, errors.New("секрет повреждён")
		}
		return unprotect(raw, entropy, false)
	}
	return nil, errors.New("секрет сохранён в другом формате")
}

// IsSealed reports whether s carries one of Ashgate's sealed prefixes.
func IsSealed(s string) bool {
	return strings.HasPrefix(s, "dpapi:") ||
		strings.HasPrefix(s, "dpapi-lm:") ||
		strings.HasPrefix(s, "plain:") ||
		strings.HasPrefix(s, "plain-lm:")
}
