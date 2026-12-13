// Command releasesign validates Ashgate Windows release Ed25519 keys,
// creates ashgate.exe.sha256 and ashgate.exe.sig, and verifies release
// artifacts against the public key.
//
// It never generates private keys. Keys are supplied via environment variables:
//
//	ASHGATE_UPDATE_PRIVATE_KEY  base64-encoded 32-byte Ed25519 seed (check-keys, sign)
//	ASHGATE_UPDATE_PUBLIC_KEY   base64-encoded 32-byte raw Ed25519 public key
//
// Usage:
//
//	releasesign check-keys [-pub BASE64]
//	releasesign sign   -file PATH -tag vX.Y.Z [-name ashgate.exe] [-sha256-out PATH] [-sig-out PATH] [-pub BASE64]
//	releasesign verify -file PATH -tag vX.Y.Z [-name ashgate.exe] [-sha256 PATH] [-sig PATH] [-pub BASE64]
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	envPrivateKey = "ASHGATE_UPDATE_PRIVATE_KEY"
	envPublicKey  = "ASHGATE_UPDATE_PUBLIC_KEY"

	signDomainPrefix = "Ashgate windows-amd64 "
	maxMetadataBytes = 1024
)

var (
	tagPattern        = regexp.MustCompile(`^v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$`)
	sha256LinePattern = regexp.MustCompile(`^([0-9a-f]{64})  ([^\r\n/\\\s]+)\n$`)
)

func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "releasesign:", err)
		os.Exit(1)
	}
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing subcommand (expected check-keys, sign, or verify)")
	}

	switch args[0] {
	case "check-keys":
		return runCheckKeys(args[1:], getenv, stdout, stderr)
	case "sign":
		return runSign(args[1:], getenv, stdout, stderr)
	case "verify":
		return runVerify(args[1:], getenv, stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q (expected check-keys, sign, or verify)", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  releasesign check-keys [-pub BASE64]")
	fmt.Fprintln(w, "  releasesign sign   -file PATH -tag vX.Y.Z [-name ashgate.exe] [-sha256-out PATH] [-sig-out PATH] [-pub BASE64]")
	fmt.Fprintln(w, "  releasesign verify -file PATH -tag vX.Y.Z [-name ashgate.exe] [-sha256 PATH] [-sig PATH] [-pub BASE64]")
}

func runCheckKeys(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("check-keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pubFlag := fs.String("pub", "", "base64-encoded 32-byte raw Ed25519 public key (defaults to "+envPublicKey+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	pubB64 := resolvePublicKey(*pubFlag, getenv)
	priv, pub, err := loadVerifiedKeyPair(getenv(envPrivateKey), pubB64)
	if err != nil {
		return err
	}
	defer clear(priv)

	fmt.Fprintf(stdout, "keys verified (public key: %s)\n", base64.StdEncoding.EncodeToString(pub))
	return nil
}

func runSign(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "path to release binary (required)")
	tag := fs.String("tag", "", "release tag in vX.Y.Z format (required)")
	name := fs.String("name", "", "filename recorded in .sha256 (defaults to basename of -file)")
	sha256Out := fs.String("sha256-out", "", "output path for .sha256 file (defaults to <file>.sha256)")
	sigOut := fs.String("sig-out", "", "output path for .sig file (defaults to <file>.sig)")
	pubFlag := fs.String("pub", "", "base64-encoded 32-byte raw Ed25519 public key (defaults to "+envPublicKey+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	if err := validateSignInputs(*filePath, *tag); err != nil {
		return err
	}
	assetName := *name
	if assetName == "" {
		assetName = filepath.Base(*filePath)
	}
	if err := validateAssetName(assetName); err != nil {
		return err
	}

	pubB64 := resolvePublicKey(*pubFlag, getenv)
	priv, pub, err := loadVerifiedKeyPair(getenv(envPrivateKey), pubB64)
	if err != nil {
		return err
	}
	defer clear(priv)

	digestHex, err := fileSHA256Hex(*filePath)
	if err != nil {
		return err
	}

	sha256Content := formatSHA256(digestHex, assetName)
	payload := buildSignedPayload(*tag, sha256Content)
	sig := ed25519.Sign(priv, payload)
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("internal error: generated signature failed self-verification")
	}
	sigContent := []byte(base64.StdEncoding.EncodeToString(sig) + "\n")

	sumPath := *sha256Out
	if sumPath == "" {
		sumPath = *filePath + ".sha256"
	}
	sigPath := *sigOut
	if sigPath == "" {
		sigPath = *filePath + ".sig"
	}

	if err := os.WriteFile(sumPath, sha256Content, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", sumPath, err)
	}
	if err := os.WriteFile(sigPath, sigContent, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", sigPath, err)
	}

	fmt.Fprintf(stdout, "signed %s (%s) -> %s, %s\n", assetName, *tag, sumPath, sigPath)
	return nil
}

func runVerify(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "path to release binary (required)")
	tag := fs.String("tag", "", "release tag in vX.Y.Z format (required)")
	name := fs.String("name", "", "expected filename inside .sha256 (defaults to basename of -file)")
	sha256Path := fs.String("sha256", "", "path to .sha256 file (defaults to <file>.sha256)")
	sigPath := fs.String("sig", "", "path to .sig file (defaults to <file>.sig)")
	pubFlag := fs.String("pub", "", "base64-encoded 32-byte raw Ed25519 public key (defaults to "+envPublicKey+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	if err := validateSignInputs(*filePath, *tag); err != nil {
		return err
	}
	assetName := *name
	if assetName == "" {
		assetName = filepath.Base(*filePath)
	}
	if err := validateAssetName(assetName); err != nil {
		return err
	}

	pub, err := decodePublicKey(resolvePublicKey(*pubFlag, getenv))
	if err != nil {
		return err
	}

	sumFile := *sha256Path
	if sumFile == "" {
		sumFile = *filePath + ".sha256"
	}
	sigFile := *sigPath
	if sigFile == "" {
		sigFile = *filePath + ".sig"
	}

	sha256Content, err := readSmallFile(sumFile, maxMetadataBytes)
	if err != nil {
		return err
	}
	expectedHex, recordedName, err := parseSHA256(sha256Content)
	if err != nil {
		return fmt.Errorf("%s: %w", sumFile, err)
	}
	if recordedName != assetName {
		return fmt.Errorf("%s: filename %q does not match expected %q", sumFile, recordedName, assetName)
	}

	sigRaw, err := readSmallFile(sigFile, maxMetadataBytes)
	if err != nil {
		return err
	}
	sig, err := decodeSignature(string(sigRaw))
	if err != nil {
		return fmt.Errorf("%s: %w", sigFile, err)
	}

	payload := buildSignedPayload(*tag, sha256Content)
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("Ed25519 signature verification failed")
	}

	actualHex, err := fileSHA256Hex(*filePath)
	if err != nil {
		return err
	}
	if actualHex != expectedHex {
		return fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", *filePath, actualHex, expectedHex)
	}

	fmt.Fprintf(stdout, "verified %s (%s, sha256=%s)\n", assetName, *tag, actualHex)
	return nil
}

func resolvePublicKey(flagVal string, getenv func(string) string) string {
	if flagVal != "" {
		return flagVal
	}
	return getenv(envPublicKey)
}

func validateSignInputs(filePath, tag string) error {
	if strings.TrimSpace(filePath) == "" {
		return errors.New("-file is required")
	}
	if !tagPattern.MatchString(tag) {
		return fmt.Errorf("invalid tag %q: expected exact vX.Y.Z format", tag)
	}
	return nil
}

func validateAssetName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\ `+"\t\r\n") {
		return fmt.Errorf("invalid asset name %q", name)
	}
	return nil
}

func loadVerifiedKeyPair(privSeedB64, pubB64 string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	seed, err := decodeFixedBase64(privSeedB64, ed25519.SeedSize, envPrivateKey)
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed)

	expectedPub, err := decodePublicKey(pubB64)
	if err != nil {
		return nil, nil, err
	}

	priv := ed25519.NewKeyFromSeed(seed)
	derivedPub := priv.Public().(ed25519.PublicKey)
	if subtle.ConstantTimeCompare(derivedPub, expectedPub) != 1 {
		clear(priv)
		return nil, nil, fmt.Errorf("%s does not match %s", envPrivateKey, envPublicKey)
	}
	return priv, expectedPub, nil
}

func decodePublicKey(pubB64 string) (ed25519.PublicKey, error) {
	raw, err := decodeFixedBase64(pubB64, ed25519.PublicKeySize, envPublicKey)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(raw), nil
}

func decodeSignature(sigB64 string) ([]byte, error) {
	return decodeFixedBase64(sigB64, ed25519.SignatureSize, "signature")
}

// decodeFixedBase64 strictly decodes a single-line standard base64 string and
// checks that it decodes to wantBytes raw bytes. Error messages never include
// the input string so private key material cannot leak into logs.
func decodeFixedBase64(raw string, wantBytes int, label string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%s is empty", label)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return nil, fmt.Errorf("%s must be a single-line standard base64 string", label)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%s is not valid standard base64", label)
	}
	if len(decoded) != wantBytes {
		clear(decoded)
		return nil, fmt.Errorf("%s decoded to %d bytes, want %d bytes", label, len(decoded), wantBytes)
	}
	return decoded, nil
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func formatSHA256(digestHex, assetName string) []byte {
	return []byte(fmt.Sprintf("%s  %s\n", digestHex, assetName))
}

func parseSHA256(content []byte) (digestHex, assetName string, err error) {
	if len(content) == 0 {
		return "", "", errors.New("empty .sha256 file")
	}
	m := sha256LinePattern.FindSubmatch(content)
	if m == nil {
		return "", "", errors.New("invalid .sha256 format (expected 64 lowercase hex + two spaces + filename + LF)")
	}
	return string(m[1]), string(m[2]), nil
}

func buildSignedPayload(tag string, sha256Content []byte) []byte {
	prefix := signDomainPrefix + tag + "\n"
	out := make([]byte, 0, len(prefix)+len(sha256Content))
	out = append(out, prefix...)
	out = append(out, sha256Content...)
	return out
}

func readSmallFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds maximum size of %d bytes", path, maxBytes)
	}
	return data, nil
}
