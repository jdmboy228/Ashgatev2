package main

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const syntheticDelegated = `
# RIPE NCC synthetic test data
2|ripencc|20261201|10|20000101|20261201|+0000
ripencc|*|ipv4|*|5|summary
ripencc|DE|ipv4|1.2.3.0|256|20200101|allocated|uuid-de
ripencc|RU|asn|12345|1|20100101|allocated|uuid-asn
ripencc|RU|ipv4|10.0.0.0|256|20200101|available
ripencc|RU|ipv4|10.0.1.0|256|20200101|reserved
# Non-power-of-two IPv4 count (768 = 3 * 256) plus overlapping/adjacent ranges:
ripencc|RU|ipv4|77.88.1.0|768|20070411|allocated|opaque-1
ripencc|RU|ipv4|77.88.0.0|256|20070411|assigned
ripencc|RU|ipv4|77.88.2.0|512|20070411|allocated
ripencc|RU|ipv4|95.163.0.10|3|20090218|assigned
# IPv6 with adjacent prefixes and single /128:
ripencc|RU|ipv6|2a02:6b8:1::|48|20090925|allocated|opaque-v6
ripencc|RU|ipv6|2a02:6b8::|48|20090925|assigned
ripencc|RU|ipv6|2a02:6b9::42|128|20090925|assigned
`

func TestParseAndMergeDelegated(t *testing.T) {
	v4, v6, err := parseDelegated(strings.NewReader(syntheticDelegated))
	if err != nil {
		t.Fatalf("parseDelegated failed: %v", err)
	}
	v4 = mergeV4(v4)
	v6 = mergeV6(v6)

	// Expected merged v4:
	// 77.88.0.0/24 (0..255) + 77.88.1.0+768 (256..1023) + 77.88.2.0+512 (512..1023) => 77.88.0.0..77.88.3.255
	// 95.163.0.10..95.163.0.12
	if len(v4) != 2 {
		t.Fatalf("got %d v4 ranges, want 2: %+v", len(v4), v4)
	}
	if v4[0].start != 0x4d580000 || v4[0].end != 0x4d5803ff {
		t.Errorf("v4[0] = [%08x, %08x], want [4d580000, 4d5803ff]", v4[0].start, v4[0].end)
	}
	if v4[1].start != 0x5fa3000a || v4[1].end != 0x5fa3000c {
		t.Errorf("v4[1] = [%08x, %08x], want [5fa3000a, 5fa3000c]", v4[1].start, v4[1].end)
	}
	if got := totalV4IPs(v4); got != 1024+3 {
		t.Errorf("totalV4IPs = %d, want 1027", got)
	}

	// Expected merged v6:
	// 2a02:6b8::/48 + 2a02:6b8:1::/48 => 2a02:6b8::0 .. 2a02:6b8:1:ffff:ffff:ffff:ffff:ffff
	// 2a02:6b9::42/128
	if len(v6) != 2 {
		t.Fatalf("got %d v6 ranges, want 2: %+v", len(v6), v6)
	}
	if v6[0].start.hi != 0x2a0206b800000000 || v6[0].start.lo != 0 ||
		v6[0].end.hi != 0x2a0206b80001ffff || v6[0].end.lo != ^uint64(0) {
		t.Errorf("unexpected v6[0]: %+v", v6[0])
	}
	if v6[1].start != v6[1].end || v6[1].start.hi != 0x2a0206b900000000 || v6[1].start.lo != 0x42 {
		t.Errorf("unexpected v6[1]: %+v", v6[1])
	}
}

func TestRunInputAndHTTP(t *testing.T) {
	dir := t.TempDir()
	inputFile := filepath.Join(dir, "delegated.txt")
	if err := os.WriteFile(inputFile, []byte(syntheticDelegated), 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}

	outDir := filepath.Join(dir, "out")
	var logBuf bytes.Buffer
	if err := run(inputFile, "", outDir, &logBuf); err != nil {
		t.Fatalf("run(-input) failed: %v", err)
	}
	if !strings.Contains(logBuf.String(), "2 ranges, 1027 IPs") {
		t.Errorf("unexpected log output: %s", logBuf.String())
	}

	v4Raw, err := os.ReadFile(filepath.Join(outDir, "ru_v4.bin"))
	if err != nil {
		t.Fatalf("read ru_v4.bin: %v", err)
	}
	if len(v4Raw) != 16 {
		t.Fatalf("len(ru_v4.bin) = %d, want 16", len(v4Raw))
	}
	if got := binary.BigEndian.Uint32(v4Raw[0:4]); got != 0x4d580000 {
		t.Errorf("first v4 start = %08x, want 4d580000", got)
	}

	v6Raw, err := os.ReadFile(filepath.Join(outDir, "ru_v6.bin"))
	if err != nil {
		t.Fatalf("read ru_v6.bin: %v", err)
	}
	if len(v6Raw) != 64 {
		t.Fatalf("len(ru_v6.bin) = %d, want 64", len(v6Raw))
	}

	// Test HTTP path with local test server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(syntheticDelegated))
	}))
	defer srv.Close()

	httpOutDir := filepath.Join(dir, "http-out")
	logBuf.Reset()
	if err := run("", srv.URL, httpOutDir, &logBuf); err != nil {
		t.Fatalf("run(-url) failed: %v", err)
	}
	v4HTTP, err := os.ReadFile(filepath.Join(httpOutDir, "ru_v4.bin"))
	if err != nil || !bytes.Equal(v4HTTP, v4Raw) {
		t.Fatalf("HTTP output mismatch: err=%v", err)
	}
}
