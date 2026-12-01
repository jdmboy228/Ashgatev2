// Command gen downloads RIPE NCC Extended Delegated Statistics for RU and
// generates the compact binary range tables ru_v4.bin and ru_v6.bin.
package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const defaultRIPEURL = "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"

type v4Range struct {
	start uint32
	end   uint32
}

type uint128 struct {
	hi uint64
	lo uint64
}

type v6Range struct {
	start uint128
	end   uint128
}

func main() {
	var (
		inputPath = flag.String("input", "", "optional path to a local delegated-ripencc-extended file instead of downloading")
		outDir    = flag.String("out", ".", "output directory for ru_v4.bin and ru_v6.bin")
		sourceURL = flag.String("url", defaultRIPEURL, "RIPE NCC delegated statistics URL")
	)
	flag.Parse()

	if err := run(*inputPath, *sourceURL, *outDir, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "rubypass/gen: %v\n", err)
		os.Exit(1)
	}
}

func run(inputPath, sourceURL, outDir string, logOut io.Writer) error {
	var r io.ReadCloser
	if inputPath != "" {
		f, err := os.Open(inputPath)
		if err != nil {
			return fmt.Errorf("open input %q: %w", inputPath, err)
		}
		r = f
	} else {
		client := &http.Client{Timeout: 60 * time.Second}
		req, err := http.NewRequest(http.MethodGet, sourceURL, nil)
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("User-Agent", "ashgate-rubypass-gen/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("download %q: %w", sourceURL, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return fmt.Errorf("download %q: HTTP %s", sourceURL, resp.Status)
		}
		r = resp.Body
	}
	defer r.Close()

	v4, v6, err := parseDelegated(r)
	if err != nil {
		return err
	}
	v4 = mergeV4(v4)
	v6 = mergeV6(v6)

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create output dir %q: %w", outDir, err)
	}
	if err := writeAtomic(filepath.Join(outDir, "ru_v4.bin"), encodeV4(v4)); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(outDir, "ru_v6.bin"), encodeV6(v6)); err != nil {
		return err
	}

	fmt.Fprintf(logOut, "wrote ru_v4.bin: %d ranges, %d IPs\n", len(v4), totalV4IPs(v4))
	fmt.Fprintf(logOut, "wrote ru_v6.bin: %d ranges, %s IPs\n", len(v6), totalV6IPs(v6).String())
	return nil
}

func parseDelegated(r io.Reader) ([]v4Range, []v6Range, error) {
	scanner := bufio.NewScanner(r)
	// Allow long lines safely.
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	var v4 []v4Range
	var v6 []v6Range
	lineNo := 0

	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) < 7 {
			continue
		}
		registry, cc, typ, startStr, valStr, _, status := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]
		if registry != "ripencc" || cc != "RU" {
			continue
		}
		if status != "allocated" && status != "assigned" {
			continue
		}

		switch typ {
		case "ipv4":
			addr, err := netip.ParseAddr(startStr)
			if err != nil || !addr.Is4() {
				return nil, nil, fmt.Errorf("line %d: invalid IPv4 address %q", lineNo, startStr)
			}
			count, err := strconv.ParseUint(valStr, 10, 64)
			if err != nil || count == 0 {
				return nil, nil, fmt.Errorf("line %d: invalid IPv4 count %q", lineNo, valStr)
			}
			b := addr.As4()
			start := binary.BigEndian.Uint32(b[:])
			end64 := uint64(start) + count - 1
			if end64 > uint64(^uint32(0)) {
				return nil, nil, fmt.Errorf("line %d: IPv4 range %s+%d overflows", lineNo, startStr, count)
			}
			v4 = append(v4, v4Range{start: start, end: uint32(end64)})

		case "ipv6":
			addr, err := netip.ParseAddr(startStr)
			if err != nil || !addr.Is6() {
				return nil, nil, fmt.Errorf("line %d: invalid IPv6 address %q", lineNo, startStr)
			}
			prefixLen, err := strconv.Atoi(valStr)
			if err != nil || prefixLen < 0 || prefixLen > 128 {
				return nil, nil, fmt.Errorf("line %d: invalid IPv6 prefix length %q", lineNo, valStr)
			}
			p := netip.PrefixFrom(addr, prefixLen).Masked()
			startBytes := p.Addr().As16()
			start := uint128{
				hi: binary.BigEndian.Uint64(startBytes[:8]),
				lo: binary.BigEndian.Uint64(startBytes[8:]),
			}
			end := ipv6RangeEnd(start, prefixLen)
			v6 = append(v6, v6Range{start: start, end: end})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan delegated stats: %w", err)
	}
	if len(v4) == 0 && len(v6) == 0 {
		return nil, nil, errors.New("no RU IPv4 or IPv6 ranges found in input")
	}
	return v4, v6, nil
}

func ipv6RangeEnd(start uint128, prefixLen int) uint128 {
	hostBits := 128 - prefixLen
	var mask uint128
	switch {
	case hostBits == 128:
		mask = uint128{hi: ^uint64(0), lo: ^uint64(0)}
	case hostBits >= 64:
		mask = uint128{hi: (uint64(1) << (hostBits - 64)) - 1, lo: ^uint64(0)}
	case hostBits > 0:
		mask = uint128{hi: 0, lo: (uint64(1) << hostBits) - 1}
	}
	return uint128{hi: start.hi | mask.hi, lo: start.lo | mask.lo}
}

func mergeV4(ranges []v4Range) []v4Range {
	if len(ranges) <= 1 {
		return ranges
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})
	out := ranges[:1]
	for _, r := range ranges[1:] {
		last := &out[len(out)-1]
		if r.start <= last.end || (last.end != ^uint32(0) && last.end+1 == r.start) {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			out = append(out, r)
		}
	}
	return out
}

func mergeV6(ranges []v6Range) []v6Range {
	if len(ranges) <= 1 {
		return ranges
	}
	sort.Slice(ranges, func(i, j int) bool {
		if c := cmp128(ranges[i].start, ranges[j].start); c != 0 {
			return c < 0
		}
		return cmp128(ranges[i].end, ranges[j].end) < 0
	})
	out := ranges[:1]
	for _, r := range ranges[1:] {
		last := &out[len(out)-1]
		adjacent := !isMax128(last.end) && addOne128(last.end) == r.start
		if cmp128(r.start, last.end) <= 0 || adjacent {
			if cmp128(r.end, last.end) > 0 {
				last.end = r.end
			}
		} else {
			out = append(out, r)
		}
	}
	return out
}

func encodeV4(ranges []v4Range) []byte {
	buf := make([]byte, len(ranges)*8)
	for i, r := range ranges {
		off := i * 8
		binary.BigEndian.PutUint32(buf[off:off+4], r.start)
		binary.BigEndian.PutUint32(buf[off+4:off+8], r.end)
	}
	return buf
}

func encodeV6(ranges []v6Range) []byte {
	buf := make([]byte, len(ranges)*32)
	for i, r := range ranges {
		off := i * 32
		binary.BigEndian.PutUint64(buf[off:off+8], r.start.hi)
		binary.BigEndian.PutUint64(buf[off+8:off+16], r.start.lo)
		binary.BigEndian.PutUint64(buf[off+16:off+24], r.end.hi)
		binary.BigEndian.PutUint64(buf[off+24:off+32], r.end.lo)
	}
	return buf
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	tmp, err := os.CreateTemp(dir, base+".tmp.*")
	if err != nil {
		return fmt.Errorf("create temp file for %q: %w", path, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file for %q: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file for %q: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename %q -> %q: %w", tmpName, path, err)
	}
	cleanup = false
	return nil
}

func totalV4IPs(ranges []v4Range) uint64 {
	var total uint64
	for _, r := range ranges {
		total += uint64(r.end) - uint64(r.start) + 1
	}
	return total
}

func totalV6IPs(ranges []v6Range) *big.Int {
	total := new(big.Int)
	one := big.NewInt(1)
	for _, r := range ranges {
		s := uint128ToBig(r.start)
		e := uint128ToBig(r.end)
		diff := new(big.Int).Sub(e, s)
		diff.Add(diff, one)
		total.Add(total, diff)
	}
	return total
}

func uint128ToBig(v uint128) *big.Int {
	b := new(big.Int).SetUint64(v.hi)
	b.Lsh(b, 64)
	lo := new(big.Int).SetUint64(v.lo)
	return b.Or(b, lo)
}

func cmp128(a, b uint128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func addOne128(a uint128) uint128 {
	lo := a.lo + 1
	hi := a.hi
	if lo == 0 {
		hi++
	}
	return uint128{hi: hi, lo: lo}
}

func isMax128(a uint128) bool {
	return a.hi == ^uint64(0) && a.lo == ^uint64(0)
}
