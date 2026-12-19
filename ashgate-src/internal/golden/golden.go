// Package golden compares JSON snapshots in the calling package's testdata.
// Review the diff after regenerating with go test ./path/to/package -update.
package golden

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "regenerate golden JSON files")

// Check compares value with testdata/golden/<name>.json. Name is a single
// filename stem. The optional replacements apply only to the actual value.
func Check(t testing.TB, name string, value any, replacements ...Replacement) {
	t.Helper()
	if err := check(name, value, *update, replacements...); err != nil {
		t.Fatalf("golden %q: %v", name, err)
	}
}

// Replacement matches a complete JSON scalar, never a key or substring.
type Replacement struct{ from, to any }

// Replace substitutes every occurrence of a concrete scalar with another
// scalar, e.g. Replace(tmpDir, "<tmp>"), Replace(port, 0), or
// Replace(startedAt, "<timestamp>"). For embedded values pass the full URL
// or path. Pass timestamps in the same representation as in the snapshot.
func Replace(from, to any) Replacement { return Replacement{from, to} }

func check(name string, value any, write bool, replacements ...Replacement) error {
	if !filepath.IsLocal(name) || name == "." || strings.ContainsAny(name, "/\\:") {
		return fmt.Errorf("expected a single local filename stem")
	}
	path := filepath.Join("testdata", "golden", name+".json")
	actual, err := canonical(value, replacements...)
	if err != nil {
		return err
	}
	if write {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		return os.WriteFile(path, actual, 0644)
	}
	expected, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return fmt.Errorf("%w (use -update to create)", err)
	}
	if err != nil {
		return err
	}
	// Git may check out text files with CRLF on Windows.
	expected = bytes.ReplaceAll(expected, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(expected, actual) {
		return fmt.Errorf("%s differs (-want +got), use -update to regenerate:\n%s", path, diff(expected, actual))
	}
	return nil
}

// Round-trip custom marshalers and structs through maps for sorted keys.
// UseNumber preserves large integers and the spelling of JSON numbers.
func decode(value any) (any, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var result any
	err = d.Decode(&result)
	return result, err
}

func canonical(value any, replacements ...Replacement) ([]byte, error) {
	root, err := decode(value)
	if err != nil {
		return nil, err
	}
	rules := make(map[any]any)
	for _, r := range replacements {
		from, err := scalar(r.from)
		if err != nil {
			return nil, err
		}
		to, err := scalar(r.to)
		if err != nil {
			return nil, err
		}
		if _, ok := rules[from]; ok {
			return nil, fmt.Errorf("duplicate replacement for %v", from)
		}
		rules[from] = to
	}
	if len(rules) > 0 {
		root = normalize(root, rules)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	err = enc.Encode(root)
	return buf.Bytes(), err
}

func scalar(v any) (any, error) {
	x, err := decode(v)
	if err != nil {
		return nil, err
	}
	switch x.(type) {
	case []any, map[string]any:
		return nil, fmt.Errorf("replacement requires JSON scalars")
	}
	return x, nil
}

func normalize(v any, rules map[any]any) any {
	switch x := v.(type) {
	case []any:
		for i, item := range x {
			x[i] = normalize(item, rules)
		}
	case map[string]any:
		for k, item := range x {
			x[k] = normalize(item, rules)
		}
	default:
		if replacement, ok := rules[v]; ok {
			return replacement
		}
	}
	return v
}

// Show the first differing line with nearby context even for large files.
func diff(want, got []byte) string {
	a, b := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	var out strings.Builder
	fmt.Fprintf(&out, "@@ line %d @@\n", i+1)
	for _, line := range a[max(0, i-2):i] {
		fmt.Fprintf(&out, "  %s\n", line)
	}
	show := func(prefix string, lines []string) {
		if i == len(lines) {
			fmt.Fprintf(&out, "%s <EOF>\n", prefix)
			return
		}
		for _, line := range lines[i:min(i+3, len(lines))] {
			fmt.Fprintf(&out, "%s %s\n", prefix, line)
		}
	}
	show("-", a)
	show("+", b)
	return out.String()
}
