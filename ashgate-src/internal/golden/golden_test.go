package golden

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	t.Chdir(t.TempDir())
	path := filepath.Join("testdata", "golden", "sample.json")
	const want = "{\n  \"a\": 18446744073709551615,\n  \"z\": [\n    true,\n    false\n  ]\n}\n"
	value := json.RawMessage(`{"z":[true,false],"a":18446744073709551615}`)
	if err := check("sample", value, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	if err := check("sample", value, true); err != nil {
		t.Fatal(err)
	}
	Check(t, "sample", value)
	changed := json.RawMessage(`{"a":18446744073709551615,"z":[false,true]}`)
	err := check("sample", changed, false)
	if err == nil {
		t.Fatal("array order change ignored")
	}
	for _, part := range []string{path, "line 4", "-     true,", "+     false,", "-update"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("missing %q in %v", part, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("snapshot: %q, %v", data, err)
	}
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(want, "\n", "\r\n")), 0644); err != nil {
		t.Fatal(err)
	}
	if err := check("sample", value, false); err != nil {
		t.Fatal(err)
	}
	if err := check("sample", changed, true); err != nil {
		t.Fatal(err)
	}
	if err := check("sample", changed, false); err != nil {
		t.Fatal(err)
	}
}

func TestReplace(t *testing.T) {
	stamp := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	const dir = `C:\synthetic\temp`
	input := map[string]any{"49152": []any{dir, dir + "2", 49152, "49152", 491520, stamp, stamp.Add(time.Second), nil}}
	got, err := canonical(input, Replace(dir, "<tmp>"), Replace(uint16(49152), 0), Replace(stamp, "<time>"), Replace(0, 1))
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "49152": [
    "<tmp>",
    "C:\\synthetic\\temp2",
    0,
    "49152",
    491520,
    "<time>",
    "2024-01-02T03:04:06Z",
    null
  ]
}
`
	if string(got) != want {
		t.Fatalf("got %s", got)
	}
	if input["49152"].([]any)[0] != dir {
		t.Fatal("input mutated")
	}
}

func TestInvalidInput(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, name := range []string{"", ".", "..", "../escape", `..\escape`, "nested/file", "C:example"} {
		if err := check(name, nil, true); err == nil {
			t.Errorf("accepted name %q", name)
		}
	}
	for _, rules := range [][]Replacement{
		{Replace([]int{1}, 0)}, {Replace("x", map[string]int{})},
		{Replace(1, 2), Replace(uint8(1), 3)}, {Replace(make(chan int), 0)},
	} {
		if _, err := canonical(nil, rules...); err == nil {
			t.Error("accepted invalid replacement")
		}
	}
	if err := check("bad", make(chan int), true); err == nil {
		t.Fatal("accepted unsupported value")
	}
}

func TestDiffEOF(t *testing.T) {
	for _, pair := range [][2]string{{"1", "1\n"}, {"1\n", "1"}} {
		if got := diff([]byte(pair[0]), []byte(pair[1])); !strings.Contains(got, "<EOF>") {
			t.Error(got)
		}
	}
}
