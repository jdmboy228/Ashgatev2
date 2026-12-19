package architecture_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestProductionBoundaries(t *testing.T) {
	// Read source regardless of GOOS, GOARCH and build tags. The e2e harness
	// uses testkit legitimately and third_party contains separate modules.
	root := filepath.Join("..", "..")
	files := token.NewFileSet()
	for _, dir := range []string{"cmd", "internal", "mobile"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "testdata", "node_modules", "vendor":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, filepath.Dir(path))
			if err != nil {
				return err
			}
			checkFile(t, files, filepath.ToSlash(rel), file)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func checkFile(t *testing.T, files *token.FileSet, pkg string, file *ast.File) {
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		// GUI calls runtime, which drives the packet engine.
		switch path {
		case "ashgate/internal/gui", "ashgate/internal/runtime":
			if pkg == "internal/engine" || pkg == "internal/runtime" {
				t.Errorf("%s: %s must not import %s", files.Position(imp.Pos()), pkg, path)
			}
		case "ashgate/internal/testkit", "ashgate/internal/golden":
			t.Errorf("%s: production code imports test helper %s", files.Position(imp.Pos()), path)
		}
		wfp := strings.Contains(strings.ToLower(path)+"/", "/wfp/") ||
			path == "inet.af/wf" || path == "github.com/tailscale/wf"
		if pkg != "internal/killswitch" && wfp {
			t.Errorf("%s: WFP import %s belongs in killswitch", files.Position(imp.Pos()), path)
		}
	}
	if pkg == "internal/killswitch" {
		return
	}
	// The native binding uses DLL and procedure names, without a Go WFP import.
	for node := range ast.Preorder(file) {
		var name string
		switch n := node.(type) {
		case *ast.BasicLit:
			if n.Kind != token.STRING {
				continue
			}
			name, _ = strconv.Unquote(n.Value)
		case *ast.SelectorExpr:
			name = n.Sel.Name
		default:
			continue
		}
		name = strings.ToLower(name)
		if strings.Contains(name, "fwpuclnt") || strings.HasPrefix(name, "fwpm") {
			t.Errorf("%s: direct WFP access belongs in killswitch", files.Position(node.Pos()))
		}
	}
}
