package shared_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// httperrorPath is the package whose Wrap reads the status of a plain
	// error from its text
	httperrorPath = "github.com/effective-security/porto/xhttp/httperror"
	// moduleRoot is the root of the module, from this package
	moduleRoot = "../../.."
)

// textWrappers are the functions of httperror that do it
var textWrappers = []string{"Wrap", "WrapWithCtx"}

// textWraps returns the positions in the file where it names one of
// textWrappers, called or not, under any name of the import
func textWraps(fset *token.FileSet, file *ast.File) []string {
	var name string
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil || path != httperrorPath {
			continue
		}
		name = "httperror"
		if spec.Name != nil {
			name = spec.Name.Name
		}
	}
	if name == "" {
		return nil
	}
	var found []string
	ast.Inspect(file, func(n ast.Node) bool {
		var fn *ast.Ident
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && x.Name == name {
				fn = n.Sel
			}
		case *ast.Ident:
			if name == "." {
				fn = n
			}
		}
		if fn != nil && slices.Contains(textWrappers, fn.Name) {
			found = append(found, fset.Position(fn.Pos()).String())
		}
		return true
	})
	return found
}

// TestNoTextStatus checks that no code of the server answers with
// httperror.Wrap or WrapWithCtx, which make a bad request or not found of a
// failure whose text has such a word: CallError decides by the type of the
// error, and it is the only caller, for an error that has its status.
//
// It reads the source, so it does not see a status that is read from a text in
// another way.
func TestNoTextStatus(t *testing.T) {
	t.Parallel()

	allowed := filepath.Join(moduleRoot, "server", "service", "shared", "errors.go")
	fset := token.NewFileSet()
	files := 0
	for _, dir := range []string{"server", "internal"} {
		err := filepath.WalkDir(filepath.Join(moduleRoot, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			files++
			found := textWraps(fset, file)
			if path == allowed {
				assert.Len(t, found, 1, "CallError wraps the errors that have a status")
				return nil
			}
			assert.Empty(t, found, "answer with shared.CallError: httperror.Wrap reads the status from the text of the error")
			return nil
		})
		require.NoError(t, err)
	}
	assert.Greater(t, files, 100, "the source of the server is read")
}

// TestTextWraps checks what the guard sees
func TestTextWraps(t *testing.T) {
	t.Parallel()

	const quoted = `"` + httperrorPath + `"`
	for _, tc := range []struct {
		name string
		src  string
		exp  int
	}{
		{"call", "import " + quoted + "\nvar e = httperror.WrapWithCtx(nil, nil)", 1},
		{"alias", "import he " + quoted + "\nvar e = he.Wrap(nil)", 1},
		{"dot", "import . " + quoted + "\nvar e = Wrap(nil)", 1},
		{"value", "import " + quoted + "\nvar wrap = httperror.Wrap", 1},
		{"other function", "import " + quoted + "\nvar e = httperror.Unexpected(\"x\")", 0},
		{"other package", "import \"github.com/cockroachdb/errors\"\nvar e = errors.Wrap(nil, \"x\")", 0},
		{"comment", "import " + quoted + "\n// httperror.Wrap is not used\nvar e = httperror.Status(nil)", 0},
	} {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, tc.name, "package x\n"+tc.src, 0)
		require.NoError(t, err, tc.name)
		assert.Len(t, textWraps(fset, file), tc.exp, tc.name)
	}
}
