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
	httperrorPath = "github.com/effective-security/porto/xhttp/httperror"
	xdbPath       = "github.com/effective-security/xdb"
	// moduleRoot is the root of the module, from this package
	moduleRoot = "../../.."
)

// textReader is a package with functions that read the class of a plain error
// from its text
type textReader struct {
	// name is the one of the package
	name  string
	funcs []string
}

// textReaders are those packages, by import path
var textReaders = map[string]textReader{
	httperrorPath: {
		name:  "httperror",
		funcs: []string{"Wrap", "WrapWithCtx", "IsNotFound", "IsInvalidRequestError", "IsInvalidModel", "IsTimeout"},
	},
	xdbPath: {
		name:  "xdb",
		funcs: []string{"IsNotFoundError"},
	},
}

// textUses returns the positions in the file where it names one of the
// functions of textReaders, called or not, under any name of the import: a
// file may import a package more than once
func textUses(fset *token.FileSet, file *ast.File) []string {
	// the functions by the name of the import; "." is the file itself
	banned := map[string][]string{}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		reader, ok := textReaders[path]
		if !ok {
			continue
		}
		name := reader.name
		if spec.Name != nil {
			name = spec.Name.Name
		}
		banned[name] = append(banned[name], reader.funcs...)
	}
	if len(banned) == 0 {
		return nil
	}
	var found []string
	// the names after a dot, which are not of the file itself
	selected := map[*ast.Ident]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		var fn *ast.Ident
		var names []string
		switch n := n.(type) {
		case *ast.SelectorExpr:
			selected[n.Sel] = true
			if x, ok := n.X.(*ast.Ident); ok {
				fn, names = n.Sel, banned[x.Name]
			}
		case *ast.Ident:
			if !selected[n] {
				fn, names = n, banned["."]
			}
		}
		if fn != nil && slices.Contains(names, fn.Name) {
			found = append(found, fset.Position(fn.Pos()).String())
		}
		return true
	})
	return found
}

// TestNoTextStatus checks that no code of the server reads the class of an
// error from its text with a function of textReaders, which make a bad request
// or not found of a failure whose text has such a word: CallError and
// db.IsNotFound decide by the type of the error. CallError is the only caller
// of httperror.WrapWithCtx, for an error that has its status.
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
			found := textUses(fset, file)
			if path == allowed {
				assert.Len(t, found, 1, "CallError wraps the errors that have a status")
				return nil
			}
			assert.Empty(t, found, "answer with shared.CallError and ask db.IsNotFound: the function reads the text of the error")
			return nil
		})
		require.NoError(t, err)
	}
	assert.Greater(t, files, 100, "the source of the server is read")
}

// TestTextUses checks what the guard sees
func TestTextUses(t *testing.T) {
	t.Parallel()

	const (
		quoted    = `"` + httperrorPath + `"`
		quotedXdb = `"` + xdbPath + `"`
	)
	for _, tc := range []struct {
		name string
		src  string
		exp  int
	}{
		{"call", "import " + quoted + "\nvar e = httperror.WrapWithCtx(nil, nil)", 1},
		{"alias", "import he " + quoted + "\nvar e = he.Wrap(nil)", 1},
		{"dot", "import . " + quoted + "\nvar e = Wrap(nil)", 1},
		{"value", "import " + quoted + "\nvar wrap = httperror.Wrap", 1},
		{"two aliases, the first", "import he " + quoted + "\nimport other " + quoted + "\nvar e = he.Wrap(nil)\nvar f = other.Status(nil)", 1},
		{"two aliases, the second", "import he " + quoted + "\nimport other " + quoted + "\nvar e = he.Status(nil)\nvar f = other.Wrap(nil)", 1},
		{"two aliases, both", "import he " + quoted + "\nimport " + quoted + "\nvar e = he.Wrap(nil)\nvar f = httperror.IsTimeout(nil)", 2},
		{"alias and dot", "import . " + quoted + "\nimport he " + quoted + "\nvar e = he.Wrap(nil)\nvar f = IsNotFound(nil)", 2},
		{"dot, other package", "import . " + quoted + "\nimport \"github.com/cockroachdb/errors\"\nvar e = errors.Wrap(Status(nil), \"x\")", 0},
		{"predicates", "import " + quoted + "\nvar e = httperror.IsNotFound(nil) || httperror.IsInvalidRequestError(nil) || httperror.IsInvalidModel(nil) || httperror.IsTimeout(nil)", 4},
		{"xdb", "import " + quotedXdb + "\nvar e = xdb.IsNotFoundError(nil)", 1},
		{"xdb alias", "import x " + quotedXdb + "\nvar e = x.IsNotFoundError(nil)", 1},
		{"other function of xdb", "import " + quotedXdb + "\nvar e = xdb.IsNotFound(nil)", 0},
		{"both packages", "import " + quotedXdb + "\nimport " + quoted + "\nvar e = xdb.IsNotFoundError(nil) || httperror.IsNotFound(nil)", 2},
		{"other function", "import " + quoted + "\nvar e = httperror.Unexpected(\"x\")", 0},
		{"other package", "import \"github.com/cockroachdb/errors\"\nvar e = errors.Wrap(nil, \"x\")", 0},
		{"comment", "import " + quoted + "\n// httperror.Wrap is not used\nvar e = httperror.Status(nil)", 0},
	} {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, tc.name, "package x\n"+tc.src, 0)
		require.NoError(t, err, tc.name)
		assert.Len(t, textUses(fset, file), tc.exp, tc.name)
	}
}
