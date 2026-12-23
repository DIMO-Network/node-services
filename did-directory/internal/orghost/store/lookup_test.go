package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The lookups of an authorization leave nothing out without saying so: the only
// limit is bounded's. A query with a LIMIT of its own, or a slice cut short, would
// hide a hold from the evaluator.
func TestLookupsHaveOneLimit(t *testing.T) {
	limit := regexp.MustCompile(`(?i)\b(LIMIT|FETCH\s+(FIRST|NEXT)|TOP)\b`)
	written := 0
	for _, file := range []string{"lookup.go", "lookup_postgres.go", "lookup_memory.go", "../resolver.go", "../authorize.go"} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, 0)
		require.NoError(t, err)
		for _, d := range f.Decls {
			fn, _ := d.(*ast.FuncDecl)
			ast.Inspect(d, func(n ast.Node) bool {
				at := func() string { return fset.Position(n.Pos()).String() }
				switch n := n.(type) {
				case *ast.BasicLit:
					if n.Kind != token.STRING || !limit.MatchString(n.Value) {
						return true
					}
					if fn != nil && fn.Name.Name == "atMost" {
						written++
						return true
					}
					t.Errorf("%s: a limit outside of atMost: %s", at(), n.Value)
				case *ast.SliceExpr:
					assert.Nil(t, n.High, "%s: a slice is cut short", at())
				case *ast.CallExpr:
					if name, ok := n.Fun.(*ast.Ident); ok {
						assert.False(t, name.Name == "min", "%s: fewer than there are", at())
					}
				}
				return true
			})
		}
	}
	assert.Equal(t, 1, written, "atMost writes the LIMIT")
}

// What the lookups read is in their two files, so that the test above sees it.
func TestLookupsAreInTheirFiles(t *testing.T) {
	names := []string{"Controllers", "ActingFor", "GrantsUnder"}
	for _, file := range []string{"lookup_postgres.go", "lookup_memory.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		require.NoError(t, err)
		var here []string
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv != nil {
				here = append(here, fn.Name.Name)
			}
		}
		assert.Subset(t, here, names, strings.TrimSuffix(file, ".go"))
	}
}
