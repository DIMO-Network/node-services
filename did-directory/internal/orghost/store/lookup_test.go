package store

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/jackc/pgx/v5"
	"github.com/rs/zerolog"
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

// A record of an opening's collection that is far larger than one is none, and is
// not read to find that out.
func TestPostgres_LargeOpening(t *testing.T) {
	dbURL, admin := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	org := newOrg(t, s)
	appendRecord(t, s, org, repo.OpCreate, "network.dimo.org.vehicleControl", "did:dimo:car", `{"controller":"`+org+`","era":1,"salt":"`+strings.Repeat("A", 43)+`","x":"`+strings.Repeat("x", 5000)+`"}`, "")
	_, err = admin.Exec(t.Context(), `UPDATE commits SET opens = NULL`)
	require.NoError(t, err)
	list, err := s.workOutOpenings(t.Context(), "did:dimo:car")
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Empty(t, list[0].opens)
	require.NoError(t, s.Close())
}

// each stops at an error, and the store goes on after it.
func TestPostgres_EachStops(t *testing.T) {
	dbURL, _ := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	stop := errors.New("enough")
	for range 20 {
		n := 0
		err := s.each(t.Context(), func(pgx.Rows) error {
			if n++; n == 3 {
				return stop
			}
			return nil
		}, `SELECT repeat('x', 1000) FROM generate_series(1, 100000)`)
		require.ErrorIs(t, err, stop)
		assert.Equal(t, 3, n)
		require.NoError(t, s.Ping(t.Context()))
	}
}
