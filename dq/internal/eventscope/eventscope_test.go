package eventscope

import (
	"testing"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

var scope = &tokenclaims.EventScope{
	Types:   []string{"dimo.attestation", "dimo.status"},
	Sources: []string{"did:web:relay.example"},
}

func in(values ...string) *grpc.StringFilterOption { return &grpc.StringFilterOption{In: values} }

func TestApplyNoScope(t *testing.T) {
	opts := &grpc.AdvancedSearchOptions{Type: in("anything")}
	require.NoError(t, Apply(opts, nil))
	assert.Equal(t, []string{"anything"}, opts.Type.In)
	assert.Nil(t, opts.Source)
	assert.Nil(t, opts.Id)
}

func TestApplyPinsOpenDimensions(t *testing.T) {
	opts := &grpc.AdvancedSearchOptions{}
	require.NoError(t, Apply(opts, scope))
	assert.Equal(t, scope.Types, opts.Type.In)
	assert.Equal(t, scope.Sources, opts.Source.In)
	assert.Nil(t, opts.Id, "the scope does not restrict ids, so the filter is left open")
}

func TestApplyKeepsARequestInsideTheScope(t *testing.T) {
	opts := &grpc.AdvancedSearchOptions{Type: in("dimo.status"), Id: in("evt-1")}
	require.NoError(t, Apply(opts, scope))
	assert.Equal(t, []string{"dimo.status"}, opts.Type.In, "narrower than the scope stays as asked")
	assert.Equal(t, scope.Sources, opts.Source.In)
	assert.Equal(t, []string{"evt-1"}, opts.Id.In)
}

func TestApplyRefusesOutsideTheScope(t *testing.T) {
	cases := map[string]*grpc.AdvancedSearchOptions{
		"a type outside":             {Type: in("dimo.fingerprint")},
		"one type in, one out":       {Type: in("dimo.status", "dimo.fingerprint")},
		"a source outside":           {Source: in("did:web:other.example")},
		"an or clause on type":       {Type: &grpc.StringFilterOption{In: []string{"dimo.status"}, Or: []*grpc.StringFilterOption{in("dimo.fingerprint")}}},
		"an or clause, nothing else": {Source: &grpc.StringFilterOption{Or: []*grpc.StringFilterOption{in("did:web:other.example")}}},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			err := Apply(opts, scope)
			var refused *Error
			require.ErrorAs(t, err, &refused)
		})
	}
}

// not_in only removes, so it stays; with nothing else given the read is still
// pinned to the scope, so excluding one type cannot read every other.
func TestApplyNotIn(t *testing.T) {
	opts := &grpc.AdvancedSearchOptions{Type: &grpc.StringFilterOption{NotIn: []string{"dimo.status"}}}
	require.NoError(t, Apply(opts, scope))
	assert.Equal(t, scope.Types, opts.Type.In)
	assert.Equal(t, []string{"dimo.status"}, opts.Type.NotIn)
}

func TestApplyIDs(t *testing.T) {
	pinned := &tokenclaims.EventScope{IDs: []string{"evt-1", "evt-2"}}

	opts := &grpc.AdvancedSearchOptions{}
	require.NoError(t, Apply(opts, pinned))
	assert.Equal(t, pinned.IDs, opts.Id.In)
	assert.Nil(t, opts.Type)

	var refused *Error
	require.ErrorAs(t, Apply(&grpc.AdvancedSearchOptions{Id: in("evt-3")}, pinned), &refused)
	assert.Contains(t, refused.Error(), `id "evt-3"`)
}

func TestApplyBasic(t *testing.T) {
	one := &tokenclaims.EventScope{Types: []string{"dimo.attestation"}, Sources: []string{"did:web:relay.example"}}

	opts := &grpc.SearchOptions{}
	require.NoError(t, ApplyBasic(opts, one))
	assert.Equal(t, "dimo.attestation", opts.Type.GetValue(), "a single allowed value is pinned")
	assert.Equal(t, "did:web:relay.example", opts.Source.GetValue())
	assert.Nil(t, opts.Id)

	opts = &grpc.SearchOptions{Type: wrapperspb.String("dimo.status")}
	require.NoError(t, ApplyBasic(opts, scope))
	assert.Equal(t, "dimo.status", opts.Type.GetValue())

	var refused *Error
	require.ErrorAs(t, ApplyBasic(&grpc.SearchOptions{Type: wrapperspb.String("dimo.fingerprint")}, scope), &refused)

	// Two allowed types and none named: the plain options cannot say "either".
	require.ErrorAs(t, ApplyBasic(&grpc.SearchOptions{}, scope), &refused)
	assert.Contains(t, refused.Error(), "name one")

	opts = &grpc.SearchOptions{Type: wrapperspb.String("x")}
	require.NoError(t, ApplyBasic(opts, nil))
	assert.Equal(t, "x", opts.Type.GetValue())
}
