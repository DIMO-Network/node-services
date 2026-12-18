// Package eventscope holds a cloud event read inside the event scope of the
// grant that authorizes it: the types, sources and IDs the delegation behind
// the token names (tokenclaims.EventScope).
//
// A read is narrowed rather than judged. Where the caller's filter leaves a
// scoped dimension open, the filter is pinned to what the grant allows, the
// way an unbounded time range is clamped to a grant's windows; where the
// caller names a value outside the scope, the read is refused. It is never
// quietly served in part: a caller asking for two types and getting one could
// not tell "none exist" from "not yours to see".
package eventscope

import (
	"fmt"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Error is a read the scope refuses. Its text is safe to return to the
// caller: it names only what the caller asked for.
type Error struct{ msg string }

func (e *Error) Error() string { return e.msg }

func refuse(format string, args ...any) error { return &Error{msg: fmt.Sprintf(format, args...)} }

// Apply narrows opts to scope, in place: on each dimension the scope
// restricts, an open filter becomes the scope's list and a list the caller
// gave must lie inside it. A nil scope changes nothing.
//
// A caller's not_in stays: it only removes. An or clause is refused on a
// scoped dimension, because it would be or-ed with the scope's list and read
// around it.
func Apply(opts *grpc.AdvancedSearchOptions, scope *tokenclaims.EventScope) error {
	if scope == nil {
		return nil
	}
	var err error
	if opts.Type, err = narrow(opts.GetType(), scope.Types, "type"); err != nil {
		return err
	}
	if opts.Source, err = narrow(opts.GetSource(), scope.Sources, "source"); err != nil {
		return err
	}
	if opts.Id, err = narrow(opts.GetId(), scope.IDs, "id"); err != nil {
		return err
	}
	return nil
}

func narrow(f *grpc.StringFilterOption, allowed []string, dimension string) (*grpc.StringFilterOption, error) {
	if len(allowed) == 0 {
		return f, nil
	}
	if len(f.GetOr()) > 0 {
		return nil, refuse("the grant covers only some %ss, so the %s filter must be a plain list, without an or clause", dimension, dimension)
	}
	in, outside, ok := tokenclaims.NarrowTo(f.GetIn(), allowed)
	if !ok {
		return nil, refuse("the grant does not cover %s %q", dimension, outside)
	}
	return &grpc.StringFilterOption{In: in, NotIn: f.GetNotIn()}, nil
}

// ApplyBasic is Apply for the plain search options, which name at most one
// value on each dimension. An open dimension the scope restricts to a single
// value is pinned to it; one the scope restricts to several cannot be
// expressed, and the caller is told to name one or use the advanced options.
func ApplyBasic(opts *grpc.SearchOptions, scope *tokenclaims.EventScope) error {
	if scope == nil {
		return nil
	}
	var err error
	if opts.Type, err = narrowOne(opts.GetType(), scope.Types, "type"); err != nil {
		return err
	}
	if opts.Source, err = narrowOne(opts.GetSource(), scope.Sources, "source"); err != nil {
		return err
	}
	if opts.Id, err = narrowOne(opts.GetId(), scope.IDs, "id"); err != nil {
		return err
	}
	return nil
}

func narrowOne(v *wrapperspb.StringValue, allowed []string, dimension string) (*wrapperspb.StringValue, error) {
	if len(allowed) == 0 {
		return v, nil
	}
	var requested []string
	if v != nil {
		requested = []string{v.GetValue()}
	}
	in, outside, ok := tokenclaims.NarrowTo(requested, allowed)
	switch {
	case !ok:
		return nil, refuse("the grant does not cover %s %q", dimension, outside)
	case len(in) != 1:
		return nil, refuse("the grant covers %d %ss; name one of them, or use the advanced options", len(in), dimension)
	}
	return wrapperspb.String(in[0]), nil
}
