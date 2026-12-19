// Package scalars holds dq's custom GraphQL scalars.
//
// gqlgen reports a scalar's unmarshal error directly, outside any field
// interceptor, so maskRawErrors never sees it: an uncoded error reaches the
// caller with its raw text and no code, and is logged as an internal error.
// The scalars here take a context so a bad value comes back as a caller
// mistake (BAD_USER_INPUT) naming the argument or input field it came from.
package scalars

import (
	"context"
	"io"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/vektah/gqlparser/v2/ast"
)

// timeInputMessage is what a caller gets for a Time value that does not parse.
const timeInputMessage = "expected an RFC 3339 time string, e.g. 2026-01-02T15:04:05Z"

// MarshalTime writes t exactly as gqlgen's builtin Time does. It is the
// context form only because gqlgen picks the context form of UnmarshalTime
// from MarshalTime's return type.
//
// A zero time is graphql.Null here, but gqlgen wraps every context marshaler
// before the parent object sees it, so on its own a zero time in a Time!
// field would be written as null in place instead of nulling the parent.
// ZeroTimeIsNull restores that; every executor must use it.
func MarshalTime(t time.Time) graphql.ContextMarshaler {
	m := graphql.MarshalTime(t)
	if m == graphql.Null {
		return graphql.Null
	}
	return graphql.ContextWriterFunc(func(_ context.Context, w io.Writer) error {
		m.MarshalGQL(w)
		return nil
	})
}

// ZeroTimeIsNull is a field interceptor that turns a resolved zero time.Time
// into nil, so gqlgen treats it as the null it is before marshalling: a Time!
// field nulls its nearest nullable parent with the same error as
// gqlgen's builtin Time, and a nullable Time field is written as null.
type ZeroTimeIsNull struct{}

var (
	_ graphql.HandlerExtension = ZeroTimeIsNull{}
	_ graphql.FieldInterceptor = ZeroTimeIsNull{}
)

// ExtensionName implements graphql.HandlerExtension.
func (ZeroTimeIsNull) ExtensionName() string { return "ZeroTimeIsNull" }

// Validate implements graphql.HandlerExtension.
func (ZeroTimeIsNull) Validate(graphql.ExecutableSchema) error { return nil }

// InterceptField implements graphql.FieldInterceptor.
func (ZeroTimeIsNull) InterceptField(ctx context.Context, next graphql.Resolver) (any, error) {
	res, err := next(ctx)
	t, ok := res.(time.Time)
	if !ok || err != nil || !t.IsZero() {
		return res, err
	}
	// Report it as gqlgen's builtin Time did, as a marshaler's null, before
	// gqlgen sees the nil and blames a nil struct field.
	if fc := graphql.GetFieldContext(ctx); fc != nil && fc.Field.Definition != nil && fc.Field.Definition.Type.NonNull {
		graphql.AddInvalidNullFromMarshaler(ctx, fc.Field.Definition.Type.String())
	}
	return nil, nil
}

// UnmarshalTime parses v as gqlgen's builtin Time does. A value it rejects,
// including one that is not a string, is a BAD_USER_INPUT error naming the
// input: "from: expected an RFC 3339 time string, ...".
func UnmarshalTime(ctx context.Context, v any) (time.Time, error) {
	t, err := graphql.UnmarshalTime(v)
	if err != nil {
		msg := timeInputMessage
		if name := inputName(graphql.GetPath(ctx)); name != "" {
			msg = name + ": " + msg
		}
		return time.Time{}, errorhandler.NewErrorWithMsg(ctx, err, msg, errorhandler.CodeBadUserInput)
	}
	return t, nil
}

// inputName is the last named element of path: the argument or input field
// being unmarshalled. List indices are skipped.
func inputName(path ast.Path) string {
	for i := len(path) - 1; i >= 0; i-- {
		if name, ok := path[i].(ast.PathName); ok {
			return string(name)
		}
	}
	return ""
}
