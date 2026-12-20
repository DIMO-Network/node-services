package scalars

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

func TestUnmarshalTime_MatchesGQLGen(t *testing.T) {
	t.Parallel()

	for _, in := range []any{"2026-01-02T15:04:05Z", "2026-01-02T15:04:05.123456789+02:00"} {
		want, err := graphql.UnmarshalTime(in)
		require.NoError(t, err)
		got, err := UnmarshalTime(context.Background(), in)
		require.NoError(t, err, in)
		assert.True(t, want.Equal(got), "%v: got %v, want %v", in, got, want)
		assert.Equal(t, want, got, in)
	}
}

func TestMarshalTime_MatchesGQLGen(t *testing.T) {
	t.Parallel()

	for _, in := range []time.Time{
		time.Date(2026, 1, 2, 15, 4, 5, 123456789, time.FixedZone("", 2*3600)),
		time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC),
		{},
	} {
		var want, got bytes.Buffer
		graphql.MarshalTime(in).MarshalGQL(&want)
		graphql.WrapContextMarshaler(context.Background(), MarshalTime(in)).MarshalGQL(&got)
		assert.Equal(t, want.String(), got.String(), in)
	}
	// A zero time stays graphql.Null; ZeroTimeIsNull is what makes gqlgen
	// treat it as a null.
	assert.Equal(t, graphql.ContextMarshaler(graphql.Null), MarshalTime(time.Time{}))
}

func TestUnmarshalTime_ErrorIsCodedAndNamesTheInput(t *testing.T) {
	t.Parallel()

	named := graphql.WithPathContext(context.Background(), graphql.NewPathWithField("filter"))
	named = graphql.WithPathContext(named, graphql.NewPathWithField("after"))
	for _, tc := range []struct {
		name string
		ctx  context.Context
		in   any
		want string
	}{
		{"garbage string", named, "not-a-time", "after: expected an RFC 3339 time string, e.g. 2026-01-02T15:04:05Z"},
		{"number", named, 1735689600, "after: expected an RFC 3339 time string, e.g. 2026-01-02T15:04:05Z"},
		{"object", named, map[string]any{"a": 1}, "after: expected an RFC 3339 time string, e.g. 2026-01-02T15:04:05Z"},
		{"no path", context.Background(), "nope", "expected an RFC 3339 time string, e.g. 2026-01-02T15:04:05Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := UnmarshalTime(tc.ctx, tc.in)
			require.Error(t, err)
			gqlErr, ok := errors.AsType[*gqlerror.Error](err)
			require.True(t, ok, "%T", err)
			assert.Equal(t, tc.want, gqlErr.Message)
			assert.Equal(t, errorhandler.CodeBadUserInput, errorhandler.ErrCode(gqlErr))
		})
	}
}

func TestZeroTimeIsNull(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)
	boom := errors.New("boom")
	for _, tc := range []struct {
		name    string
		res     any
		err     error
		want    any
		wantErr error
	}{
		{"zero time is nil", time.Time{}, nil, nil, nil},
		{"set time passes", ts, nil, ts, nil},
		{"pointer passes", &ts, nil, &ts, nil},
		{"other types pass", "x", nil, "x", nil},
		{"errors pass", time.Time{}, boom, time.Time{}, boom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ZeroTimeIsNull{}.InterceptField(context.Background(), func(context.Context) (any, error) {
				return tc.res, tc.err
			})
			assert.Equal(t, tc.want, got)
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}
