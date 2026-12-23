package admit

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/internal/ingest"
)

// byVehicle refuses, or can't tell about, vehicles by what their DID holds.
type byVehicle struct{}

func (byVehicle) Authorize(_ context.Context, _, vehicle string, _ []string) (string, error) {
	switch {
	case strings.Contains(vehicle, "nogrant"):
		return "", &Refusal{Code: "not_covered", Message: "no grant covers " + vehicle}
	case strings.Contains(vehicle, "down"):
		return "", fmt.Errorf("%w: status 500", ErrUnavailable)
	}
	return grant, nil
}

// every kind of event there is, and the code it is refused with.
func (f *fixture) kinds() map[ingest.Code]func(i int) event {
	named := func(vehicle string, i int) event {
		e := f.event(fmt.Sprintf("did:dimo:%s%d", vehicle, i%3))
		e.hdr.ID = fmt.Sprintf("e%d", i)
		return e
	}
	return map[ingest.Code]func(i int) event{
		"":                     func(i int) event { return f.signed(named("ok", i)) },
		ingest.CodeNoGrant:     func(i int) event { return f.signed(named("nogrant", i)) },
		ingest.CodeUnavailable: func(i int) event { return f.signed(named("down", i)) },
		ingest.CodeSignature:   func(i int) event { e := f.signed(named("ok", i)); e.hdr.ID += "x"; return e },
		ingest.CodeSource:      func(i int) event { e := named("ok", i); e.hdr.Source = "did:dimo:other"; return e },
		ingest.CodeMalformed:   func(i int) event { e := named("ok", i); e.hdr.Type = "dimo.unknown"; return f.signed(e) },
		ingest.CodeTimeAhead:   func(i int) event { e := named("ok", i); e.hdr.Time = f.now.Add(time.Hour); return f.signed(e) },
		ingest.CodeTimeOld:     func(i int) event { e := named("ok", i); e.hdr.Time = f.now.AddDate(-2, 0, 0); return f.signed(e) },
	}
}

func batch(events []event) []byte {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = e.json()
	}
	return []byte("[" + strings.Join(out, ",") + "]")
}

// Whatever is in a request, asking for every refusal answers with the same error
// as not asking, plus the list.
func TestAdmit_EveryRefusal(t *testing.T) {
	f := newFixture(t)
	f.admit.Authorizer = byVehicle{}
	kinds := f.kinds()
	var codes []ingest.Code
	for c := range kinds {
		codes = append(codes, c)
	}
	local := map[ingest.Code]bool{ingest.CodeSource: true, ingest.CodeMalformed: true, ingest.CodeTimeAhead: true, ingest.CodeTimeOld: true}
	for round := range 200 {
		n := 1 + rand.IntN(12)
		events, want, hasLocal := make([]event, n), make([]ingest.Code, n), false
		for i := range events {
			want[i] = codes[rand.IntN(len(codes))]
			if rand.IntN(2) == 0 {
				want[i] = ""
			}
			events[i] = kinds[want[i]](i)
			hasLocal = hasLocal || local[want[i]]
		}
		body := batch(events)
		plain, plainErr := f.admit.Admit(t.Context(), relay, body)
		all, err := f.admit.Admit(WithEveryRefusal(t.Context()), relay, body)
		if plainErr == nil {
			require.NoError(t, err, round)
			require.Len(t, all, len(plain))
			continue
		}
		require.Error(t, err)
		require.Equal(t, plainErr.Error(), err.Error(), "%v", want)
		require.Equal(t, errors.Is(plainErr, ErrUnavailable), errors.Is(err, ErrUnavailable))
		require.False(t, errors.As(plainErr, new(*RefusedError)), "not asked, not told")
		var got *RefusedError
		require.ErrorAs(t, err, &got)
		expected := []ingest.Refused{}
		for i, c := range want {
			if c != "" && (!hasLocal || local[c]) { // headers and times are looked at first
				id := fmt.Sprintf("e%d", i)
				if c == ingest.CodeSignature {
					id += "x"
				}
				expected = append(expected, ingest.Refused{Index: i, ID: id, Code: c})
			}
		}
		require.Equal(t, expected, got.Refused, "%v", want)
	}
}

// One bad header still costs the directory and the org host nothing.
func TestAdmit_EveryRefusal_HeadersFirst(t *testing.T) {
	f := newFixture(t)
	_, err := f.admit.Admit(WithEveryRefusal(t.Context()), relay, batch([]event{f.signed(f.event(car)), f.kinds()[ingest.CodeTimeOld](1)}))
	require.Error(t, err)
	assert.Zero(t, f.grants.count())
}
