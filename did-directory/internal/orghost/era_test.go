package orghost

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// eraOf reads the era an /authorize answer carries; ok is false when it
// carries none.
func eraOf(t *testing.T, body map[string]any) (era uint64, ok bool) {
	t.Helper()
	raw, ok := body["era"]
	if !ok {
		return 0, false
	}
	n, isNum := raw.(float64)
	require.True(t, isNum, "era is %T in %v", raw, body)
	return uint64(n), true
}

// sell ends car's current era at effective and starts the next one, as a
// dimo_transfer would. The buyer's commitment is a placeholder: these tests ask
// only as the seller and its grantees.
func (h *host) sell(car string, effective time.Time) {
	h.t.Helper()
	h.directory.mu.Lock()
	old := h.directory.states[car]
	h.directory.mu.Unlock()
	eras := append([]control.Era(nil), old.Eras...)
	cur := &eras[len(eras)-1]
	cur.End = &effective
	eras = append(eras, control.Era{Number: cur.Number + 1, Start: &effective, Commitment: "sha256:buyer"})
	h.directory.set(car, &control.State{DID: car, Eras: eras})
}

// movingControl answers successive control reads with successive states, as a
// directory would whose cache expired between two reads of one evaluation.
type movingControl struct {
	delegation.Resolver
	states []*control.State
}

func (m *movingControl) ControlState(_ context.Context, _ string) (*control.State, error) {
	if len(m.states) == 0 {
		return nil, errors.New("directory unavailable")
	}
	st := m.states[0]
	m.states = m.states[1:]
	return st, nil
}

// One /authorize request evaluates against one control state of its vehicle:
// the first the witness read. Later reads of the vehicle get the same state, so
// a cache that expires mid-request cannot pair the seller's coverage with the
// buyer's era, nor one attempt of an anyGrant search with another's. Another
// vehicle's reads pass through, and a failed read pins nothing.
func TestControlWitnessPinsFirstRead(t *testing.T) {
	ctx := t.Context()
	seller := &control.State{DID: "car", Eras: []control.Era{{Number: 0}}}
	buyer := &control.State{DID: "car", Eras: []control.Era{{Number: 0, End: tp(day(2))}, {Number: 1, Start: tp(day(2))}}}

	w := &controlWitness{Resolver: &movingControl{states: []*control.State{buyer, seller, buyer}}, vehicle: "car"}
	got, err := w.ControlState(ctx, "other-car")
	require.NoError(t, err)
	assert.Same(t, buyer, got, "another vehicle's read passes through")
	assert.Nil(t, w.state, "and is not this answer's")
	got, err = w.ControlState(ctx, "car")
	require.NoError(t, err)
	assert.Same(t, seller, got)
	got, err = w.ControlState(ctx, "car")
	require.NoError(t, err)
	assert.Same(t, seller, got, "the sale that landed mid-request is not seen until the next one")
	era := eraAt(w.state, day(3))
	require.NotNil(t, era)
	assert.Equal(t, uint64(0), *era)

	failed := &controlWitness{Resolver: &movingControl{}, vehicle: "car"}
	_, err = failed.ControlState(ctx, "car")
	require.Error(t, err)
	assert.Nil(t, eraAt(failed.state, day(3)), "no state read, no era")
}

// The /authorize answer names the era in force when it evaluated, so that the
// issuer can bind the token to it and the data service can refuse the token once
// the car changes hands (spec 2026-12-02 decision 46).
func TestAuthorizeAnswersEra(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)

	status, body := h.do(http.MethodPut, "/orgs/"+org+"/"+delegation.CollectionDelegation+"/insurer", org, delegation.Record{
		Type: delegation.TypeDelegation, From: org, To: insurer,
		Covers: delegation.Covers{Vehicle: car}, Abilities: []string{"telemetry:read"},
		Validity:   delegation.Window{From: tp(day(1))},
		Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1),
	})
	require.Equal(t, http.StatusCreated, status, body)
	grant := "at://" + org + "/" + delegation.CollectionDelegation + "/insurer"

	// The genesis era is number 0, and the answer still carries it.
	status, body = h.authorize(day(5), "", org, car, "telemetry:read", "command:lock")
	require.Equal(t, http.StatusOK, status, body)
	era, ok := eraOf(t, body)
	require.True(t, ok, "the controller's answer carries the era: %v", body)
	assert.Equal(t, uint64(0), era)

	status, body = h.authorize(day(5), grant, insurer, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	era, ok = eraOf(t, body)
	require.True(t, ok, "a grantee's answer carries the era: %v", body)
	assert.Equal(t, uint64(0), era)

	// A sale whose effectiveAt the directory accepted a few minutes ahead: the
	// seller still holds the car, so the era in force is still 0, although the
	// directory's log already ends in era 1.
	h.sell(car, day(13).Add(3*time.Minute))
	status, body = h.authorize(day(13), "", org, car, "telemetry:read", "command:lock")
	require.Equal(t, http.StatusOK, status, body)
	era, ok = eraOf(t, body)
	require.True(t, ok, body)
	assert.Equal(t, uint64(0), era, "the era in force, not the last one in the log")

	// Once the sale takes effect the answer moves to era 1, for the seller's
	// retained history and for its grantee alike.
	status, body = h.authorize(day(14), "", org, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	era, ok = eraOf(t, body)
	require.True(t, ok, body)
	assert.Equal(t, uint64(1), era)

	status, body = h.authorize(day(14), grant, insurer, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	era, ok = eraOf(t, body)
	require.True(t, ok, body)
	assert.Equal(t, uint64(1), era)

	// An anyGrant answer carries the era too.
	status, body = h.authorizeAny(insurer, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	era, ok = eraOf(t, body)
	require.True(t, ok, body)
	assert.Equal(t, uint64(1), era)

	// Scrapped, as the directory resolves a tombstone: the final era closes at
	// its effectiveAt. Until then that era is in force, and the evaluator
	// still answers from it (a controller's live abilities included), so the
	// answer binds the token to it and the data service cuts it off when the
	// era closes.
	h.directory.mu.Lock()
	sold := h.directory.states[car]
	h.directory.mu.Unlock()
	scrapped := &control.State{DID: car, Eras: append([]control.Era(nil), sold.Eras...), Deactivated: true}
	scrapped.Eras[len(scrapped.Eras)-1].End = tp(day(16))
	h.directory.set(car, scrapped)
	status, body = h.authorize(day(16).Add(-time.Minute), "", org, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	era, ok = eraOf(t, body)
	require.True(t, ok, "the final era is in force until the tombstone takes effect: %v", body)
	assert.Equal(t, uint64(1), era)

	// Once it takes effect no era is in force, and the answer says so by
	// carrying none.
	status, body = h.authorize(day(17), "", org, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body, "the seller keeps its era's history")
	_, ok = eraOf(t, body)
	assert.False(t, ok, "a deactivated vehicle has no era in force: %v", body)
}
