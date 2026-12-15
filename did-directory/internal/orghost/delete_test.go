package orghost

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// putGrant commits rec under owner's repository as as, and returns its URI.
func (h *host) putGrant(as, owner, rkey string, rec delegation.Record) string {
	h.t.Helper()
	status, body := h.do(http.MethodPut, "/orgs/"+owner+"/"+delegation.CollectionDelegation+"/"+rkey, as, rec)
	require.Equal(h.t, http.StatusCreated, status, body)
	return "at://" + owner + "/" + delegation.CollectionDelegation + "/" + rkey
}

// readGrant is a grant of telemetry:read over car from from to to, valid from
// day valid, with the redelegation given.
func readGrant(from, to, car string, valid int, redelegate delegation.Redelegate, basis ...string) delegation.Record {
	covers := delegation.Covers{Vehicle: car}
	if len(basis) > 0 {
		covers = delegation.Covers{Inherit: true}
	}
	return delegation.Record{
		Type: delegation.TypeDelegation, From: from, To: to, Basis: basis,
		Covers: covers, Abilities: []string{"telemetry:read"},
		Validity:   delegation.Window{From: tp(day(valid))},
		Redelegate: redelegate, CreatedAt: day(valid),
	}
}

var noRedelegation = delegation.Redelegate{Mode: delegation.RedelegateNone}

// sellTo sells car to buyer on day 12, as a dimo_transfer would: era 0 ends,
// era 1 is the buyer's, and the buyer registers on the host and commits its
// opening. It returns the eras after the sale.
func (h *host) sellTo(car, buyer string) []control.Era {
	h.t.Helper()
	h.clock = day(12)
	h.publish(buyer)
	status, body := h.do(http.MethodPost, "/orgs/"+buyer, buyer, nil)
	require.Equal(h.t, http.StatusCreated, status, body)
	salt, err := control.NewSalt()
	require.NoError(h.t, err)
	opening := control.Opening{Controller: buyer, Era: 1, Salt: salt}
	commitment, err := control.Commit(opening)
	require.NoError(h.t, err)
	h.directory.mu.Lock()
	sold := *h.directory.states[car]
	h.directory.mu.Unlock()
	eras := append([]control.Era(nil), sold.Eras...)
	eras[0].End = tp(day(12))
	eras = append(eras, control.Era{Number: 1, Start: tp(day(12)), Commitment: commitment})
	h.directory.set(car, &control.State{DID: car, Eras: eras})
	status, body = h.do(http.MethodPut, "/orgs/"+buyer+"/"+delegation.CollectionVehicleControl+"/"+car, buyer, opening)
	require.Equal(h.t, http.StatusCreated, status, body)
	return eras
}

// deleteCar is the directory's state after the buyer's tombstone with
// effectiveAt at: the final era closes there, and a hard delete marks it.
func (h *host) deleteCar(car string, eras []control.Era, at time.Time, hard bool) {
	h.t.Helper()
	st := &control.State{DID: car, Eras: append([]control.Era(nil), eras...), Deactivated: true}
	st.Eras[len(st.Eras)-1].End = &at
	if hard {
		st.HardDeleted = true
		st.HardDeletedFrom = st.Eras[len(st.Eras)-1].Start
	}
	h.directory.set(car, st)
}

// /authorize answers a hard-deleted car's final era with 403 "deleted", for
// the buyer who deleted it, the buyer's grantee and an anyGrant search alike.
// The seller sold it before, and keeps its era's history as after any sale:
// as former controller and through the grant it gave the insurer.
func TestAuthorizeHardDeleted(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)

	sellers := h.putGrant(org, org, "insurer", readGrant(org, insurer, car, 1, noRedelegation))

	// Sold to the buyer on day 12; the buyer grants the valet.
	buyer := org + "-buyer"
	eras := h.sellTo(car, buyer)
	buyers := h.putGrant(buyer, buyer, "valet", readGrant(buyer, valet, car, 12, noRedelegation))

	status, body := h.authorize(day(14), buyers, valet, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, "before the delete: %v", body)

	// The buyer hard-deletes the car on day 20.
	h.deleteCar(car, eras, day(20), true)

	for label, ask := range map[string]func() (int, map[string]any){
		"the buyer as controller": func() (int, map[string]any) { return h.authorize(day(21), "", buyer, car, "telemetry:read") },
		"the buyer's grant":       func() (int, map[string]any) { return h.authorize(day(21), buyers, valet, car, "telemetry:read") },
		"anyGrant for the valet": func() (int, map[string]any) {
			h.clock = day(21)
			return h.authorizeAny(valet, car, "telemetry:read")
		},
		"anyGrant for the buyer": func() (int, map[string]any) {
			h.clock = day(21)
			return h.authorizeAny(buyer, car, "telemetry:read")
		},
		"a proof of the buyer's grant": func() (int, map[string]any) {
			h.clock = day(21)
			status, _, body := h.proof(buyers, car, valet)
			return status, body
		},
	} {
		status, body := ask()
		assert.Equal(t, http.StatusForbidden, status, "%s: %v", label, body)
		assert.Equal(t, CodeDeleted, body["code"], "%s: %v", label, body)
		// dauth passes the refusal on to whoever asked: it says the car was
		// deleted, never who deleted it.
		assert.Equal(t, delegation.ErrDeleted.Error(), body["error"], label)
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), buyer, "%s: the deleting controller's DID", label)
	}

	// The seller's era is its own.
	status, body = h.authorize(day(21), "", org, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	w := window(t, body, "telemetry:read")
	assert.True(t, w.Contains(day(5)))
	assert.False(t, w.Contains(day(12)), "nothing of the buyer's era")
	_, hasEra := eraOf(t, body)
	assert.False(t, hasEra, "no era is in force")

	status, body = h.authorize(day(21), sellers, insurer, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	w = window(t, body, "telemetry:read")
	assert.True(t, w.Contains(day(5)))
	assert.False(t, w.Contains(day(12)))

	// A stranger is not told about the delete.
	status, body = h.authorize(day(21), "", renter, car, "telemetry:read")
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, CodeNotCovered, body["code"])
}

// A hard delete whose effectiveAt is still ahead (up to did.MaxClockSkew): the
// buyer's era is in force by the clock, but the evaluator already refuses it,
// so the seller's grant covers only the seller's era. The answer must not be
// bound to the buyer's era, or the data service, which refuses any token
// bound to a hard-deleted final era, would refuse the seller's history until
// the tombstone took effect. A tombstone is terminal, so the binding protects
// nothing there; the era-less answer is clipped at hardDeletedFrom instead. A
// soft delete still names its final era until it takes effect.
func TestAuthorizeHardDeletedPendingNoEra(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)
	sellers := h.putGrant(org, org, "insurer", readGrant(org, insurer, car, 1, noRedelegation))
	buyer := org + "-buyer"
	eras := h.sellTo(car, buyer)
	buyers := h.putGrant(buyer, buyer, "valet", readGrant(buyer, valet, car, 12, noRedelegation))

	// Hard, taking effect three minutes after day 20.
	h.deleteCar(car, eras, day(20).Add(3*time.Minute), true)
	status, body := h.authorize(day(20), sellers, insurer, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	w := window(t, body, "telemetry:read")
	assert.True(t, w.Contains(day(5)))
	assert.False(t, w.Contains(day(12)), "nothing of the buyer's era")
	_, hasEra := eraOf(t, body)
	assert.False(t, hasEra, "the seller's answer is not bound to the deleted era: %v", body)

	status, body = h.authorize(day(20), "", org, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	_, hasEra = eraOf(t, body)
	assert.False(t, hasEra, "nor is the former controller's: %v", body)

	status, body = h.authorize(day(20), buyers, valet, car, "telemetry:read")
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, CodeDeleted, body["code"], "the buyer's era is refused before it closes")

	// Soft, pending the same way a day later: unchanged, the final era is
	// named until the tombstone takes effect.
	h.deleteCar(car, eras, day(21).Add(3*time.Minute), false)
	status, body = h.authorize(day(21), sellers, insurer, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	era, hasEra := eraOf(t, body)
	require.True(t, hasEra, body)
	assert.Equal(t, uint64(1), era)
}

// The seller's summary grant after a protected sale and a buyer's hard
// delete is answered with the seller's era 0 history, as any retained grant
// is; after an erasable sale the same grant is refused as deleted.
func TestAuthorizeSummaryGrantAfterSaleAndHardDelete(t *testing.T) {
	for _, erasable := range []bool{false, true} {
		h := newHost(t, store.NewMemoryStore())
		org := newOrgDID()
		car := carOf(org)
		h.fleet(org)
		rec := readGrant(org, insurer, car, 1, noRedelegation)
		rec.Abilities = []string{"summary:read"}
		sellers := h.putGrant(org, org, "summary", rec)
		buyer := org + "-buyer"
		eras := h.sellTo(car, buyer)
		h.deleteCar(car, eras, day(20), true)
		if erasable {
			h.directory.mu.Lock()
			h.directory.states[car].HardDeletedFrom = nil
			h.directory.mu.Unlock()
		}

		status, body := h.authorize(day(21), sellers, insurer, car, "summary:read")
		if erasable {
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeDeleted, body["code"], body)
			continue
		}
		require.Equal(t, http.StatusOK, status, body)
		w := window(t, body, "summary:read")
		assert.True(t, w.Contains(day(5)))
		assert.False(t, w.Contains(day(12)), "nothing of the buyer's era")
	}
}

// An anyGrant search that meets the buyer's deleted grant first goes on to
// the seller's grant, which still covers the seller's era: deleted is the
// answer only when nothing covers.
func TestAuthorizeAnyGrantHardDeletedMixed(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)
	// The host lists a grantee's grants by issuing org, in DID order: this
	// buyer's sorts first, so its deleted grant is tried before the seller's.
	buyer := "did:dimo:a" + strings.TrimPrefix(org, "did:dimo:") + "-buyer"
	require.Less(t, buyer, org)

	sellers := h.putGrant(org, org, "valet", readGrant(org, valet, car, 1, noRedelegation))
	eras := h.sellTo(car, buyer)
	h.putGrant(buyer, buyer, "valet", readGrant(buyer, valet, car, 12, noRedelegation))
	h.deleteCar(car, eras, day(20), true)

	h.clock = day(21)
	status, body := h.authorizeAny(valet, car, "telemetry:read")
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, []any{sellers}, body["chain"])
	w := window(t, body, "telemetry:read")
	assert.True(t, w.Contains(day(5)))
	assert.False(t, w.Contains(day(12)))
}

// The transparency views name a deleted grant's refusal by the same code
// /authorize uses: the buyer's grant and everything below it read
// "deleted", while the seller's grant still lists its coverage.
func TestListingsReportDeleted(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)
	sellers := h.putGrant(org, org, "insurer", readGrant(org, insurer, car, 1, noRedelegation))

	buyer, partner := org+"-buyer", org+"-partner"
	eras := h.sellTo(car, buyer)
	h.publish(partner)
	status, body := h.do(http.MethodPost, "/orgs/"+partner, partner, nil)
	require.Equal(t, http.StatusCreated, status, body)
	buyers := h.putGrant(buyer, buyer, "partner", readGrant(buyer, partner, car, 12,
		delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 2}))
	h.clock = day(13)
	child := h.putGrant(partner, partner, "valet", readGrant(partner, valet, car, 13, noRedelegation, buyers))

	refusals := func(list []any) map[string]any {
		out := map[string]any{}
		for _, d := range list {
			d := d.(map[string]any)
			out[d["uri"].(string)] = d["refused"]
		}
		return out
	}
	descendants := "/orgs/" + buyer + "/delegations/partner/descendants?vehicle=" + car
	h.clock = day(14)
	status, body = h.do(http.MethodGet, descendants, buyer, nil)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, map[string]any{child: nil}, refusals(body["descendants"].([]any)), "before the delete")

	h.deleteCar(car, eras, day(20), true)
	h.clock = day(21)
	status, body = h.do(http.MethodGet, descendants, buyer, nil)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, map[string]any{child: CodeDeleted}, refusals(body["descendants"].([]any)))

	status, body = h.do(http.MethodGet, "/orgs/"+buyer+"/vehicles/"+car+"/access", buyer, nil)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, map[string]any{buyers: CodeDeleted, child: CodeDeleted}, refusals(body["access"].([]any)))

	status, body = h.do(http.MethodGet, "/orgs/"+org+"/vehicles/"+car+"/access", org, nil)
	require.Equal(t, http.StatusOK, status, body)
	access := body["access"].([]any)
	assert.Equal(t, map[string]any{sellers: nil}, refusals(access))
	w := window(t, access[0].(map[string]any)["coverage"].(map[string]any), "telemetry:read")
	assert.True(t, w.Contains(day(5)))
	assert.False(t, w.Contains(day(12)))
}
