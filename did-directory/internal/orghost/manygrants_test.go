package orghost

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// How many grants somebody writes is felt only by those whom they could let or
// keep out anyway. A former controller and a partner whose grant was revoked or
// allows no exclusive hold change nothing about the car.
func TestAuthorize_ManyGrants(t *testing.T) {
	const unlock, read, write = "command:unlock", "telemetry:read", "telemetry:write"
	mem := store.NewMemoryStore()
	h := newHost(t, mem)
	seller := newOrgDID()
	car, buyer := carOf(seller), seller+"-buyer"
	h.fleet(seller)
	h.sellTo(car, buyer)
	put := func(from, to, key string, rec delegation.Record) string {
		t.Helper()
		rec.Type, rec.From, rec.To, rec.CreatedAt = delegation.TypeDelegation, from, to, day(13)
		if rec.Covers == (delegation.Covers{}) {
			rec.Covers = delegation.Covers{Vehicle: car}
		}
		if rec.Redelegate.Mode == "" {
			rec.Redelegate = noRedelegation
		}
		uri := "at://" + from + "/" + delegation.CollectionDelegation + "/" + key
		head, err := mem.Head(t.Context(), from)
		require.NoError(t, err)
		c := repo.Committed{Commit: repo.Commit{DID: from, Seq: head.Seq + 1, Prev: head.CID, Rev: key, Op: repo.OpCreate, Collection: delegation.CollectionDelegation, RKey: key, CommittedAt: day(13), Record: policy(t, &rec)}}
		c.CID = fmt.Sprint(from, c.Seq)
		require.NoError(t, mem.AppendAfter(t.Context(), head, c))
		return uri
	}
	many := func(from, to, key string, rec delegation.Record) {
		t.Helper()
		for i := range maxGrants + 1 {
			put(from, to, fmt.Sprint(key, i), rec)
		}
	}
	passes := func(exclusive bool) delegation.Redelegate {
		return delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 3, Exclusive: exclusive}
	}
	partner, trusted, relay, app := buyer+"-partner", buyer+"-trusted", buyer+"-relay", buyer+"-app"
	for _, did := range []string{partner, trusted} {
		h.clock = day(13)
		h.publish(did)
		status, body := h.do(http.MethodPost, "/orgs/"+did, did, nil)
		require.Equal(t, http.StatusCreated, status, body)
	}
	put(buyer, relay, "relay", delegation.Record{Abilities: []string{write, read}})
	toPartner := put(buyer, partner, "partner", delegation.Record{Abilities: []string{read, unlock}, Redelegate: passes(false)})
	toTrusted := put(buyer, trusted, "trusted", delegation.Record{Abilities: []string{read, unlock}, Redelegate: passes(true)})
	ask := func(want int, caller string, abilities ...string) map[string]any {
		t.Helper()
		h.clock = day(14)
		status, body := h.authorizeAny(caller, car, abilities...)
		answer, _ := json.Marshal(body)
		assert.Equal(t, want, status, "%s %v: %s", caller, abilities, answer)
		return body
	}
	fine := func() {
		t.Helper()
		ask(http.StatusOK, relay, write)
		ask(http.StatusOK, relay, read)
		ask(http.StatusOK, buyer, unlock)
		assert.Equal(t, CodeNotCovered, ask(http.StatusForbidden, app, unlock)["code"])
	}
	fine()

	// The seller: grants of its own time, and exclusive ones.
	many(seller, relay, "s", delegation.Record{Abilities: []string{write}, Redelegate: passes(true)})
	fine()
	// Whoever may be let in by one of so many that not all were looked at doesn't
	// hear that there is none.
	ask(http.StatusInternalServerError, app, read)
	assert.True(t, len(ask(http.StatusOK, seller, read)["chain"].([]any)) == 1)

	// The partner, who may pass on what it has, but not hold.
	many(partner, relay, "p", delegation.Record{Abilities: []string{read}, Basis: []string{toPartner}, Exclusive: nil, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 2}})
	ask(http.StatusOK, relay, write)
	ask(http.StatusOK, buyer, unlock)
	ask(http.StatusInternalServerError, app, unlock)

	// Somebody whom the buyer let hold the car can keep others out with one grant.
	// With too many nobody is told that nobody holds it, until the buyer revokes.
	many(trusted, app, "t", delegation.Record{Abilities: []string{unlock}, Basis: []string{toTrusted}, Exclusive: []string{unlock}})
	ask(http.StatusInternalServerError, buyer, unlock)
	head, err := mem.Head(t.Context(), buyer)
	require.NoError(t, err)
	require.NoError(t, mem.AppendAfter(t.Context(), head, repo.Committed{CID: "x", Commit: repo.Commit{DID: buyer, Seq: head.Seq + 1, Prev: head.CID, Rev: "x",
		Op: repo.OpTombstone, Collection: delegation.CollectionDelegation, RKey: "trusted", CommittedAt: day(13)}}))
	back := ask(http.StatusOK, buyer, unlock)
	assert.Equal(t, []any{unlock}, back["live"])
	ask(http.StatusOK, relay, read)
}
