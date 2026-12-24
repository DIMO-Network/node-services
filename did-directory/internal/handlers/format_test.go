package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// POST /:did decodes strictly: a genesis whose pqCommits is misspelled is
// refused by name, not stored without the commitment.
func TestSubmit_DecodesStrictly(t *testing.T) {
	f := newFixture(t)
	op, d := newAppKey(t).genesis(t, map[string]did.Service{})
	raw, err := json.Marshal(op)
	require.NoError(t, err)

	for name, c := range map[string]struct{ old, new, want string }{
		"unknown":    {`"prev":`, `"pqcommitments":["z"],"prev":`, "pqcommitments"},
		"wrong case": {`"prev":`, `"PQCommits":["z"],"prev":`, "PQCommits"},
		"duplicate":  {`"alg":`, `"alg":"ES256K","alg":`, `appears twice`},
		"trailing":   {`"}`, `"}{}`, "after top-level value"},
	} {
		t.Run(name, func(t *testing.T) {
			i := strings.LastIndex(string(raw), c.old)
			body := string(raw[:i]) + c.new + string(raw[i+len(c.old):])
			status, answer := f.post("/"+d, []byte(body))
			assert.Equal(t, http.StatusBadRequest, status, string(answer))
			assert.Contains(t, string(answer), "invalid operation JSON")
			assert.Contains(t, string(answer), c.want)
		})
	}
	status, _ := f.get("/" + d)
	assert.Equal(t, http.StatusNotFound, status, "nothing was stored")
	status, body := f.post("/"+d, raw)
	assert.Equal(t, http.StatusOK, status, string(body))
}

// The rules of the format run in the shared path, so a mirror refuses what the
// registry refuses, and with the same words.
func TestFormatRulesHoldOnReplay(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	st := storetest.Memory(t)
	v := NewValidator(st, did.NetworkProd, 0)
	k := newAppKey(t)
	gen, d := k.genesis(t, map[string]did.Service{})
	acc, err := v.CheckReplay(ctx, d, gen, now, nil)
	require.NoError(t, err)
	require.NoError(t, errOf(st.AppendAfter(ctx, acc.Request(d, gen))))

	update := func(edit func(*did.Operation)) *did.Operation {
		op := &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{k.did}, VerificationMethods: map[string]string{"signing": k.did},
			AlsoKnownAs: []string{}, Services: map[string]did.Service{}, Prev: &acc.CID}
		edit(op)
		return k.sign(t, op)
	}
	require.NoError(t, errOnly(v.CheckReplay(ctx, d, update(func(*did.Operation) {}), now, nil)))

	constGenesis := func() (*did.Operation, string) {
		op := k.sign(t, &did.Operation{Type: did.OpTypeCreate, Network: "const1", RotationKeys: []string{k.did},
			VerificationMethods: map[string]string{"signing": k.did}, Services: map[string]did.Service{}})
		id, err := did.DeriveFromGenesis(op)
		require.NoError(t, err)
		return op, id
	}
	foreign, foreignDID := constGenesis()
	unsigned := update(func(*did.Operation) {})
	unsigned.Alg = ""
	otherAlg := update(func(*did.Operation) {})
	otherAlg.Alg = didkey.AlgES256K

	for name, c := range map[string]struct {
		did  string
		op   *did.Operation
		want error
	}{
		"another network's genesis": {foreignDID, foreign, did.ErrNetwork},
		"network on an update":      {d, update(func(o *did.Operation) { o.Network = "const1" }), did.ErrNetwork},
		"no alg":                    {d, unsigned, did.ErrUnknownAlg},
		"an alg no key has":         {d, otherAlg, did.ErrNoKeyForAlg},
		"a bad id":                  {d, update(func(o *did.Operation) { o.Services["a b"] = did.Service{} }), did.ErrBadID},
		"a tombstone with state":    {d, update(func(o *did.Operation) { o.Type = did.OpTypeTombstone }), did.ErrTombstoneState},
	} {
		t.Run(name, func(t *testing.T) {
			_, onSubmission := v.CheckSubmission(ctx, c.did, c.op, now, nil)
			rej, ok := IsRejection(onSubmission)
			require.True(t, ok, "%v", onSubmission)
			assert.Equal(t, http.StatusBadRequest, rej.Status)
			assert.Contains(t, rej.Body["error"], c.want.Error())

			_, onReplay := v.CheckReplay(ctx, c.did, c.op, now, nil)
			replayed, ok := IsRejection(onReplay)
			require.True(t, ok, "%v", onReplay)
			assert.Equal(t, rej, replayed)
		})
	}

	// The same const1 genesis is what a const1 registry accepts, once. Sent
	// again, it is an operation on a DID that exists.
	st = storetest.Memory(t)
	v = NewValidator(st, "const1", 0)
	acc, err = v.CheckSubmission(ctx, foreignDID, foreign, now, nil)
	require.NoError(t, err)
	require.NoError(t, errOf(st.AppendAfter(ctx, acc.Request(foreignDID, foreign))))
	_, err = v.CheckSubmission(ctx, foreignDID, foreign, now, nil)
	rej, ok := IsRejection(err)
	require.True(t, ok, "%v", err)
	assert.Contains(t, rej.Body["error"], did.ErrNetwork.Error()+": an operation on an existing DID carries no network")
}

func errOnly(_ *Accepted, err error) error { return err }
