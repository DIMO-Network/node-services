package orghost

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Whatever table the database keeps a request waiting for, the answer is the usual
// one, or that the caller should try again. It is never a refusal, that something
// doesn't exist, or a list without what couldn't be read.
func TestDatabaseTakesTooLong(t *testing.T) {
	ownStores(t) // makes the tables, and sets the environment to where they are
	dbURL := os.Getenv(store.TestDatabaseURLEnv)
	if dbURL == "" {
		t.Skip("no " + store.TestDatabaseURLEnv)
	}
	admin, err := pgxpool.New(t.Context(), dbURL)
	require.NoError(t, err)
	t.Cleanup(admin.Close)
	u, err := url.Parse(dbURL)
	require.NoError(t, err)
	q := u.Query()
	q.Set("statement_timeout", "100")
	u.RawQuery = q.Encode()
	st, err := store.NewPostgresStore(t.Context(), u.String(), zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	h := newHost(t, st)
	owner := newOrgDID()
	car, dealer, member := carOf(owner), owner+"-dealer", owner+"-member"
	h.fleet(owner)
	h.clock = day(2)
	h.grantRole(owner, roleRecord(owner, member, delegation.Covers{Inherit: true}, delegation.AbilityOrgRead, "delegation:create", "telemetry:read"))
	uri := h.putGrant(owner, owner, "grant", readGrant(owner, dealer, car, 1, noRedelegation))
	status, body := h.do(http.MethodPost, "/orgs/"+owner+"/"+delegation.CollectionRole, owner,
		roleRecord(owner, owner+"-crew", delegation.Covers{Inherit: true}, "command:unlock"))
	require.Equal(t, http.StatusAccepted, status, body)

	// What is written goes where nothing is read, so that the usual answers stay the same.
	other := newOrgDID()
	h.fleet(other)
	h.grantRole(other, roleRecord(other, member, delegation.Covers{Inherit: true}, delegation.AbilityOrgRead, "delegation:create", "telemetry:read"))
	elsewhere := readGrant(other, other+"-dealer", carOf(other), 1, noRedelegation)
	h.putGrant(member, other, "grant", elsewhere)

	org := "/orgs/" + owner
	ask := func(req AuthorizeRequest) AuthorizeRequest {
		req.Vehicle, req.Abilities = car, []string{"telemetry:read"}
		return req
	}
	requests := []struct {
		method, path, as string
		body             any
	}{
		{"POST", authorizePath, dauthDID, ask(AuthorizeRequest{Caller: owner})},
		{"POST", authorizePath, dauthDID, ask(AuthorizeRequest{Caller: dealer, URI: uri})},
		{"POST", authorizePath, dauthDID, ask(AuthorizeRequest{Caller: member, URI: uri})},
		{"POST", authorizePath, dauthDID, ask(AuthorizeRequest{Caller: dealer, AnyGrant: true})},
		{"POST", authorizePath, dauthDID, ask(AuthorizeRequest{Caller: member, AnyGrant: true})},
		{"POST", authorizePath, dauthDID, ask(AuthorizeRequest{Caller: "did:dimo:nobody", AnyGrant: true})},
		{"GET", "/parties/" + owner, owner, nil},
		{"GET", "/me/roles", member, nil},
		{"GET", "/me/delegations", dealer, nil},
		{"GET", "/me/delegations?vehicle=" + car, dealer, nil},
		{"GET", "/me/delegations?vehicle=" + car + "&assigner=" + owner, dealer, nil},
		{"GET", org, member, nil},
		{"GET", org + "/commits", owner, nil},
		{"GET", org + "/pending", member, nil},
		{"GET", org + "/delegations/grant/proof", dealer, nil},
		{"GET", org + "/delegations/grant/descendants", member, nil},
		{"GET", org + "/delegations/grant/vehicles", member, nil},
		{"GET", org + "/vehicles/" + car + "/access", member, nil},
		{"GET", org + "/" + delegation.CollectionDelegation, member, nil},
		{"GET", org + "/" + delegation.CollectionDelegation + "/grant", member, nil},
		{"GET", org + "/" + delegation.CollectionDelegation + "/none", member, nil},
		{"POST", org + "/revoke-authored-by", member, map[string]any{"member": owner + "-admin", "since": "2020-01-01T00:00:00Z"}},
		{"DELETE", org + "/" + delegation.CollectionDelegation + "/none", member, nil},
		{"DELETE", org + "/pending/none", member, nil},
		{"POST", "/orgs/" + owner, owner, nil},
		{"PUT", "/orgs/" + other + "/" + delegation.CollectionDelegation + "/grant", member, elsewhere},
	}
	type answer struct {
		status int
		body   string
	}
	do := func(i int) answer {
		r := requests[i]
		status, body := h.do(r.method, r.path, r.as, r.body)
		if r.method == http.MethodPut && status < 300 {
			body = nil // each is a new version
		}
		data, err := json.Marshal(body)
		require.NoError(t, err)
		return answer{status, string(data)}
	}
	busy := answer{http.StatusServiceUnavailable, `{"code":"busy","error":"busy, retry later"}`}
	usual := make([]answer, len(requests))
	for i := range requests {
		require.Eventually(t, func() bool { usual[i] = do(i); return usual[i].status != busy.status }, 10*time.Second, 10*time.Millisecond)
		assert.NotEqual(t, http.StatusInternalServerError, usual[i].status, requests[i].path)
	}
	for _, table := range []string{"orgs", "commits", "heads", "parties", "pending"} {
		tx, err := admin.Begin(t.Context())
		require.NoError(t, err)
		_, err = tx.Exec(t.Context(), `LOCK TABLE `+table+` IN ACCESS EXCLUSIVE MODE`)
		require.NoError(t, err)
		waited := 0
		for i, r := range requests {
			got := do(i)
			if got == busy {
				waited++
				continue
			}
			assert.Equal(t, usual[i], got, "%s: %s %s", table, r.method, r.path)
		}
		t.Logf("%s: %d of %d try again", table, waited, len(requests))
		assert.Positive(t, waited, table)
		require.NoError(t, tx.Rollback(context.Background()))
	}
}
