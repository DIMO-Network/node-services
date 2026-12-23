package orghost

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMyRoles(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			base := newOrgDID()
			kept, dropped, demoted := base+"-kept", base+"-dropped", base+"-demoted"
			member, other := base+"-member", base+"-other"
			for _, did := range []string{kept, dropped, demoted} {
				h.publish(did)
				status, body := h.do(http.MethodPost, "/orgs/"+did, did, nil)
				require.Equal(t, http.StatusCreated, status, body)
			}

			held := h.grantRole(kept, roleRecord(kept, member, delegation.Covers{Inherit: true}, delegation.AbilityOrgAdmin))
			h.grantRole(kept, roleRecord(kept, other, delegation.Covers{Inherit: true}, delegation.AbilityOrgAdmin))
			// A role the org has since revoked.
			gone := h.grantRole(dropped, roleRecord(dropped, member, delegation.Covers{Inherit: true}, delegation.AbilityOrgAdmin))
			status, body := h.do(http.MethodDelete, "/orgs/"+dropped+"/"+delegation.CollectionRole+"/"+gone[strings.LastIndex(gone, "/")+1:], dropped, nil)
			require.Equal(t, http.StatusOK, status, body)
			// A role in a repository whose DID DIMO later records as a person,
			// who cannot have members.
			h.grantRole(demoted, roleRecord(demoted, member, delegation.Covers{Inherit: true}, delegation.AbilityOrgAdmin))
			status, body = h.do(http.MethodPut, "/parties/"+demoted, dimoDID, map[string]any{"kind": "person"})
			require.Equal(t, http.StatusOK, status, body)

			status, body = h.do(http.MethodGet, "/me/roles", member, nil)
			require.Equal(t, http.StatusOK, status, body)
			roles := body["roles"].([]any)
			require.Len(t, roles, 1, "only the live role in an org that can have members")
			role := roles[0].(map[string]any)
			assert.Equal(t, kept, role["org"])
			assert.Equal(t, held, role["uri"])
			assert.Equal(t, member, role["record"].(map[string]any)["assignee"])

			status, body = h.do(http.MethodGet, "/me/roles", base+"-stranger", nil)
			require.Equal(t, http.StatusOK, status, body)
			assert.Empty(t, body["roles"])

			status, _ = h.do(http.MethodGet, "/me/roles", "", nil)
			assert.Equal(t, http.StatusUnauthorized, status)
		})
	}
}

func TestMyDelegations(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			base := newOrgDID()
			owner, stranger, dealer := base+"-owner", base+"-stranger", base+"-dealer"
			car, notTheirs := base+"-car", base+"-other-car"
			h.clock = day(1)
			for _, did := range []string{owner, stranger, dealer} {
				h.publish(did)
				status, body := h.do(http.MethodPost, "/orgs/"+did, did, nil)
				require.Equal(t, http.StatusCreated, status, body)
			}
			status, body := h.do(http.MethodPut, "/parties/"+owner, dimoDID, map[string]any{"kind": "person"})
			require.Equal(t, http.StatusOK, status, body)
			h.control(car, owner)
			h.control(notTheirs, owner)

			grant := func(from, to, vehicle string) delegation.Record {
				return delegation.Record{
					Type: delegation.TypeDelegation, From: from, To: to, Covers: delegation.Covers{Vehicle: vehicle},
					Abilities:  []string{"telemetry:read"},
					DataWindow: delegation.Window{From: tp(day(1))}, Validity: delegation.Window{From: tp(day(1))},
					Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1),
				}
			}
			put := func(org, rkey string, rec delegation.Record) string {
				t.Helper()
				status, body := h.do(http.MethodPut, "/orgs/"+org+"/"+delegation.CollectionDelegation+"/"+rkey, org, rec)
				require.Equal(t, http.StatusCreated, status, body)
				return body["uri"].(string)
			}
			consent := put(owner, "consent", grant(owner, dealer, car))
			// Anyone may write a record naming the dealer; this one is over a car
			// its issuer does not control, so it gives nothing.
			bogus := put(stranger, "bogus", grant(stranger, dealer, car))
			another := put(owner, "another", grant(owner, dealer, notTheirs))
			put(owner, "elsewhere", grant(owner, stranger, car))

			h.clock = day(2)
			status, body = h.do(http.MethodGet, "/me/delegations", dealer, nil)
			require.Equal(t, http.StatusOK, status, body)
			list := body["delegations"].([]any)
			uris := []string{}
			for _, d := range list {
				d := d.(map[string]any)
				uris = append(uris, d["uri"].(string))
				assert.Nil(t, d["coverage"], "nothing is evaluated without a vehicle")
				assert.Nil(t, d["refused"])
			}
			assert.ElementsMatch(t, []string{consent, bogus, another}, uris)
			assert.Nil(t, body["vehicle"])

			status, body = h.do(http.MethodGet, "/me/delegations?vehicle="+car, dealer, nil)
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, car, body["vehicle"])
			byURI := map[string]map[string]any{}
			for _, d := range body["delegations"].([]any) {
				d := d.(map[string]any)
				byURI[d["uri"].(string)] = d
			}
			require.Len(t, byURI, 2, "a grant naming another car is left out")
			assert.NotContains(t, byURI, another)
			assert.Nil(t, byURI[consent]["refused"])
			assert.True(t, window(t, byURI[consent]["coverage"].(map[string]any), "telemetry:read").Contains(day(2)))
			assert.Nil(t, byURI[bogus]["coverage"])
			assert.NotEmpty(t, byURI[bogus]["refused"])

			// From one party only: a stranger's records about the car are not read.
			only := func(assigner string) []string {
				t.Helper()
				status, body := h.do(http.MethodGet, "/me/delegations?vehicle="+car+"&assigner="+assigner, dealer, nil)
				require.Equal(t, http.StatusOK, status, body)
				got := []string{}
				for _, d := range body["delegations"].([]any) {
					d := d.(map[string]any)
					got = append(got, d["uri"].(string))
					assert.Equal(t, d["uri"] == consent, d["coverage"] != nil)
				}
				return got
			}
			assert.Equal(t, []string{consent}, only(owner))
			assert.Equal(t, []string{bogus}, only(stranger))
			assert.Empty(t, only(owner+"-nobody"))
			// The dealer acts for the stranger, too, whom the owner granted the car.
			h.grantRole(stranger, roleRecord(stranger, dealer, delegation.Covers{Inherit: true}, "telemetry:read"))
			assert.Equal(t, []string{consent}, only(owner))
			for _, q := range []string{"assigner=" + owner, "vehicle=" + car + "&assigner=x"} {
				status, _ = h.do(http.MethodGet, "/me/delegations?"+q, dealer, nil)
				assert.Equal(t, http.StatusBadRequest, status, q)
			}

			status, _ = h.do(http.MethodGet, "/me/delegations?vehicle=not-a-did", dealer, nil)
			assert.Equal(t, http.StatusBadRequest, status)
		})
	}
}

// A stranger writes a dealer 35,000 grants of somebody else's car. Asked about one
// party's only, the host doesn't read them.
func TestMyDelegations_OnePartyOfMany(t *testing.T) {
	url := os.Getenv(store.TestDatabaseURLEnv)
	if url == "" {
		t.Skip("no " + store.TestDatabaseURLEnv)
	}
	st, err := store.NewPostgresStore(t.Context(), url, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	db, err := pgxpool.New(t.Context(), url)
	require.NoError(t, err)
	t.Cleanup(db.Close)
	h := newHost(t, st)
	owner := newOrgDID()
	car, stranger, dealer := carOf(owner), owner+"-stranger", owner+"-dealer"
	h.fleet(owner)
	consent := h.putGrant(owner, owner, "consent", readGrant(owner, dealer, car, 1, noRedelegation))
	h.publish(stranger)
	status, body := h.do(http.MethodPost, "/orgs/"+stranger, stranger, nil)
	require.Equal(t, http.StatusCreated, status, body)
	h.putGrant(stranger, stranger, "one", readGrant(stranger, dealer, car, 1, noRedelegation))
	t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM heads WHERE org = $1`, `DELETE FROM commits WHERE org = $1`} {
			_, _ = db.Exec(context.Background(), q, stranger)
		}
	})
	const n = 35_000
	_, err = db.Exec(t.Context(), `WITH c AS (
			INSERT INTO commits (org, seq, cid, prev, rev, op, collection, rkey, record, committed_by, approved_by, committed_at, sig)
			SELECT org, seq + i, cid || i, '', rev || i, op, collection, rkey || i, record, committed_by, approved_by, committed_at, sig
			FROM commits, generate_series(1, $2::int) i WHERE org = $1 AND rkey = 'one' RETURNING org, collection, rkey, seq)
		INSERT INTO heads (org, collection, rkey, record_seq) SELECT org, collection, rkey, seq FROM c`, stranger, n)
	require.NoError(t, err)

	h.clock = day(2)
	took := time.Hour
	for range 5 {
		start := time.Now()
		status, body = h.do(http.MethodGet, "/me/delegations?vehicle="+car+"&assigner="+owner, dealer, nil)
		took = min(took, time.Since(start))
		require.Equal(t, http.StatusOK, status, body)
		list := body["delegations"].([]any)
		require.Len(t, list, 1)
		assert.Equal(t, consent, list[0].(map[string]any)["uri"])
	}
	t.Logf("one party's of %d: %s", n, took)
	assert.Less(t, took, 200*time.Millisecond)
}
