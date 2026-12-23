package orghost

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An old replica, during a rolling update, stores a controller's opening without
// the commitment that finds it, as anything may that doesn't know of it. What
// that controller granted, whom it hired and above all the holds that chain from
// it count all the same, from the first question on: for the controller now and
// for the one before.
func TestAuthorize_OpeningsWithoutACommitment(t *testing.T) {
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
	seller := newOrgDID()
	car, buyer := carOf(seller), seller+"-buyer"
	h.fleet(seller)

	// Each owner lets a reader read, a crew unlock, a member act for it, and a
	// platform pass on a hold over unlocking, which it does to a driver.
	type question struct {
		day                  int
		uri, caller, ability string
		want                 int
		code                 string
	}
	var questions []question
	set := func(owner string, from, ask int) {
		h.clock = day(from)
		reader, crew, member, platform, driver := owner+"-reader", owner+"-crew", owner+"-member", owner+"-platform", owner+"-driver"
		h.publish(platform)
		status, body := h.do(http.MethodPost, "/orgs/"+platform, platform, nil)
		require.Equal(t, http.StatusCreated, status, body)
		give := func(as, to, key string, abilities, exclusive []string, redelegate delegation.Redelegate, basis ...string) string {
			rec := delegation.Record{
				Type: delegation.TypeDelegation, From: as, To: to, Basis: basis, Covers: delegation.Covers{Vehicle: car},
				Abilities: abilities, Exclusive: exclusive, Validity: delegation.Window{From: tp(day(from))}, Redelegate: redelegate, CreatedAt: day(from),
			}
			// Straight into the store: who must approve a hold is not what this is about.
			data, err := h.repo.Prepare(as, delegation.CollectionDelegation, key, policy(t, &rec), "")
			require.NoError(t, err)
			_, err = h.repo.Put(t.Context(), as, delegation.CollectionDelegation, key, data, "", nil, nil)
			require.NoError(t, err)
			return "at://" + as + "/" + delegation.CollectionDelegation + "/" + key
		}
		read := give(owner, reader, "read", []string{"telemetry:read"}, nil, noRedelegation)
		unlock := give(owner, crew, "unlock", []string{"command:unlock"}, nil, noRedelegation)
		pass := give(owner, platform, "platform", []string{"command:unlock"}, nil, delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 2, Exclusive: true})
		hold := give(platform, driver, "hold", []string{"command:unlock"}, []string{"command:unlock"}, noRedelegation, pass)
		h.grantRole(owner, roleRecord(owner, member, delegation.Covers{Inherit: true}, "telemetry:read", "telemetry:write"))
		questions = append(questions,
			question{ask, unlock, crew, "command:unlock", 403, CodeExclusiveHold},
			question{ask, "any", crew, "command:unlock", 403, CodeExclusiveHold},
			question{ask, "", owner, "command:unlock", 403, CodeExclusiveHold},
			question{ask, hold, driver, "command:unlock", 200, ""},
			question{ask, "any", driver, "command:unlock", 200, ""},
			question{ask, read, reader, "telemetry:read", 200, ""},
			question{ask, "any", reader, "telemetry:read", 200, ""},
			question{ask, "", member, "telemetry:read", 200, ""},
			question{ask, "any", member, "telemetry:write", 200, ""},
		)
	}
	set(seller, 1, 5)
	h.sellTo(car, buyer)
	set(buyer, 13, 15)

	ask := func(q question) string {
		t.Helper()
		h.clock = day(q.day)
		req := AuthorizeRequest{URI: q.uri, Caller: q.caller, Vehicle: car, Abilities: []string{q.ability}}
		if q.uri == "any" {
			req.URI, req.AnyGrant = "", true
		}
		status, body := h.do(http.MethodPost, "/authorize", dauthDID, req)
		answer, err := json.Marshal(body)
		require.NoError(t, err)
		if strings.HasPrefix(q.uri, "at:") {
			proven, p, _ := h.proof(q.uri, car, q.caller)
			require.Equal(t, status, proven)
			if p != nil {
				return fmt.Sprintf("%d %s proof %+v %s", status, answer, p.Coverage, strings.Join(rkeys(p.Commits), ","))
			}
		}
		return fmt.Sprintf("%d %s", status, answer)
	}
	want := make([]string, len(questions))
	for i, q := range questions {
		want[i] = ask(q)
		require.True(t, strings.HasPrefix(want[i], fmt.Sprint(q.want)) && strings.Contains(want[i], q.code), "%+v: %s", q, want[i])
	}

	opens := func(value any, owners ...string) {
		t.Helper()
		tag, err := db.Exec(t.Context(), `UPDATE commits SET opens = $1 WHERE rkey = $2 AND org = ANY ($3)`, value, car, owners)
		require.NoError(t, err)
		require.EqualValues(t, len(owners), tag.RowsAffected())
	}
	for name, owners := range map[string][]string{"now": {buyer}, "before": {seller}, "both": {buyer, seller}} {
		for i, q := range questions {
			opens(nil, owners...) // each time, as the answer stores what was missing
			assert.Equal(t, want[i], ask(q), "%s: %+v", name, q)
		}
		var left int
		require.NoError(t, db.QueryRow(t.Context(), `SELECT count(*) FROM commits WHERE rkey = $1 AND opens IS NULL`, car).Scan(&left))
		assert.Zero(t, left, "stored as it was found")
	}
	// One that is wrong can't be told from another's claim, so its controller's
	// grants aren't found. But a chain that reaches that controller shows it, and is
	// refused as unavailable, not answered as if there were no holds.
	for _, wrong := range []string{"", "sha256:wrong"} {
		opens(wrong, buyer)
		for i, q := range questions {
			got := ask(q)
			switch {
			case q.day == 5:
				before, _, _ := strings.Cut(want[i], " proof") // that has the buyer's claims in it
				assert.True(t, strings.HasPrefix(got, before), "%+v: %s", q, got)
			case strings.HasPrefix(q.uri, "at:"), q.caller == buyer:
				assert.True(t, strings.HasPrefix(got, "500 "), "%+v: %s", q, got)
			default:
				assert.True(t, strings.HasPrefix(got, "403 "), "%+v: %s", q, got)
			}
		}
	}
}

// A controller without records on this host is another thing than one that can't
// be found: nothing that would start from it holds, and that is an answer.
func TestAuthorize_ControllerElsewhere(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			seller := newOrgDID()
			car := carOf(seller)
			h.fleet(seller)
			grant := h.putGrant(seller, seller, "reader", readGrant(seller, "did:dimo:reader", car, 1, noRedelegation))
			h.sell(car, day(12)) // to somebody with no opening here
			status, body := h.authorize(day(14), grant, "did:dimo:reader", car, "telemetry:read")
			require.Equal(t, http.StatusOK, status, body)
			assert.True(t, window(t, body, "telemetry:read").Contains(day(11)))
			assert.False(t, window(t, body, "telemetry:read").Contains(day(13)))
			status, body = h.authorize(day(14), "", "did:dimo:somebody", car, "telemetry:read")
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeNotCovered, body["code"])
			status, body = h.authorizeAny("did:dimo:somebody", car, "telemetry:read")
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeNotCovered, body["code"])

			nobodys := seller + "-nobodys"
			h.directory.set(nobodys, h.directory.states[car])
			status, body = h.authorizeAny(seller, nobodys, "telemetry:read")
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeNotCovered, body["code"])
		})
	}
}
