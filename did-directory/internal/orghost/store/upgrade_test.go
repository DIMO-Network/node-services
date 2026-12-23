package store

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// schemaOfItsOwn is a database URL whose schema is new and dropped after.
func schemaOfItsOwn(t *testing.T) (dbURL string, admin *pgxpool.Pool) {
	t.Helper()
	base := os.Getenv(TestDatabaseURLEnv)
	if base == "" {
		t.Skip("no " + TestDatabaseURLEnv)
	}
	schema := fmt.Sprintf("orghost_upgrade_%d", time.Now().UnixNano())
	u, err := url.Parse(base)
	require.NoError(t, err)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	admin, err = pgxpool.New(t.Context(), u.String())
	require.NoError(t, err)
	_, err = admin.Exec(t.Context(), "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); admin.Close() })
	return u.String(), admin
}

// longDID does not compress, so an index row really holds all of it.
func longDID(n int) string {
	var b strings.Builder
	b.WriteString("did:dimo:")
	for b.Len() < n {
		b.WriteByte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[rand.IntN(62)])
	}
	return b.String()
}

// A database from before the by-vehicle indexes may hold a delegation whose two
// DIDs together are longer than a btree row. The store must start on it, twice,
// and find that grant; and take another such.
func TestPostgres_StartsOnLongDIDs(t *testing.T) {
	dbURL, admin := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	// Back to the schema of af4ffb1.
	_, err = admin.Exec(t.Context(), `DROP INDEX commits_assignee_vehicle_hash_idx, commits_org_vehicle_hash_idx, commits_redelegable_idx, commits_org_exclusive_target_idx; DROP TABLE openings`)
	require.NoError(t, err)
	org := newOrg(t, s)
	relay, car := longDID(2200), longDID(2200)
	grant := func(target string) string {
		return `{"assignee":"` + relay + `","permission":[{"target":"` + target + `"}]}`
	}
	appendRecord(t, s, org, repo.OpCreate, "network.dimo.delegation", "long", grant(car), "")
	opening := control.Opening{Controller: org, Era: 1, Salt: strings.Repeat("A", 43)}
	commitment, err := control.Commit(opening)
	require.NoError(t, err)
	_, err = admin.Exec(t.Context(), `INSERT INTO commits (org, seq, cid, prev, rev, op, collection, rkey, record, committed_by, approved_by, committed_at, sig)
		VALUES ($1, 0, '', '', '', 'create', 'network.dimo.org.vehicleControl', $2, $3, 'x', '{}', now(), '')`,
		org, car, fmt.Sprintf(`{"controller":%q,"era":1,"salt":%q}`, org, opening.Salt))
	require.NoError(t, err)
	require.NoError(t, s.Close())

	for i := range 2 {
		s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
		require.NoError(t, err, "start %d", i)
		controllers, err := s.Controllers(t.Context(), car, []string{commitment})
		require.NoError(t, err)
		assert.Equal(t, []string{org}, controllers, "an opening from before there was a table for them")
		got, err := s.AssignedOver(t.Context(), relay, car)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "long", got[0].RKey)
		other := longDID(2200)
		appendRecord(t, s, org, repo.OpCreate, "network.dimo.delegation", fmt.Sprintf("new-%d", i), grant(other), "")
		got, err = s.AssignedOver(t.Context(), relay, other)
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.NoError(t, s.Close())
	}
}

// A membership is any org's to write, about any vehicle. One whose times
// Postgres can't cast must not fail the question about that vehicle.
func TestStore_UncastableMembershipTimes(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			victim, attacker := newOrg(t, s), newOrg(t, s)
			car, at := victim+"-car", time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
			tag := func(org string) string { return "at://" + org + "/network.dimo.org.tag/t" }
			memberships, delegations := "network.dimo.org.tagMembership", "network.dimo.delegation"
			appendRecord(t, s, victim, repo.OpCreate, memberships, "m", `{"tag":"`+tag(victim)+`","vehicle":"`+car+`","joinedAt":"2026-01-01T00:00:00Z"}`, "")
			appendRecord(t, s, victim, repo.OpCreate, delegations, "hold", `{"assignee":"did:dimo:x","permission":[{"target":"`+tag(victim)+`"}],"dimo:exclusive":["dimo:command.lock"]}`, "")
			for i, times := range []string{
				`"joinedAt":"0000-01-01T00:00:00Z"`, `"joinedAt":"2020-01-01T00:00:00+20:00"`, `"joinedAt":"yesterday"`, `"joinedAt":7`, `"x":1`,
				`"joinedAt":"2020-01-01T00:00:00Z","leftAt":"0000-01-01T00:00:00Z"`, `"joinedAt":"2020-01-01T00:00:00Z","leftAt":{}`,
			} {
				appendRecord(t, s, attacker, repo.OpCreate, memberships, fmt.Sprintf("bad%d", i), `{"tag":"`+tag(attacker)+`","vehicle":"`+car+`",`+times+`}`, "")
			}
			for i, ex := range []string{`"all"`, `[]`, `{}`, `null`, `3`} { // not claims, and not errors
				appendRecord(t, s, attacker, repo.OpCreate, delegations, fmt.Sprintf("odd%d", i), `{"assignee":"did:dimo:x","permission":[{"target":"`+car+`"}],"dimo:exclusive":`+ex+`}`, "")
			}
			holds, err := s.Exclusives(t.Context(), car, []string{attacker, victim}, at)
			require.NoError(t, err)
			require.Len(t, holds, 1)
			assert.Equal(t, "hold", holds[0].RKey)
			n, err := s.TagSize(t.Context(), victim, tag(victim), at)
			require.NoError(t, err)
			assert.Equal(t, 1, n)
			_, err = s.TagSize(t.Context(), attacker, tag(attacker), at)
			assert.NoError(t, err)
		})
	}
}

// Anybody may write about any vehicle into a repository of their own, and give
// anybody a role or a grant. These lookups run for every /authorize about the
// vehicle, so none may read what strangers wrote, and the grant and the hold that
// are real must still be found.
func TestPostgresStore_StrangersRecords(t *testing.T) {
	dbURL, _ := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	owner, foreign := newOrg(t, s), newOrg(t, s)
	car, member, at := owner+"-car", owner+"-member", time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	tag := "at://" + owner + "/network.dimo.org.tag/t"
	add := func(coll, rkey, record string) { appendRecord(t, s, owner, repo.OpCreate, coll, rkey, record, "") }
	opening := control.Opening{Controller: owner, Era: 1, Salt: strings.Repeat("A", 43)}
	commitment, err := control.Commit(opening)
	require.NoError(t, err)
	add("network.dimo.org.vehicleControl", car, fmt.Sprintf(`{"controller":%q,"era":1,"salt":%q}`, owner, opening.Salt))
	add("network.dimo.org.tagMembership", "m", `{"tag":"`+tag+`","vehicle":"`+car+`","joinedAt":"2026-01-01T00:00:00Z"}`)
	add("network.dimo.delegation", "hold", `{"assignee":"`+member+`","permission":[{"target":"`+tag+`"}],"dimo:exclusive":["dimo:command.lock"]}`)
	add("network.dimo.org.role", "r", `{"assignee":"`+member+`","permission":[{"target":"dimo:inherit"}]}`)

	const n = 50_000
	exclusive := `'dimo:exclusive', json_build_array('x'), 'dimo:redelegate', json_build_object('mode', 'attenuated'))`
	for i, r := range []struct{ coll, record string }{
		{"network.dimo.org.tagMembership", `json_build_object('tag', 'at://' || $1::text || '/network.dimo.org.tag/' || i, 'vehicle', $2::text, 'joinedAt', '2026-01-01T00:00:00Z')`},
		{"network.dimo.delegation", `json_build_object('assignee', $3::text, 'permission', json_build_array(json_build_object('target', 'at://' || $1::text || '/network.dimo.org.tag/' || i)), ` + exclusive},
		{"network.dimo.delegation", `json_build_object('assignee', $3::text, 'permission', json_build_array(json_build_object('target', $2::text)), ` + exclusive},
		{"network.dimo.org.role", `json_build_object('assignee', $3::text, 'permission', json_build_array(json_build_object('target', 'dimo:inherit')))`},
		{"network.dimo.org.vehicleControl", `json_build_object('controller', $1::text, 'era', i)`},
	} {
		_, err = s.pool.Exec(t.Context(), `
			INSERT INTO commits (org, seq, cid, prev, rev, op, collection, rkey, record, committed_by, approved_by, committed_at, sig)
			SELECT $1::text, $4::int + i, 'c' || ($4::int + i), '', 'r' || i, 'create', $5::text,
				CASE WHEN $5::text LIKE '%vehicleControl' THEN $2::text ELSE $4::int || '-' || i END,
				(CASE WHEN $3::text <> '' THEN `+r.record+` END)::text, 'x', '{}', now(), ''
			FROM generate_series(1, $6::int) i`, foreign, car, member, (i+1)*1_000_000, r.coll, n)
		require.NoError(t, err)
	}
	for _, q := range []string{
		`INSERT INTO heads (org, collection, rkey, record_seq) SELECT org, collection, rkey, max(seq) FROM commits WHERE org = $1 GROUP BY 1, 2, 3`,
		`INSERT INTO openings (org, seq, vehicle, commitment) SELECT org, seq, rkey, 'sha256:' || seq FROM commits WHERE org = $1 AND collection LIKE '%vehicleControl'`,
	} {
		_, err = s.pool.Exec(t.Context(), q, foreign)
		require.NoError(t, err)
	}

	for _, analyzed := range []bool{false, true} {
		if analyzed {
			_, err := s.pool.Exec(t.Context(), `ANALYZE commits, heads, openings`)
			require.NoError(t, err)
		}
		// More than five times: from then on Postgres may plan without the values.
		for i := range 7 {
			start := time.Now()
			controllers, err := s.Controllers(t.Context(), car, []string{commitment})
			require.NoError(t, err)
			require.Equal(t, []string{owner}, controllers)
			orgs, err := s.Parties(t.Context(), controllers, car)
			require.NoError(t, err)
			require.Equal(t, []string{owner}, orgs)
			acting, err := s.ActingFor(t.Context(), member, orgs)
			require.NoError(t, err)
			require.Equal(t, []string{owner}, acting)
			grants, err := s.GrantsOver(t.Context(), member, car, orgs)
			require.NoError(t, err)
			require.Len(t, grants, 1)
			holds, err := s.Exclusives(t.Context(), car, orgs, at)
			require.NoError(t, err)
			require.Len(t, holds, 1)
			assert.Equal(t, "hold", holds[0].RKey)
			took := time.Since(start)
			t.Logf("analyzed %v, %d: %s", analyzed, i, took)
			// A few milliseconds; reading the n rows of one kind takes far longer.
			assert.Less(t, took, 100*time.Millisecond)
		}
	}
}
