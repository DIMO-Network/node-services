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
	_, err = admin.Exec(t.Context(), `DROP INDEX commits_assignee_vehicle_hash_idx, commits_membership_vehicle_hash_idx`)
	require.NoError(t, err)
	org := newOrg(t, s)
	relay, car := longDID(2200), longDID(2200)
	grant := func(target string) string {
		return `{"assignee":"` + relay + `","permission":[{"target":"` + target + `"}]}`
	}
	appendRecord(t, s, org, repo.OpCreate, "network.dimo.delegation", "long", grant(car), "")
	require.NoError(t, s.Close())

	for i := range 2 {
		s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
		require.NoError(t, err, "start %d", i)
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
			holds, err := s.Exclusives(t.Context(), car, at)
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

// One foreign org puts the vehicle in 20,000 of its tags. Exclusives runs for
// every /authorize about the vehicle, so it must not read them all, and must
// still find the hold that is real.
func TestPostgresStore_ManyForeignMemberships(t *testing.T) {
	dbURL := os.Getenv(TestDatabaseURLEnv)
	if dbURL == "" {
		t.Skip("no " + TestDatabaseURLEnv)
	}
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	owner, foreign := newOrg(t, s), newOrg(t, s)
	car, at := owner+"-car", time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	tag := "at://" + owner + "/network.dimo.org.tag/t"
	appendRecord(t, s, owner, repo.OpCreate, "network.dimo.org.tagMembership", "m", `{"tag":"`+tag+`","vehicle":"`+car+`","joinedAt":"2026-01-01T00:00:00Z"}`, "")
	appendRecord(t, s, owner, repo.OpCreate, "network.dimo.delegation", "hold", `{"assignee":"did:dimo:x","permission":[{"target":"`+tag+`"}],"dimo:exclusive":["dimo:command.lock"]}`, "")
	const n = 20_000
	_, err = s.pool.Exec(t.Context(), `INSERT INTO commits (org, seq, cid, prev, rev, op, collection, rkey, record, committed_by, approved_by, committed_at, sig)
		SELECT $1, 1000 + i, 'c' || i, '', 'r' || i, 'create', 'network.dimo.org.tagMembership', 'm' || i,
			json_build_object('tag', 'at://' || $1 || '/network.dimo.org.tag/' || i, 'vehicle', $2::text, 'joinedAt', '2026-01-01T00:00:00Z')::text, 'x', '{}', now(), ''
		FROM generate_series(1, $3::int) i`, foreign, car, n)
	require.NoError(t, err)
	_, err = s.pool.Exec(t.Context(), `INSERT INTO heads (org, collection, rkey, record_seq)
		SELECT $1, 'network.dimo.org.tagMembership', 'm' || i, 1000 + i FROM generate_series(1, $2::int) i`, foreign, n)
	require.NoError(t, err)
	for _, analyzed := range []bool{false, true} {
		if analyzed {
			_, err := s.pool.Exec(t.Context(), `ANALYZE commits, heads`)
			require.NoError(t, err)
		}
		start := time.Now()
		holds, err := s.Exclusives(t.Context(), car, at)
		took := time.Since(start)
		require.NoError(t, err)
		require.Len(t, holds, 1)
		assert.Equal(t, "hold", holds[0].RKey)
		t.Logf("analyzed %v: %s", analyzed, took)
	}
}
