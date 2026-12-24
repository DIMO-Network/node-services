package store

import (
	"context"
	"crypto/mldsa"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/jackc/pgx/v5"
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
	_, err = admin.Exec(t.Context(), `DROP INDEX commits_assignee_vehicle_hash_idx, commits_link_idx, commits_links_idx`)
	require.NoError(t, err)
	org := newOrg(t, s)
	relay, car := longDID(2200), longDID(2200)
	grant := func(target string) string {
		return `{"assignee":"` + relay + `","permission":[{"target":"` + target + `"}]}`
	}
	appendRecord(t, s, org, repo.OpCreate, "network.dimo.delegation", "long", grant(car), "")
	_, err = admin.Exec(t.Context(), `ALTER TABLE commits DROP COLUMN opens`)
	require.NoError(t, err)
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
		assert.Equal(t, map[string]string{commitment: org}, controllers, "an opening from before there was a column for it")
		got, _, err := s.AssignedOver(t.Context(), relay, car, Place{})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "long", got[0].RKey)
		other := longDID(2200)
		appendRecord(t, s, org, repo.OpCreate, "network.dimo.delegation", fmt.Sprintf("new-%d", i), grant(other), "")
		got, _, err = s.AssignedOver(t.Context(), relay, other, Place{})
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.NoError(t, s.Close())
	}
}

// The longest DID there is, a post-quantum did:key, may be granted something, given
// a role, have the car, write a record and sign in. On a database from before that
// too, whose indexes were over whole DIDs.
func TestPostgres_PostQuantumDIDs(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	k, err := didkey.FromMLDSA(priv.PublicKey())
	require.NoError(t, err)
	machine, car := k.DIDKey(), "did:dimo:car"
	require.Greater(t, len(machine), 2704)
	old := []string{
		`dpop_proofs_subject_idx ON dpop_proofs (subject, expires_at)`,
		`commits_custody_idx ON commits ((record_json->>'vehicle'), (record_json->>'holder')) WHERE collection = 'network.dimo.org.custody'`,
		`commits_role_assignee_idx ON commits (org, (record_json->>'assignee')) WHERE collection = 'network.dimo.org.role'`,
		`commits_assignee_idx ON commits ((record_json->>'assignee'), collection) WHERE collection IN ('network.dimo.org.role', 'network.dimo.delegation')`,
		`commits_author_idx ON commits (org, committed_by, committed_at)`,
	}
	for _, upgraded := range []bool{false, true} {
		dbURL, admin := schemaOfItsOwn(t)
		s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
		require.NoError(t, err)
		org := newOrg(t, s)
		const delegations, roles, custody = "network.dimo.delegation", "network.dimo.org.role", "network.dimo.org.custody"
		grant := `{"assignee":"` + machine + `","permission":[{"target":"` + car + `"}]}`
		if upgraded {
			for _, def := range old {
				name, _, _ := strings.Cut(def, " ")
				_, err := admin.Exec(t.Context(), `DROP INDEX `+name+`; CREATE INDEX `+def)
				require.NoError(t, err)
			}
			head, err := s.Head(t.Context(), org)
			require.NoError(t, err)
			require.ErrorContains(t, s.AppendAfter(t.Context(), head, commit(org, head, repo.OpCreate, delegations, "g", grant, "")), "commits_assignee_idx")
			for range 2 {
				require.NoError(t, s.Close())
				s, err = NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
				require.NoError(t, err)
			}
			// An old replica that starts again finds an index of each name.
			for _, def := range old {
				_, err := admin.Exec(t.Context(), `CREATE INDEX IF NOT EXISTS `+def)
				require.NoError(t, err)
			}
		}
		appendRecord(t, s, org, repo.OpCreate, delegations, "g", grant, machine)
		appendRecord(t, s, org, repo.OpCreate, roles, "r", grant, machine)
		appendRecord(t, s, org, repo.OpCreate, custody, "c", `{"vehicle":"`+car+`","holder":"`+machine+`","from":"2026-01-01T00:00:00Z"}`, "")
		one := func(sts []Stored, err error) string {
			t.Helper()
			require.NoError(t, err)
			require.Len(t, sts, 1)
			return sts[0].RKey
		}
		first := func(sts []Stored, more bool, err error) string {
			t.Helper()
			require.False(t, more)
			return one(sts, err)
		}
		assert.Equal(t, "g", first(s.Assigned(t.Context(), delegations, machine, Place{})))
		assert.Equal(t, "r", first(s.Assigned(t.Context(), roles, machine, Place{})))
		assert.Equal(t, "g", first(s.AssignedOver(t.Context(), machine, car, Place{})))
		assert.Equal(t, "g", one(s.GrantsUnder(t.Context(), GrantQuery{Vehicle: car, At: time.Now(), Links: []Link{{org, ""}}, Member: machine, Limit: 5})))
		assert.Equal(t, "r", one(s.Roles(t.Context(), org, machine)))
		assert.Equal(t, "c", one(s.Custody(t.Context(), org, car, machine)))
		acting, err := s.ActingFor(t.Context(), machine, []string{org})
		require.NoError(t, err)
		assert.Equal(t, []string{org}, acting)
		written, _, err := s.Authored(t.Context(), org, machine, time.Time{}, 0)
		require.NoError(t, err)
		assert.Len(t, written, 2)
		proof := Proof{JKT: "k", JTI: "1", Subject: machine, Expires: time.Now().Add(time.Hour)}
		require.NoError(t, s.RecordProof(t.Context(), proof, time.Now(), 1))
		proof.JTI = "2"
		assert.ErrorIs(t, s.RecordProof(t.Context(), proof, time.Now(), 1), ErrProofLimit)
		require.NoError(t, s.Close())
	}
}

// beforeOpens takes the schema back to where a commit had no column for what it
// opens, with n openings of cars car0 and so on by org, and returns their
// commitments.
func beforeOpens(t *testing.T, admin *pgxpool.Pool, org string, n int) []string {
	t.Helper()
	_, err := admin.Exec(t.Context(), `ALTER TABLE commits DROP COLUMN opens`)
	require.NoError(t, err)
	cars, records, commitments := make([]string, n), make([]string, n), make([]string, n)
	for i := range n {
		salt, err := control.NewSalt()
		require.NoError(t, err)
		o := control.Opening{Controller: org, Era: 1, Salt: salt}
		commitments[i], err = control.Commit(o)
		require.NoError(t, err)
		cars[i], records[i] = fmt.Sprint("did:dimo:car", i), fmt.Sprintf(`{"controller":%q,"era":1,"salt":%q}`, org, salt)
	}
	_, err = admin.Exec(t.Context(), `INSERT INTO commits (org, seq, cid, prev, rev, op, collection, rkey, record, committed_by, approved_by, committed_at, sig)
		SELECT $1, 1000 + i, 'c' || i, '', 'r' || i, 'create', 'network.dimo.org.vehicleControl', car, record, '', '{}', now(), ''
		FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS x (car, record, i)`, org, cars, records)
	require.NoError(t, err)
	return commitments
}

// Starting on a database from before the openings were worked out takes no longer
// for there being many, and nobody waits for them: they are worked out after, a few
// at a time, and a lookup is right from the first.
func TestPostgres_FillsOpeningsAfterwards(t *testing.T) {
	dbURL, admin := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	org := newOrg(t, s)
	require.NoError(t, s.Close())
	const n = 5 * fillBatch
	commitments := beforeOpens(t, admin, org, n)
	left := func() (n int) {
		require.NoError(t, admin.QueryRow(t.Context(), `SELECT count(*) FROM commits WHERE opens IS NULL AND collection = 'network.dimo.org.vehicleControl'`).Scan(&n))
		return n
	}

	// Somebody is in the middle of a write to one of them, and stays there.
	busy, err := admin.Begin(t.Context())
	require.NoError(t, err)
	defer func() { _ = busy.Rollback(context.Background()) }()
	s, err = NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	assert.Positive(t, left(), "the start did not wait for all")
	_, err = busy.Exec(t.Context(), `SELECT FROM commits WHERE seq = 1000 + $1 FOR UPDATE`, n)
	require.NoError(t, err)
	for _, i := range []int{n - 1, 0, n / 2} {
		got, err := s.Controllers(t.Context(), fmt.Sprint("did:dimo:car", i), []string{commitments[i]})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{commitments[i]: org}, got)
	}
	appendRecord(t, s, org, repo.OpCreate, "network.dimo.org.tag", "t", `{"name":"t"}`, "")
	require.Eventually(t, func() bool { return left() <= 1 }, 20*time.Second, 5*time.Millisecond)
	require.NoError(t, busy.Rollback(t.Context()))

	// Closed in the middle, the rest is the next one's.
	_, err = admin.Exec(t.Context(), `UPDATE commits SET opens = NULL WHERE collection = 'network.dimo.org.vehicleControl'`)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	for range 2 {
		s, err = NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
		require.NoError(t, err)
		require.NoError(t, s.Close())
	}
	a, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	defer func() { _ = a.Close() }()
	b, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	defer func() { _ = b.Close() }()
	require.Eventually(t, func() bool { return left() == 0 }, 20*time.Second, 5*time.Millisecond)
	var wrong int
	require.NoError(t, admin.QueryRow(t.Context(), `SELECT count(*) FROM unnest($1::text[]) WITH ORDINALITY AS x (c, i) JOIN commits ON seq = 1000 + i WHERE opens <> c`, commitments).Scan(&wrong))
	assert.Zero(t, wrong)
}

// A write is under way while another replica starts: they don't wait for each
// other. Nor does a start wait for any write when it has nothing to change.
func TestPostgres_StartsBesideAWriter(t *testing.T) {
	dbURL, admin := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	org := newOrg(t, s)
	require.NoError(t, s.Close())
	start := func() chan error {
		done := make(chan error, 1)
		go func() {
			s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
			if err == nil {
				err = s.Close()
			}
			done <- err
		}()
		return done
	}
	insert := `INSERT INTO commits (org, seq, cid, prev, rev, op, collection, rkey, record, committed_by, approved_by, committed_at, sig)
		VALUES ($1, $2, 'c' || $2::bigint, '', 'r' || $2::bigint, 'create', 'network.dimo.org.tag', 't', '{}', '', '{}', now(), '')`
	for i, undo := range []string{``, `ALTER TABLE commits DROP COLUMN opens`, `DROP INDEX commits_author_idx, commits_assignee_idx`} {
		_, err := admin.Exec(t.Context(), undo)
		require.NoError(t, err)
		w, err := admin.Begin(t.Context())
		require.NoError(t, err)
		_, err = w.Exec(t.Context(), `SELECT max(seq) FROM commits WHERE org = $1`, org)
		require.NoError(t, err)
		done := start()
		if undo != "" {
			require.Eventually(t, func() bool {
				var waits bool
				return admin.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND relation = 'commits'::regclass)`).Scan(&waits) == nil && waits || i == 2
			}, 5*time.Second, time.Millisecond, "the start waits for the reader")
		}
		_, err = w.Exec(t.Context(), insert, org, 10+i)
		require.NoError(t, err, "step %d: the writer is not in the way of anything the start holds", i)
		if undo == "" {
			require.NoError(t, <-done, "with the write still open")
		}
		require.NoError(t, w.Commit(t.Context()))
		if undo != "" {
			require.NoError(t, <-done)
		}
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
			holds, err := s.GrantsUnder(t.Context(), GrantQuery{Vehicle: car, At: at, Links: []Link{{attacker, ""}, {victim, ""}}, Limit: 100})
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
// anybody a role or a grant. So may somebody the controller once let pass a grant
// on. These lookups run for every /authorize about the vehicle, so none may read
// what they wrote, and the grant and the hold that are real must still be found.
func TestPostgresStore_StrangersRecords(t *testing.T) {
	dbURL, _ := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	owner, partner, foreign := newOrg(t, s), newOrg(t, s), newOrg(t, s)
	car, member := owner+"-car", owner+"-member"
	tag := "at://" + owner + "/network.dimo.org.tag/t"
	add := func(coll, rkey, record string) { appendRecord(t, s, owner, repo.OpCreate, coll, rkey, record, "") }
	opening := control.Opening{Controller: owner, Era: 1, Salt: strings.Repeat("A", 43)}
	commitment, err := control.Commit(opening)
	require.NoError(t, err)
	const delegations = "network.dimo.delegation"
	add("network.dimo.org.vehicleControl", car, fmt.Sprintf(`{"controller":%q,"era":1,"salt":%q}`, owner, opening.Salt))
	add("network.dimo.org.tagMembership", "m", `{"tag":"`+tag+`","vehicle":"`+car+`","joinedAt":"2026-01-01T00:00:00Z"}`)
	add(delegations, "hold", `{"assigner":"`+owner+`","assignee":"`+member+`","permission":[{"target":"`+tag+`"}],"dimo:exclusive":["dimo:command.lock"]}`)
	add("network.dimo.org.role", "r", `{"assignee":"`+member+`","permission":[{"target":"dimo:inherit"}]}`)
	// The partner may pass a grant over the car on, and one over the whole fleet,
	// too. A third, which it passed on most of all, was revoked.
	for _, key := range []string{"pass", "fleet", "over"} {
		target := map[string]string{"pass": car, "fleet": tag, "over": car}[key]
		add(delegations, key, `{"assigner":"`+owner+`","assignee":"`+partner+`","permission":[{"target":"`+target+`"}],"dimo:redelegate":{"mode":"attenuated","exclusive":true}}`)
	}
	appendRecord(t, s, owner, repo.OpTombstone, delegations, "over", "", "")

	// fill writes n records of each kind: by foreign about car, or, without them,
	// by an org and about a vehicle of their own each.
	fill := func(n int, foreign, car string) {
		t.Helper()
		if foreign == "" {
			_, err := s.pool.Exec(t.Context(), `INSERT INTO orgs (did, signing_key_ref, created_at) SELECT 'did:dimo:ordinary-' || i, 'x', now() FROM generate_series(1, $1::int) i`, n)
			require.NoError(t, err)
		}
		exclusive := `'dimo:exclusive', json_build_array('x'), 'dimo:redelegate', json_build_object('mode', 'attenuated', 'exclusive', true))`
		under := func(target, basis string) string {
			return `json_build_object('assigner', o, 'assignee', $3::text, 'permission', json_build_array(json_build_object('target', ` + target + `)), 'dimo:basis', json_build_array('at://` + owner + `/` + delegations + `/` + basis + `'), ` + exclusive
		}
		for i, r := range []struct{ by, coll, record string }{
			{foreign, "network.dimo.org.tagMembership", `json_build_object('tag', 'at://' || o || '/network.dimo.org.tag/' || i, 'vehicle', v, 'joinedAt', '2026-01-01T00:00:00Z')`},
			{foreign, delegations, `json_build_object('assigner', o, 'assignee', $3::text, 'permission', json_build_array(json_build_object('target', 'at://' || o || '/network.dimo.org.tag/' || i)), ` + exclusive},
			{foreign, delegations, `json_build_object('assigner', o, 'assignee', $3::text, 'permission', json_build_array(json_build_object('target', v)), ` + exclusive},
			{foreign, delegations, under(`v`, "pass")},
			{foreign, "network.dimo.org.role", `json_build_object('assignee', $3::text, 'permission', json_build_array(json_build_object('target', 'dimo:inherit')))`},
			{foreign, "network.dimo.org.vehicleControl", `json_build_object('controller', o, 'era', i)`},
			// By the partner: under what was revoked, and for other cars of the fleet.
			{partner, delegations, under(`v`, "over")},
			{partner, delegations, under(`'dimo:inherit'`, "over")},
			{partner, delegations, under(`v || i`, "fleet")},
		} {
			if foreign == "" {
				r.by = ""
			}
			_, err := s.pool.Exec(t.Context(), `
				INSERT INTO commits (org, seq, cid, prev, rev, op, collection, rkey, record, committed_by, approved_by, committed_at, sig, opens)
				SELECT o, $4::int + i, 'c' || ($4::int + i), '', 'r' || i, 'create', $5::text,
					CASE WHEN $5::text LIKE '%vehicleControl' THEN v ELSE $4::int || '-' || i END,
					(CASE WHEN $3::text <> '' THEN `+r.record+` END)::text, 'x', '{}', now(), '', 'sha256:' || i
				FROM (SELECT i, CASE $1::text WHEN '' THEN 'did:dimo:ordinary-' || i ELSE $1 END o, CASE $2::text WHEN '' THEN 'did:dimo:car-' || i ELSE $2 END v
					FROM generate_series(1, $6::int) i) x`, r.by, car, member, (i+1)*1_000_000, r.coll, n)
			require.NoError(t, err)
		}
		_, err := s.pool.Exec(t.Context(), `INSERT INTO heads (org, collection, rkey, record_seq) SELECT org, collection, rkey, max(seq) FROM commits GROUP BY 1, 2, 3 ON CONFLICT DO NOTHING`)
		require.NoError(t, err)
	}
	// The database's statistics are from before they came, and later from after.
	fill(2_000, "", "")
	_, err = s.pool.Exec(t.Context(), `ANALYZE commits, heads`)
	require.NoError(t, err)
	const strangers = 50_000
	fill(strangers, foreign, car)

	keys := func(sts []Stored, err error) (out []string) {
		t.Helper()
		require.NoError(t, err)
		for _, st := range sts {
			out = append(out, st.RKey)
		}
		return out
	}
	for _, analyzed := range []bool{false, true} {
		if analyzed {
			_, err := s.pool.Exec(t.Context(), `ANALYZE commits, heads`)
			require.NoError(t, err)
		}
		// After five times Postgres may plan without the values, so those before and
		// those after each have a bound: on the fastest, as any may be held up.
		var took []time.Duration
		for range 10 {
			start := time.Now()
			controllers, err := s.Controllers(t.Context(), car, []string{commitment})
			require.NoError(t, err)
			require.Equal(t, map[string]string{commitment: owner}, controllers)
			acting, err := s.ActingFor(t.Context(), member, []string{owner, partner})
			require.NoError(t, err)
			require.Equal(t, []string{owner}, acting)
			for _, who := range []string{"", member} {
				q := GrantQuery{Vehicle: car, At: time.Now(), Links: []Link{{owner, ""}}, Member: who, Limit: 1001}
				require.Equal(t, []string{"hold", "pass", "fleet"}, keys(s.GrantsUnder(t.Context(), q)))
				q.Links = []Link{{partner, "at://" + owner + "/" + delegations + "/pass"}, {partner, "at://" + owner + "/" + delegations + "/fleet"}}
				require.Empty(t, keys(s.GrantsUnder(t.Context(), q)))
			}
			took = append(took, time.Since(start))
		}
		// A lookup that reads the strangers' records of one kind takes longer than only
		// that, on a machine of any speed.
		var reads []time.Duration
		for range 5 {
			start, n := time.Now(), 0
			require.NoError(t, s.pool.QueryRow(t.Context(), `SELECT count(record_json->>'assignee') FROM commits WHERE org = $1 AND collection = 'network.dimo.delegation'`, foreign).Scan(&n))
			require.GreaterOrEqual(t, n, strangers)
			reads = append(reads, time.Since(start))
		}
		t.Logf("analyzed %v: %s, and to read the strangers' delegations %s", analyzed, took, reads)
		assert.Less(t, slices.Min(took[:5]), slices.Min(reads))
		assert.Less(t, slices.Min(took[5:]), slices.Min(reads))
	}
}

// Code from before the column stored an opening, and what it opens can't be
// stored now either: the controller is found all the same, each time.
func TestPostgres_ControllersWithoutStoring(t *testing.T) {
	dbURL, admin := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	org := newOrg(t, s)
	opening := control.Opening{Controller: org, Era: 1, Salt: strings.Repeat("A", 43)}
	commitment, err := control.Commit(opening)
	require.NoError(t, err)
	appendRecord(t, s, org, repo.OpCreate, "network.dimo.org.vehicleControl", "did:dimo:car", fmt.Sprintf(`{"controller":%q,"era":1,"salt":%q}`, org, opening.Salt), "")
	_, err = admin.Exec(t.Context(), `UPDATE commits SET opens = NULL;
		CREATE FUNCTION no() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'no'; END $$;
		CREATE TRIGGER no BEFORE UPDATE ON commits FOR EACH ROW EXECUTE FUNCTION no()`)
	require.NoError(t, err)
	for range 2 {
		got, err := s.Controllers(t.Context(), "did:dimo:car", []string{commitment})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{commitment: org}, got)
		got, err = s.Controllers(t.Context(), "did:dimo:car", []string{"sha256:other"})
		require.NoError(t, err)
		assert.Empty(t, got)
	}
}

// catalog is what the schema the connection is in holds, one line a column, an
// index or a constraint, without the schema's own name.
func catalog(t *testing.T, db *pgxpool.Pool) []string {
	t.Helper()
	rows, err := db.Query(t.Context(), `SELECT replace(line, current_schema() || '.', '') FROM (
		SELECT 'column ' || c.relname || '.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull || ' ' || a.attgenerated::text || ' ' || COALESCE(pg_get_expr(d.adbin, d.adrelid), '') AS line
			FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
			WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
		UNION ALL SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = current_schema()
		UNION ALL SELECT 'constraint ' || conrelid::regclass || ' ' || conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint WHERE connamespace = current_schema()::regnamespace
	) x ORDER BY 1`)
	require.NoError(t, err)
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return out
}

// Whatever an earlier version left, a start ends in the schema a new database
// gets, and the next start changes nothing. The earlier versions are af4ffb1, the
// one with the issuer registry, and any mix of them with this one: a start is
// several steps, and may be stopped after any. What was stored before is still
// found.
func TestPostgres_UpgradesFromEveryEarlierSchema(t *testing.T) {
	registry := []string{`DROP TABLE issuer_registrations`}
	var lookup []string
	for _, index := range []string{"commits_assignee_vehicle_hash_idx", "commits_link_idx", "commits_links_idx", "commits_opens_idx", "commits_unopened_idx"} {
		lookup = append(lookup, `DROP INDEX IF EXISTS `+index)
	}
	// These had the same names, over whole DIDs.
	for index, on := range map[string]string{
		"dpop_proofs_subject_idx":   `dpop_proofs (subject, expires_at)`,
		"commits_custody_idx":       `commits ((record_json->>'vehicle'), (record_json->>'holder')) WHERE collection = 'network.dimo.org.custody'`,
		"commits_role_assignee_idx": `commits (org, (record_json->>'assignee')) WHERE collection = 'network.dimo.org.role'`,
		"commits_assignee_idx":      `commits ((record_json->>'assignee'), collection) WHERE collection IN ('network.dimo.org.role', 'network.dimo.delegation')`,
		"commits_author_idx":        `commits (org, committed_by, committed_at)`,
	} {
		lookup = append(lookup, `DROP INDEX `+index+`; CREATE INDEX `+index+` ON `+on)
	}
	lookup = append(lookup, `ALTER TABLE commits DROP COLUMN opens`) // and with it the two indexes over it
	all := slices.Concat(lookup, registry)
	from := map[string][]string{"nothing to do": nil, "af4ffb1": all, "the registry": lookup, "without the registry": registry}
	for i, undo := range all {
		from[fmt.Sprintf("without step %d", i)] = []string{undo}
		from[fmt.Sprintf("up to step %d", i)] = all[i:]
		from[fmt.Sprintf("from step %d", i)] = all[:i+1]
	}
	freshURL, fresh := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), freshURL, zerolog.Nop())
	require.NoError(t, err)
	require.NoError(t, s.Close())
	want := catalog(t, fresh)

	for name, undo := range from {
		t.Run(name, func(t *testing.T) {
			dbURL, admin := schemaOfItsOwn(t)
			s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
			require.NoError(t, err)
			org := newOrg(t, s)
			opening := control.Opening{Controller: org, Era: 1, Salt: strings.Repeat("A", 43)}
			commitment, err := control.Commit(opening)
			require.NoError(t, err)
			appendRecord(t, s, org, repo.OpCreate, "network.dimo.org.vehicleControl", "did:dimo:car", fmt.Sprintf(`{"controller":%q,"era":1,"salt":%q}`, org, opening.Salt), "")
			appendRecord(t, s, org, repo.OpCreate, "network.dimo.delegation", "hold", `{"assignee":"did:dimo:x","permission":[{"target":"did:dimo:car"}],"dimo:exclusive":["dimo:command.lock"]}`, "")
			reg := IssuerRegistration{NodeID: "n1", DauthIssuer: "https://dauth.n1.example/signin", JWKSURL: "https://dauth.n1.example/signin/keys", IssuerDIDs: []string{SharedIssuerDID, "did:dimo:din1"}, UpdatedBy: "did:dimo:nc"}
			_, err = s.PutIssuer(t.Context(), reg)
			require.NoError(t, err)
			require.NoError(t, s.Close())
			registered := !slices.Contains(undo, registry[0])
			for _, q := range undo {
				_, err := admin.Exec(t.Context(), q)
				require.NoError(t, err, q)
			}
			if len(undo) > 0 {
				require.NotEqual(t, want, catalog(t, admin), "this is the new schema already")
			}
			for start := range 2 {
				s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
				require.NoError(t, err, "start %d", start)
				assert.Equal(t, want, catalog(t, admin), "start %d", start)
				got, err := s.Controllers(t.Context(), "did:dimo:car", []string{commitment})
				require.NoError(t, err)
				assert.Equal(t, map[string]string{commitment: org}, got)
				holds, err := s.GrantsUnder(t.Context(), GrantQuery{Vehicle: "did:dimo:car", At: time.Now(), Links: []Link{{org, ""}}, Limit: 5})
				require.NoError(t, err)
				assert.Len(t, holds, 1)
				regs, err := s.ListIssuers(t.Context())
				require.NoError(t, err)
				if registered {
					require.Len(t, regs, 1)
					assert.Equal(t, reg.IssuerDIDs, regs[0].IssuerDIDs)
				} else {
					assert.Empty(t, regs)
				}
				require.NoError(t, s.Close())
			}
		})
	}
}
