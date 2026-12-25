package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// asked is the last query that was sent.
type asked struct {
	sql  string
	args []any
}

func (a *asked) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	a.sql, a.args = q.SQL, q.Args
	return ctx
}

func (a *asked) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// What an org's records say is found by an index, and then each head by its key,
// also for an org that came after the statistics were made: the blocks that a lookup
// reads go by what it finds, and not by what the org or anybody else has.
func TestPostgres_LookupsGoOneWay(t *testing.T) {
	dbURL, admin := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	const (
		tags, memberships, roles, delegations, custody = "network.dimo.org.tag", "network.dimo.org.tagMembership", "network.dimo.org.role", "network.dimo.delegation", "network.dimo.org.custody"

		n = 1500
	)
	fill := func(org string) {
		require.NoError(t, s.CreateOrg(t.Context(), Org{DID: org, KeyEnc: []byte("sealed")}))
		head, commits := Head{}, []repo.Committed{}
		for i := range n {
			for collection, record := range map[string]string{
				memberships: fmt.Sprintf(`{"tag":"fleet","vehicle":"did:dimo:car%d","joinedAt":"2026-01-01T00:00:00Z"}`, i),
				roles:       fmt.Sprintf(`{"assignee":"did:dimo:m%d"}`, i),
				delegations: fmt.Sprintf(`{"assignee":"did:dimo:m%d","permission":[{"target":"did:dimo:car%d"}]}`, i, i),
				custody:     fmt.Sprintf(`{"vehicle":"did:dimo:car%d","holder":"did:dimo:m%d","from":"2026-01-01T00:00:00Z"}`, i, i),
			} {
				by := ""
				if i == 7 {
					by = "did:dimo:clerk"
				}
				c := commit(org, head, repo.OpCreate, collection, fmt.Sprint("k", i), record, by)
				head, commits = Head{Seq: c.Seq, CID: c.CID, Rev: c.Rev}, append(commits, c)
			}
		}
		require.NoError(t, s.AppendAfter(t.Context(), Head{}, commits...))
	}
	_, err = admin.Exec(t.Context(), `ALTER TABLE commits SET (autovacuum_enabled = false); ALTER TABLE heads SET (autovacuum_enabled = false)`)
	require.NoError(t, err)
	fill("did:dimo:known")
	_, err = admin.Exec(t.Context(), `ANALYZE commits, heads`)
	require.NoError(t, err)
	org := "did:dimo:new"
	fill(org)

	cfg, err := pgxpool.ParseConfig(dbURL)
	require.NoError(t, err)
	last := &asked{}
	cfg.ConnConfig.Tracer = last
	conns, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	defer conns.Close()
	traced := &PostgresStore{pool: pool{conns}, log: zerolog.Nop()}
	at := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		found int
		ask   func() (int, error)
	}{
		"TagSize": {n, func() (int, error) { return traced.TagSize(t.Context(), org, "fleet", at) }},
		"TagVehicles": {n, func() (int, error) {
			out, err := traced.TagVehicles(t.Context(), org, "fleet")
			return len(out), err
		}},
		"VehicleTags": {1, func() (int, error) {
			out, err := traced.VehicleTags(t.Context(), org, "did:dimo:car7")
			return len(out), err
		}},
		"Memberships": {1, func() (int, error) {
			out, err := traced.Memberships(t.Context(), org, "fleet", "did:dimo:car7")
			return len(out), err
		}},
		"Roles": {1, func() (int, error) {
			out, err := traced.Roles(t.Context(), org, "did:dimo:m7")
			return len(out), err
		}},
		"Custody": {1, func() (int, error) {
			out, err := traced.Custody(t.Context(), org, "did:dimo:car7", "did:dimo:m7")
			return len(out), err
		}},
		"DelegationsOver": {1, func() (int, error) {
			out, err := traced.DelegationsOver(t.Context(), org, "did:dimo:car7")
			return len(out), err
		}},
		"Authored": {4, func() (int, error) {
			out, _, err := traced.Authored(t.Context(), org, "did:dimo:clerk", time.Time{}, 0)
			return len(out), err
		}},
	} {
		got, err := c.ask()
		require.NoError(t, err, name)
		assert.Equal(t, c.found, got, name)
		var plan []byte
		require.NoError(t, admin.QueryRow(t.Context(), `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+last.sql, last.args...).Scan(&plan), name)
		var out []struct {
			Plan struct {
				Hit  int `json:"Shared Hit Blocks"`
				Read int `json:"Shared Read Blocks"`
			}
		}
		require.NoError(t, json.Unmarshal(plan, &out), name)
		t.Logf("%s: %d blocks for %d", name, out[0].Plan.Hit+out[0].Plan.Read, got)
		assert.Less(t, out[0].Plan.Hit+out[0].Plan.Read, 40+10*c.found, "%s: %s", name, plan)
	}
}
