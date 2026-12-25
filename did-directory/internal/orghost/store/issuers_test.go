package store

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/internal/testenv"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func issuerStores(t *testing.T) map[string]IssuerStore {
	t.Helper()
	out := map[string]IssuerStore{"memory": NewMemoryStore()}
	if url := testenv.Want(t, TestDatabaseURLEnv); url != "" {
		pg, err := NewPostgresStore(context.Background(), url, zerolog.Nop())
		require.NoError(t, err)
		t.Cleanup(func() { _ = pg.Close() })
		out["postgres"] = pg
	}
	return out
}

// issuerReg is a registration for node with the shared DID and one named after
// each of dids. The caller suffixes node, so runs on a shared database do not
// collide, and the row is removed when the test ends.
func issuerReg(t *testing.T, s IssuerStore, node string, dids ...string) IssuerRegistration {
	t.Helper()
	t.Cleanup(func() { _, _ = s.DeleteIssuer(context.Background(), node) })
	iss := "https://dauth." + node + ".example/signin"
	return IssuerRegistration{NodeID: node, DauthIssuer: iss, JWKSURL: iss + "/keys",
		IssuerDIDs: append([]string{SharedIssuerDID}, dids...), UpdatedBy: "did:dimo:nc"}
}

// findIssuer returns node's registration as ListIssuers has it, or nil.
func findIssuer(t *testing.T, s IssuerStore, node string) *IssuerRegistration {
	t.Helper()
	all, err := s.ListIssuers(t.Context())
	require.NoError(t, err)
	require.NotNil(t, all, "empty, not nil")
	require.True(t, slices.IsSortedFunc(all, func(a, b IssuerRegistration) int {
		if a.NodeID < b.NodeID {
			return -1
		}
		return 1
	}), "ordered by node id")
	for i := range all {
		if all[i].NodeID == node {
			return &all[i]
		}
	}
	return nil
}

func TestIssuerStore_PutListDelete(t *testing.T) {
	for name, s := range issuerStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			n := time.Now().UnixNano()
			node := fmt.Sprintf("n1-%d", n)
			reg := issuerReg(t, s, node, fmt.Sprintf("did:dimo:din1-%d", n))

			prev, err := s.PutIssuer(ctx, reg)
			require.NoError(t, err)
			assert.Nil(t, prev, "a new node replaces nothing")
			got := findIssuer(t, s, node)
			require.NotNil(t, got)
			assert.Equal(t, reg.DauthIssuer, got.DauthIssuer)
			assert.Equal(t, reg.JWKSURL, got.JWKSURL)
			assert.Equal(t, reg.IssuerDIDs, got.IssuerDIDs)
			assert.Equal(t, "did:dimo:nc", got.UpdatedBy)
			assert.Equal(t, time.UTC, got.UpdatedAt.Location())
			assert.WithinDuration(t, time.Now(), got.UpdatedAt, time.Minute, "set when the caller leaves it zero")

			// "-" sorts before letters and digits, whatever the database's collation.
			for _, id := range []string{fmt.Sprintf("n1a-%d", n), fmt.Sprintf("n1-a%d", n)} {
				_, err = s.PutIssuer(ctx, issuerReg(t, s, id, "did:dimo:"+id))
				require.NoError(t, err)
			}
			require.NotNil(t, findIssuer(t, s, node), "and the list is in order")

			same := reg
			same.UpdatedAt = time.Now().Add(time.Hour)
			prev, err = s.PutIssuer(ctx, same)
			require.NoError(t, err)
			require.NotNil(t, prev)
			assert.Equal(t, got.UpdatedAt, prev.UpdatedAt)
			assert.Equal(t, got, findIssuer(t, s, node), "it says the same, so it stays as it was")

			changed := reg
			changed.JWKSURL = reg.DauthIssuer + "/v2/keys"
			prev, err = s.PutIssuer(ctx, changed)
			require.NoError(t, err)
			require.NotNil(t, prev)
			assert.Equal(t, reg.JWKSURL, prev.JWKSURL)
			assert.Equal(t, reg.IssuerDIDs, prev.IssuerDIDs)
			assert.Equal(t, changed.JWKSURL, findIssuer(t, s, node).JWKSURL)

			gone, err := s.DeleteIssuer(ctx, node)
			require.NoError(t, err)
			require.NotNil(t, gone)
			assert.Equal(t, changed.JWKSURL, gone.JWKSURL)
			assert.Equal(t, time.UTC, gone.UpdatedAt.Location())
			gone, err = s.DeleteIssuer(ctx, node)
			require.NoError(t, err)
			assert.Nil(t, gone)
			assert.Nil(t, findIssuer(t, s, node))
		})
	}
}

func TestIssuerStore_IssuerTaken(t *testing.T) {
	for name, s := range issuerStores(t) {
		t.Run(name, func(t *testing.T) {
			n := time.Now().UnixNano()
			a := issuerReg(t, s, fmt.Sprintf("a-%d", n), fmt.Sprintf("did:dimo:dina-%d", n))
			b := issuerReg(t, s, fmt.Sprintf("b-%d", n), fmt.Sprintf("did:dimo:dinb-%d", n))
			b.DauthIssuer = a.DauthIssuer
			_, err := s.PutIssuer(t.Context(), a)
			require.NoError(t, err)
			before := findIssuer(t, s, a.NodeID)
			_, err = s.PutIssuer(t.Context(), b)
			assert.ErrorIs(t, err, ErrIssuerTaken)
			assert.Equal(t, before, findIssuer(t, s, a.NodeID))
			assert.Nil(t, findIssuer(t, s, b.NodeID))
		})
	}
}

// One node may not claim another's din or vt: its dauth could then speak as
// them. Only dauth's own DID is shared.
func TestIssuerStore_DIDTaken(t *testing.T) {
	for name, s := range issuerStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			n := time.Now().UnixNano()
			din1, din2 := fmt.Sprintf("did:dimo:din1-%d", n), fmt.Sprintf("did:dimo:din2-%d", n)
			n1 := issuerReg(t, s, fmt.Sprintf("n1-%d", n), din1)
			_, err := s.PutIssuer(ctx, n1)
			require.NoError(t, err)

			n2 := issuerReg(t, s, fmt.Sprintf("n2-%d", n), din1)
			_, err = s.PutIssuer(ctx, n2)
			require.ErrorIs(t, err, ErrDIDTaken)
			assert.ErrorContains(t, err, din1)
			assert.Nil(t, findIssuer(t, s, n2.NodeID))

			n2.IssuerDIDs = []string{SharedIssuerDID, din2}
			_, err = s.PutIssuer(ctx, n2)
			require.NoError(t, err, "the dauth DID is shared")

			n1.JWKSURL += "2"
			_, err = s.PutIssuer(ctx, n1)
			require.NoError(t, err, "a node never conflicts with itself")

			_, err = s.DeleteIssuer(ctx, n1.NodeID)
			require.NoError(t, err)
			n2.IssuerDIDs = append(n2.IssuerDIDs, din1)
			_, err = s.PutIssuer(ctx, n2)
			assert.NoError(t, err, "a deleted node's DIDs are free")
		})
	}
}

// Two nodes claiming one DID at the same moment: one of them gets it.
func TestIssuerStore_DIDTakenConcurrently(t *testing.T) {
	for name, s := range issuerStores(t) {
		t.Run(name, func(t *testing.T) {
			n := time.Now().UnixNano()
			errs := make([]error, 8)
			var wg sync.WaitGroup
			for i := range errs {
				reg := issuerReg(t, s, fmt.Sprintf("c%d-%d", i, n), fmt.Sprintf("did:dimo:dinc-%d", n))
				wg.Go(func() { _, errs[i] = s.PutIssuer(context.Background(), reg) })
			}
			wg.Wait()
			won := 0
			for _, err := range errs {
				if err == nil {
					won++
					continue
				}
				assert.ErrorIs(t, err, ErrDIDTaken)
			}
			assert.Equal(t, 1, won)
		})
	}
}

func TestIssuerStore_ReturnsCopies(t *testing.T) {
	s := NewMemoryStore()
	reg := issuerReg(t, s, "n1", "did:dimo:din1")
	_, err := s.PutIssuer(t.Context(), reg)
	require.NoError(t, err)
	reg.IssuerDIDs[1] = "did:dimo:evil"
	findIssuer(t, s, "n1").IssuerDIDs[0] = "did:dimo:evil"
	assert.Equal(t, []string{SharedIssuerDID, "did:dimo:din1"}, findIssuer(t, s, "n1").IssuerDIDs)
}

// A database from before the registry gets the table on the first start and
// keeps it on the next.
func TestPostgres_IssuerRegistrationsMigrate(t *testing.T) {
	dbURL := testenv.Need(t, TestDatabaseURLEnv)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dbURL)
	require.NoError(t, err)
	t.Cleanup(admin.Close)
	schema := fmt.Sprintf("orghost_issuers_%d", time.Now().UnixNano())
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	_, err = admin.Exec(ctx, `CREATE TABLE `+schema+`.orgs (
		did             TEXT PRIMARY KEY,
		signing_key_enc BYTEA,
		signing_key_ref TEXT,
		created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
	)`)
	require.NoError(t, err)
	u, err := url.Parse(dbURL)
	require.NoError(t, err)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	for i := range 2 {
		s, err := NewPostgresStore(ctx, u.String(), zerolog.Nop())
		require.NoError(t, err, "start %d", i)
		all, err := s.ListIssuers(ctx)
		require.NoError(t, err)
		assert.Equal(t, []IssuerRegistration{}, all, "start %d", i)
		require.NoError(t, s.Close())
	}
}
