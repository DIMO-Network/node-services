package store

import (
	"context"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPostgres_MaxConns(t *testing.T) {
	dbURL, _ := schemaOfItsOwn(t)
	for url, want := range map[string]int32{dbURL: maxConns, dbURL + "&pool_max_conns=3": 3} {
		s, err := NewPostgresStore(t.Context(), url, zerolog.Nop())
		require.NoError(t, err)
		assert.Equal(t, want, s.pool.Config().MaxConns)
		require.NoError(t, s.Close())
	}
}

// A statement for a request ends after a while, and that is no answer. A start, the
// openings of earlier records, the issuer registry and expired proofs have no such
// limit: they wait for as long as somebody has the table.
func TestPostgres_StatementTimeout(t *testing.T) {
	dbURL, admin := schemaOfItsOwn(t)
	s, err := NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	org := newOrg(t, s)
	var timeout string
	require.NoError(t, s.pool.QueryRow(t.Context(), `SHOW statement_timeout`).Scan(&timeout))
	assert.Equal(t, statementTimeout, timeout)
	_, err = s.PutIssuer(t.Context(), IssuerRegistration{NodeID: "n1", DauthIssuer: "https://dauth.n1.example", JWKSURL: "https://dauth.n1.example/keys", IssuerDIDs: []string{"did:dimo:din1"}, UpdatedBy: org})
	require.NoError(t, err)
	require.NoError(t, s.Close())
	const n = 20
	beforeOpens(t, admin, org, n)

	const limit = 100 * time.Millisecond
	dbURL += "&statement_timeout=100"
	held := func(sql string) (release func()) {
		tx, err := admin.Begin(t.Context())
		require.NoError(t, err)
		_, err = tx.Exec(t.Context(), sql)
		require.NoError(t, err)
		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(5 * limit)
			_ = tx.Rollback(context.Background())
		}()
		return func() { <-done }
	}

	start := time.Now()
	release := held(`SELECT pg_advisory_xact_lock(hashtext('org_host_schema'))`)
	s, err = NewPostgresStore(t.Context(), dbURL, zerolog.Nop())
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	assert.Greater(t, time.Since(start), 5*limit)
	release()
	require.NoError(t, s.pool.QueryRow(t.Context(), `SHOW statement_timeout`).Scan(&timeout))
	assert.Equal(t, "100ms", timeout, "the connection string's")

	<-s.filled
	_, err = admin.Exec(t.Context(), `UPDATE commits SET opens = NULL WHERE collection = 'network.dimo.org.vehicleControl'`)
	require.NoError(t, err)
	for name, c := range map[string]struct {
		table string
		do    func() (int, error)
	}{
		"registry": {"issuer_registrations", func() (int, error) { regs, err := s.ListIssuers(t.Context()); return len(regs), err }},
		"proofs":   {"dpop_proofs", func() (int, error) { _, err := s.DeleteExpiredProofs(t.Context(), time.Now()); return 1, err }},
		"openings": {"commits", func() (int, error) { done, err := s.fillOpenings(t.Context()); return done / n, err }},
	} {
		start := time.Now()
		release := held(`LOCK TABLE ` + c.table + ` IN ACCESS EXCLUSIVE MODE`)
		got, err := c.do()
		require.NoError(t, err, name)
		assert.Equal(t, 1, got, name)
		assert.Greater(t, time.Since(start), 5*limit, name)
		release()
	}

	defer held(`LOCK TABLE commits IN ACCESS EXCLUSIVE MODE`)()
	_, err = s.TagSize(t.Context(), org, "at://"+org+"/network.dimo.org.tag/fleet", time.Now())
	assert.True(t, IsBusy(err), "%v", err)
	assert.False(t, IsNotFound(err))
}
