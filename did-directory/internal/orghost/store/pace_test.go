package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request that reads much waits for its turn before the next statement, and has no
// connection meanwhile. Whatever part of it reads, it counts.
func TestPace(t *testing.T) {
	s, ok := stores(t)["postgres"].(*PostgresStore)
	if !ok {
		t.Skip("no " + TestDatabaseURLEnv)
	}
	org := newOrg(t, s)
	require.NoError(t, s.SetParty(t.Context(), Party{DID: org, Kind: KindOrg}))
	turns := 0
	var refuse error
	begin := func(statements, bytes int) (context.Context, *Pace) {
		turns = 0
		p := &Pace{Statements: statements, Bytes: bytes, Turn: func() error {
			turns++
			assert.Eventually(t, func() bool { return s.pool.Stat().AcquiredConns() == 0 }, time.Second, time.Millisecond)
			return refuse
		}}
		b := &Budget{Bytes: 1 << 20, Histories: 100}
		ctx := WithBudget(t.Context(), b)
		SetPace(ctx, p)
		return ctx, p
	}
	read := func(ctx context.Context) error { _, err := s.GetParty(ctx, org); return err }

	ctx, p := begin(3, 1<<20)
	require.NoError(t, read(ctx))
	done := Unkept(ctx)
	require.NoError(t, read(ctx))
	done()
	aside, end := Aside(ctx)
	require.NoError(t, read(aside))
	end()
	assert.Zero(t, turns)
	n, _ := p.Made()
	assert.Equal(t, 3, n)
	for range 3 {
		require.NoError(t, read(ctx))
	}
	assert.Equal(t, 1, turns, "once")

	// By what was read, also when the part that read it gave it back.
	ctx, _ = begin(100, 3000)
	for range 2 {
		done := Unkept(ctx)
		require.NoError(t, spend(ctx, 1000))
		done()
	}
	require.NoError(t, read(ctx))
	assert.Equal(t, 1, turns)

	// Without a turn nothing is read any more, and nobody waits again.
	refuse = errors.New("no turn")
	ctx, p = begin(1, 1<<20)
	require.NoError(t, read(ctx))
	for range 3 {
		assert.ErrorIs(t, read(ctx), refuse)
		_, err := s.Roles(ctx, org, "somebody")
		assert.ErrorIs(t, err, refuse)
	}
	assert.Equal(t, 1, turns)
	n, _ = p.Made()
	assert.Equal(t, 1, n)

	// The time is over in the middle of a statement's rows.
	ctx, _ = begin(100, 1<<20)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	assert.ErrorIs(t, spend(ended, 1), context.Canceled)
}

// Whether an org is here is asked once for a request, and again when it wasn't.
func TestExists_OncePerRequest(t *testing.T) {
	s, ok := stores(t)["postgres"].(*PostgresStore)
	if !ok {
		t.Skip("no " + TestDatabaseURLEnv)
	}
	b := &Budget{Bytes: 1 << 20, Histories: 100}
	ctx := WithBudget(t.Context(), b)
	p := &Pace{Statements: 1000, Bytes: 1 << 20}
	SetPace(ctx, p)
	made := func(org string, want error) int {
		before, _ := p.Made()
		_, err := s.KeyCommits(ctx, org, "c", "k")
		assert.ErrorIs(t, err, want)
		after, _ := p.Made()
		return after - before
	}
	org := newOrg(t, s)
	assert.Equal(t, 2, made(org, nil))
	assert.Equal(t, 1, made(org, nil))
	assert.Equal(t, 1, made(org+"-later", ErrNotFound))
	require.NoError(t, s.CreateOrg(t.Context(), Org{DID: org + "-later", KeyEnc: []byte("sealed")}))
	assert.Equal(t, 2, made(org+"-later", nil))
}
