package duck

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVoidingClause_SpellingsAgree pins that voidingClause's two spellings
// (plain for time-bounded reads, coalesce for unbounded ones) hide exactly
// the same rows, with and without a time bound and a subject filter, on a
// lake that holds every tombstone shape the rules distinguish.
func TestVoidingClause_SpellingsAgree(t *testing.T) {
	_, svc := newLakeEventServiceForTest(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	const s, s2 = "did:test:s", "did:test:s2"

	type row struct {
		subject, typ, id, source string
		voids                    *string // nil = NULL
		at                       time.Duration
	}
	empty, a1, a2 := "", "a1", "a2"
	rows := []row{
		{s, "dimo.status", "a1", "srcA", nil, 0},                   // visible
		{s, "dimo.status", "a2", "srcA", nil, 1 * time.Hour},       // voided by t1
		{s, "dimo.status", "a2", "srcB", &empty, 2 * time.Hour},    // visible: t1 is srcA's, not srcB's
		{s, "dimo.tombstone", "t1", "srcA", &a2, 3 * time.Hour},    // a tombstone: hidden
		{s2, "dimo.tombstone", "t2", "srcA", &a1, 4 * time.Hour},   // hidden; voids s2's a1, not s's
		{s, "dimo.status", "n1", "srcA", &a1, 5 * time.Hour},       // voids_id on a non-tombstone: hidden, voids nothing
		{s, "dimo.tombstone", "e1", "srcA", &empty, 6 * time.Hour}, // empty voids_id: visible, voids nothing
		{s2, "dimo.status", "a1", "srcA", nil, 7 * time.Hour},      // voided by t2
	}
	for _, r := range rows {
		_, err := svc.db.ExecContext(ctx,
			`INSERT INTO lake.raw_events (subject, time, type, id, source, voids_id) VALUES (?, ?, ?, ?, ?, ?)`,
			r.subject, base.Add(r.at), r.typ, r.id, r.source, r.voids)
		require.NoError(t, err)
	}

	want := []string{s + "|srcA|a1", s + "|srcA|e1", s + "|srcB|a2"}
	cases := []struct {
		name  string
		where string
		args  []any
		want  []string
	}{
		{"no filter", "1=1", nil, want},
		{"subject", "e.subject = ?", []any{s}, want},
		{"time bound", "e.time > ?", []any{base.Add(-time.Hour)}, want},
		{"subject and time bound", "e.subject = ? AND e.time < ?", []any{s, base.Add(24 * time.Hour)}, want},
		{"time bound past the voided event", "e.time > ?", []any{base.Add(90 * time.Minute)}, []string{s + "|srcA|e1", s + "|srcB|a2"}},
	}
	for _, c := range cases {
		for _, bounded := range []bool{true, false} {
			q := "SELECT e.subject, e.source, e.id FROM lake.raw_events e WHERE " + c.where +
				voidingClause("e", bounded) + " ORDER BY e.subject, e.source, e.id"
			got := queryTriples(t, svc, q, c.args...)
			assert.Equal(t, c.want, got, "%s, timeBounded=%v", c.name, bounded)
		}
	}
}

// TestVoidingClause_PicksSpellingByTimeBound pins which reads get which
// spelling: the coalesce one keeps voids_id out of DuckLake's catalog stats
// queries, and measured faster only without a time bound (node-services #11).
func TestVoidingClause_PicksSpellingByTimeBound(t *testing.T) {
	assert.False(t, RawFilter{Subject: "x"}.timeBounded())
	assert.True(t, RawFilter{After: time.Unix(1, 0)}.timeBounded())
	assert.True(t, RawFilter{Before: time.Unix(1, 0)}.timeBounded())

	unbounded := voidingClause("e", false)
	assert.Equal(t, 2, strings.Count(unbounded, "coalesce("), unbounded)
	assert.NotContains(t, unbounded, "IS NULL")
	assert.NotContains(t, unbounded, "IS NOT NULL")
	assert.Contains(t, unbounded, "t.type = 'dimo.tombstone'", "type stays plain so the tombstone side prunes by partition")

	bounded := voidingClause("e", true)
	assert.NotContains(t, bounded, "coalesce(")
	assert.Contains(t, bounded, "(e.voids_id IS NULL OR e.voids_id = '')")
	assert.Contains(t, bounded, "t.voids_id IS NOT NULL AND t.voids_id <> ''")

	// The materializer's raw_types_latest rebuild goes by time, its recompute of a car
	// doesn't.
	assert.Contains(t, RawTypesRollupSelect("TRUE", true), voidingClause(lakeRawEvents, true))
	assert.Contains(t, RawTypesRollupSelect("TRUE", false), voidingClause(lakeRawEvents, false))
}

func queryTriples(t *testing.T, svc *Service, q string, args ...any) []string {
	t.Helper()
	rows, err := svc.db.QueryContext(context.Background(), q, args...)
	require.NoError(t, err)
	defer rows.Close() //nolint:errcheck
	var out []string
	for rows.Next() {
		var subject, source, id string
		require.NoError(t, rows.Scan(&subject, &source, &id))
		out = append(out, subject+"|"+source+"|"+id)
	}
	require.NoError(t, rows.Err())
	return out
}
