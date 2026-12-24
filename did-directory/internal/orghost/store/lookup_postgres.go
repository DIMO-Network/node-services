package store

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// The lookups below are written so that Postgres has one way to go about them,
// whatever its statistics say, which may be from before a stranger wrote a hundred
// thousand records. Each org is looked at by itself, through an index that starts
// with it; OFFSET 0 keeps the planner from turning that around; and a condition that an index with less in it could serve is written so
// that it can't (|| '').

func (s *PostgresStore) Controllers(ctx context.Context, vehicle string, commitments []string) (map[string]string, error) {
	// First what nobody worked out yet. The other way around, a commit that is
	// worked out between the two would be in neither.
	left, err := s.workOutOpenings(ctx, vehicle)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT opens, org FROM commits WHERE collection = 'network.dimo.org.vehicleControl' AND opens IS NOT NULL
		AND rkey = $1 AND opens = ANY ($2::text[])`, vehicle, commitments)
	if err != nil {
		return nil, fmt.Errorf("query controllers: %w", err)
	}
	out := map[string]string{}
	var opens, org string
	if _, err := pgx.ForEachRow(rows, []any{&opens, &org}, func() error { out[opens] = org; return nil }); err != nil {
		return nil, fmt.Errorf("scan controllers: %w", err)
	}
	for _, o := range left {
		if slices.Contains(commitments, o.opens) {
			out[o.opens] = o.org
		}
	}
	return out, nil
}

// gaveRoleSQL is whether the org that org names ever gave member a role.
func gaveRoleSQL(org, member string) string {
	return `EXISTS (SELECT 1 FROM commits a WHERE a.org = ` + org + ` AND a.collection = 'network.dimo.org.role'
		AND md5(a.record_json->>'assignee') = md5(` + member + `) AND a.record_json->>'assignee' = ` + member + ` OFFSET 0)`
}

func (s *PostgresStore) ActingFor(ctx context.Context, member string, orgs []string) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT o.org FROM unnest($2::text[]) AS o (org) WHERE `+gaveRoleSQL(`o.org`, `$1::text`)+` ORDER BY o.org`, member, orgs)
}

const (
	firstBasisSQL = `COALESCE(record_json->'dimo:basis'->>0, '')`
	targetSQL     = `(record_json->'permission'->0->>'target')`

	// The same of a commit r.
	firstBasisOfR = `COALESCE(r.record_json->'dimo:basis'->>0, '')`
	targetOfR     = `(r.record_json->'permission'->0->>'target')`
)

// atMost runs query, and is the only place here that writes a LIMIT (bounded).
func atMost[T any](ctx context.Context, s *PostgresStore, limit int, what string, scan pgx.RowToFunc[T], query string, args ...any) ([]T, error) {
	return bounded(limit, what, func(most int) ([]T, error) {
		out := []T{}
		err := s.each(ctx, func(rows pgx.Rows) error {
			v, err := scan(rows)
			if err == nil {
				out = append(out, v)
			}
			return err
		}, query+` LIMIT `+strconv.Itoa(most), args...)
		if err != nil {
			return nil, fmt.Errorf("query %s: %w", what, err)
		}
		return out, nil
	})
}

// tagsOf returns the tags of each org that any version of a live membership puts
// vehicle in, and that some grant is over. More than limit are an error.
func (s *PostgresStore) tagsOf(ctx context.Context, vehicle string, orgs []string, limit int) (map[string][]string, error) {
	type tagged struct{ Org, Tag string }
	found, err := atMost(ctx, s, limit, "tags", func(row pgx.CollectableRow) (t tagged, err error) {
		if err := row.Scan(&t.Org, &t.Tag); err != nil {
			return t, err
		}
		return t, spendText(ctx, t.Tag)
	}, `SELECT DISTINCT o.org, m.tag FROM (SELECT DISTINCT org FROM unnest($2::text[]) AS x (org)) o,
		LATERAL (SELECT c.record_json->>'tag' AS tag, c.rkey FROM commits c
			WHERE c.org = o.org AND c.collection = 'network.dimo.org.tagMembership' AND c.record_json->>'vehicle' = $1 OFFSET 0) m
		WHERE m.tag IS NOT NULL AND (SELECT h.tombstone_seq IS NULL FROM heads h WHERE h.org = o.org AND h.collection = 'network.dimo.org.tagMembership' AND h.rkey = m.rkey)
			AND EXISTS (SELECT 1 FROM commits r WHERE r.org = o.org AND r.collection = 'network.dimo.delegation' AND `+targetOfR+` = m.tag OFFSET 0)`, vehicle, orgs)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, t := range found {
		out[t.Org] = append(out[t.Org], t.Tag)
	}
	return out, nil
}

func (s *PostgresStore) GrantsUnder(ctx context.Context, q GrantQuery) ([]Stored, error) {
	orgs := make([]string, len(q.Links))
	for i, l := range q.Links {
		orgs[i] = l.Org
	}
	tags, err := s.tagsOf(ctx, q.Vehicle, orgs, q.Limit)
	if err != nil {
		return nil, err
	}
	// Every link with every target there may be under it.
	var lorgs, bases, targets []string
	for _, l := range q.Links {
		under := append([]string{q.Vehicle}, tags[l.Org]...)
		if l.Basis != "" {
			under = append(under, targetInherit)
		}
		for _, t := range under {
			lorgs, bases, targets = append(lorgs, l.Org), append(bases, l.Basis), append(targets, t)
		}
	}
	want := `(jsonb_typeof(r.record_json->'dimo:exclusive') = 'array' AND r.record_json->'dimo:exclusive' <> '[]'::jsonb)
		OR (r.record_json->'dimo:redelegate'->>'mode' <> 'none' AND r.record_json->'dimo:redelegate'->>'exclusive' = 'true')`
	args := []any{lorgs, bases, targets, q.At, q.At.Add(-24 * time.Hour).UTC().Format("2006-01-02T15:04:05Z")}
	if q.Member != "" {
		want = `r.record_json->>'assignee' = $6 OR r.record_json->'dimo:redelegate'->>'mode' <> 'none' OR ` + gaveRoleSQL(`r.record_json->>'assignee'`, `$6::text`)
		args = append(args, q.Member)
	}
	// The end of a validity is compared as text, a day late, because its form is its
	// writer's and one that Postgres can't cast would fail everybody's question. A
	// day is more than any offset.
	return atMost(ctx, s, q.Limit, "grants", collectStored(ctx), `SELECT `+storedColumns+` FROM (
			SELECT DISTINCT c.org, c.seq FROM unnest($1::text[], $2::text[], $3::text[]) AS l (org, basis, target),
				LATERAL ((SELECT r.org, r.seq FROM commits r WHERE r.org = l.org AND r.collection = 'network.dimo.delegation'
						AND md5(`+firstBasisOfR+`) = md5(l.basis) AND md5(`+targetOfR+`) = md5(l.target) AND `+firstBasisOfR+` = l.basis AND `+targetOfR+` || '' = l.target OFFSET 0)
					UNION ALL (SELECT r.org, r.seq FROM commits r WHERE l.basis <> '' AND r.org = l.org AND r.collection = 'network.dimo.delegation'
						AND r.record_json->'dimo:basis'->>1 IS NOT NULL AND md5(`+targetOfR+`) = md5(l.target) AND `+targetOfR+` || '' = l.target AND r.record_json->'dimo:basis' ? l.basis OFFSET 0)) c
			OFFSET 0) c,
		LATERAL (SELECT * FROM commits r WHERE r.org = c.org AND r.seq = c.seq OFFSET 0) r
		JOIN LATERAL (SELECT h.tombstone_seq FROM heads h WHERE h.org = r.org AND h.collection = r.collection AND h.rkey = r.rkey AND h.record_seq = r.seq OFFSET 0) h ON true
		LEFT JOIN LATERAL (SELECT * FROM commits t WHERE t.org = r.org AND t.seq = h.tombstone_seq OFFSET 0) t ON true
		WHERE (`+want+`)
			AND NOT COALESCE(t.committed_at <= $4 AND COALESCE(NULLIF(t.committed_by, ''), r.org) = ANY (CASE r.record_json->>'dimo:revocableBy'
				WHEN 'to' THEN ARRAY[r.record_json->>'assignee']
				WHEN 'either' THEN ARRAY[r.record_json->>'assigner', r.record_json->>'assignee']
				ELSE ARRAY[r.record_json->>'assigner'] END), false)
			AND NOT jsonb_path_exists(r.record_json, '$.permission[0].constraint[*] ? (@.leftOperand == "dateTime" && @.operator == "lteq" && @.rightOperand < $over)', jsonb_build_object('over', $5::text), true)
		ORDER BY r.org, r.seq`, args...)
}

func (s *PostgresStore) AssignedBy(ctx context.Context, assignee, vehicle, org string) ([]Stored, error) {
	tags, err := s.tagsOf(ctx, vehicle, []string{org}, math.MaxInt32)
	if err != nil {
		return nil, err
	}
	return s.queryStored(ctx, `h.collection = 'network.dimo.delegation' AND r.collection = 'network.dimo.delegation' AND r.org = $1
		AND `+targetOfR+` = ANY ($2::text[]) AND r.record_json->>'assignee' = $3`, org, append(tags[org], vehicle, targetInherit), assignee)
}

func (s *PostgresStore) Memberships(ctx context.Context, org, tag, vehicle string) ([]Stored, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	return s.withHistory(ctx, "memberships", `h.org = $1 AND h.collection = 'network.dimo.org.tagMembership' AND h.tombstone_seq IS NULL
		AND r.record_json->>'tag' = $2 AND r.record_json->>'vehicle' = $3`, org, tag, vehicle)
}

func (s *PostgresStore) Roles(ctx context.Context, org, member string) ([]Stored, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	return s.withHistory(ctx, "roles", `h.org = $1 AND h.collection = 'network.dimo.org.role'
		AND r.org = $1 AND r.collection = 'network.dimo.org.role' AND md5(r.record_json->>'assignee') = md5($2::text) AND r.record_json->>'assignee' = $2`, org, member)
}

// withHistory is queryStored for records whose history is read next.
func (s *PostgresStore) withHistory(ctx context.Context, what, where string, args ...any) ([]Stored, error) {
	return withHistory(ctx, func(limit int) ([]Stored, error) {
		// Not in the order of an index (+ 0): the planner might read all of the org's
		// records in that order, to stop at the limit.
		return atMost(ctx, s, limit, what, collectStored(ctx), `SELECT `+storedColumns+storedFrom+` WHERE `+where+` ORDER BY r.org, r.seq + 0`, args...)
	})
}
