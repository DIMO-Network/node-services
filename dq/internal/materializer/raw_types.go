// raw_types.go maintains lake.raw_types_latest, the per-(subject,type) summary
// rollup of din's lake.raw_events that serves availableCloudEventTypes (dq#40).
//
// Unlike signals_latest/events_latest there is NO dirty-subject machinery here,
// deliberately. Those rollups recompute touched subjects cheaply because their
// base tables are bucket-partitioned (`WHERE subject_bucket = N AND subject IN
// (…)` prunes). raw_events is partitioned by (type, day) and sorted by subject
// IN-file only, so recomputing the subjects of the last minutes would open the same
// files as a rebuild. So the periodic refresh rebuilds the table, however many
// subjects changed. It also self-heals retention drift (when din expires old raw
// events, count/first_seen correct themselves at the next rebuild), which dirty
// tracking would not.
//
// Dropping redeliveries sorts the rows, and DuckDB spills a sort that is larger than
// its memory. raw_events is kept for good, so one sort of all of it would pass any
// spill limit some day, and from then on fail each time. The rebuild therefore takes
// a few days of events at a time. An erasure recomputes its own cars alone.
package materializer

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/service/duck"
)

const (
	// defaultRawTypesInterval is how often the raw_types_latest full rebuild runs
	// when MATERIALIZER_RAW_TYPES_INTERVAL is unset. ~96 whole-table raw_events
	// scans/day, off the read path and batched; ≤15 min staleness for "which event
	// types does this subject have" is acceptable (dq#40).
	defaultRawTypesInterval = 15 * time.Minute

	// rawTypesMaxShare caps the share of the time that rebuilds take: decoding waits
	// for them, and they grow with the lake.
	rawTypesMaxShare = 20

	// defaultRawTypesChunkRows is how many events the rebuild sorts at once, give or
	// take a day. 5 M take about 1 GB, so half of it is spilled at the smallest memory
	// limit a node sets (256 MiB).
	defaultRawTypesChunkRows = 5_000_000
)

// rawTypesLatestColumns names lake.raw_types_latest's columns in CREATE order so
// the rollup INSERT binds by name, not position (see signalsLatestColumns for why
// a positional bind would silently corrupt on a reordered SELECT).
const rawTypesLatestColumns = ` (subject, type, count, first_seen, last_seen) `

// maybeRefreshRawTypes rebuilds lake.raw_types_latest when interval has passed
// since the last rebuild attempt, or later if that one took more than a
// rawTypesMaxShare-th of interval. The attempt is stamped before it runs, so a
// failure retries at the next interval, not every pass. Single-writer: decode
// goroutine only.
func (m *DuckLakeMaterializer) maybeRefreshRawTypes(ctx context.Context, interval time.Duration) error {
	if time.Since(m.lastRawTypes) < max(interval, rawTypesMaxShare*m.rawTypesTook) {
		return nil
	}
	m.lastRawTypes = time.Now()
	defer func() { m.rawTypesTook = time.Since(m.lastRawTypes) }()
	return m.RecomputeRawTypesRollup(ctx)
}

// RecomputeRawTypesRollup rebuilds lake.raw_types_latest in full from
// lake.raw_events, in one transaction: readers never observe a partial table, and all
// parts are read at one snapshot. The SELECT is duck.RawTypesRollupSelect — the read
// path's own voiding + redelivery-dedup predicates — so the rollup cannot drift from
// the scan it replaces. The first rebuild after the table is created doubles as the
// backfill (the rebuild is the whole-table pass either way).
//
// Single-writer: called only on the decode-loop goroutine, interval-gated by
// maybeRefreshRawTypes; a transient failure is retried at the next interval.
func (m *DuckLakeMaterializer) RecomputeRawTypesRollup(ctx context.Context) error {
	start := time.Now()
	defer func() { rawTypesRefreshSeconds.Set(time.Since(start).Seconds()) }()
	return m.replaceRawTypes(ctx, "TRUE", nil, func(tx *sql.Tx) (string, error) {
		// A transaction may write temporary tables beside those of one database.
		if _, err := tx.ExecContext(ctx, `CREATE OR REPLACE TEMP TABLE raw_types_parts
			(subject VARCHAR, type VARCHAR, count BIGINT, first_seen TIMESTAMPTZ, last_seen TIMESTAMPTZ)`); err != nil {
			return "", err
		}
		ranges, err := m.rawTypesRanges(ctx, tx)
		if err != nil {
			return "", err
		}
		for _, where := range ranges {
			if _, err := tx.ExecContext(ctx, "INSERT INTO raw_types_parts "+duck.RawTypesRollupSelect(where, true)); err != nil {
				return "", fmt.Errorf("%s: %w", where, err)
			}
		}
		return `SELECT subject, type, CAST(sum(count) AS BIGINT), min(first_seen), max(last_seen) FROM raw_types_parts GROUP BY subject, type`, nil
	})
}

// WithRawTypesChunkRows overrides defaultRawTypesChunkRows. Returns m.
func (m *DuckLakeMaterializer) WithRawTypesChunkRows(n int64) *DuckLakeMaterializer {
	m.rawTypesChunkRows = n
	return m
}

// recomputeRawTypesSubjects recomputes the raw_types_latest rows of these cars alone.
// It opens about as many files as a rebuild but sorts only the cars' events.
func (m *DuckLakeMaterializer) recomputeRawTypesSubjects(ctx context.Context, subjects []string) error {
	where := "subject IN (?" + strings.Repeat(", ?", len(subjects)-1) + ")"
	args := make([]any, len(subjects))
	for i, s := range subjects {
		args[i] = s
	}
	return m.replaceRawTypes(ctx, where, args, func(*sql.Tx) (string, error) {
		return duck.RawTypesRollupSelect(where, false), nil
	})
}

// replaceRawTypes replaces the rows of lake.raw_types_latest that match where with
// those of the query that build returns, which gets args too.
func (m *DuckLakeMaterializer) replaceRawTypes(ctx context.Context, where string, args []any, build func(*sql.Tx) (string, error)) error {
	// dq can boot before din has created lake.raw_events against a fresh catalog
	// (the RunOnce S8 guard). Nothing to roll up yet; try again next interval.
	exists, err := m.tableExists(ctx, "lake", "raw_events")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	query, err := build(tx)
	if err != nil {
		return err
	}
	if !m.skipDeleteForTest("lake.raw_types_latest") {
		if _, err := tx.ExecContext(ctx, "DELETE FROM lake.raw_types_latest WHERE "+where, args...); err != nil {
			return fmt.Errorf("delete: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO lake.raw_types_latest"+rawTypesLatestColumns+query, args...); err != nil {
		return fmt.Errorf("insert: %w", err)
	}
	return tx.Commit()
}

// rawTypesRanges cuts lake.raw_events into time ranges of whole days, each with about
// rawTypesChunkRows events or one day's. Counting them reads only the time column.
func (m *DuckLakeMaterializer) rawTypesRanges(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT epoch_us(date_trunc('day', "time")) AS day, count(*)
		FROM lake.raw_events WHERE "time" IS NOT NULL GROUP BY day ORDER BY day`)
	if err != nil {
		return nil, fmt.Errorf("counting events by day: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	var ranges []string
	var from, last, n int64
	add := func() {
		ranges = append(ranges, fmt.Sprintf(`"time" >= make_timestamptz(%d) AND "time" < make_timestamptz(%d) + INTERVAL 1 DAY`, from, last))
	}
	for rows.Next() {
		var day, count int64
		if err := rows.Scan(&day, &count); err != nil {
			return nil, err
		}
		if n > 0 && n+count > m.rawTypesChunkRows {
			add()
			n = 0
		}
		if n == 0 {
			from = day
		}
		last, n = day, n+count
	}
	if n > 0 {
		add()
	}
	return ranges, rows.Err()
}
