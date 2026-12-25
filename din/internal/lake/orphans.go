package lake

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// birthMargin is for files that the catalog's own lake wrote in its first moments: the
// clocks of a pod and of the storage differ a little, and the storage counts in seconds.
const birthMargin = time.Minute

// catalogBirth is when the attached catalog was made, and the id that says so. Snapshots
// expire, but the ids of the main schema and of the tables stay, and DuckLake puts the
// time into them (UUIDv7; before DuckLake 1.1 the schema's was random). The id is empty
// when none has a time.
func (l *Lake) catalogBirth(ctx context.Context) (id string, at time.Time, err error) {
	var birth sql.NullTime
	var name sql.NullString
	err = l.db.QueryRowContext(ctx, `
		SELECT min(uuid_extract_timestamp(id)), arg_min(id::VARCHAR, uuid_extract_timestamp(id))
		FROM (SELECT schema_uuid::UUID AS id FROM __ducklake_metadata_lake.ducklake_schema
			UNION ALL SELECT table_uuid::UUID FROM __ducklake_metadata_lake.ducklake_table)
		WHERE uuid_extract_version(id) = 7`).Scan(&birth, &name)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("reading the catalog's age: %w", err)
	}
	return name.String, birth.Time.UTC(), nil
}

// sweepHeld reports whether the orphan sweep must leave everything alone. The sweep
// deletes what the catalog doesn't know, and that is right only for files written while
// the catalog was there: older ones belong to a catalog that was lost, and with
// encryption they can be read again only if that one comes back. The new lake doesn't
// need them gone, so nothing is swept until they are, or until SweepOlderFiles names
// this catalog.
//
// A file can't become older than the catalog later, so the data path is listed for this
// once, and again only when the catalog is another one.
func (m *Maintainer) sweepHeld(ctx context.Context) (held bool, err error) {
	defer func() {
		maintOrphansHeld.Set(0)
		if held && err == nil {
			maintOrphansHeld.Set(1)
		}
	}()
	if m.cfg.OrphanRetention < 0 {
		return false, nil // nothing is swept anyway
	}
	id, birth, err := m.lake.catalogBirth(ctx)
	if err != nil {
		return m.sweepCheckFailed(err)
	}
	if id == "" {
		m.log.Error().Msg("orphan-file deletion HELD: the catalog has no id with a time, so nobody can say which files are older than it")
		return true, nil
	}
	if id == m.noOlderFiles || id == m.cfg.SweepOlderFiles {
		return false, nil
	}
	m.guard.Progress()
	ctx, cancel := context.WithTimeout(ctx, maintStepTimeout)
	defer cancel()
	var files int64
	var example sql.NullString
	err = retryCatalog(ctx, func() error {
		return m.lake.db.QueryRowContext(ctx, fmt.Sprintf(
			"SELECT count(*), min(path) FROM ducklake_delete_orphaned_files('lake', dry_run => true, older_than => to_timestamp(%f))",
			float64(birth.Add(-birthMargin).UnixMilli())/1000)).Scan(&files, &example)
	})
	if err != nil {
		return m.sweepCheckFailed(fmt.Errorf("looking for files older than the catalog: %w", err))
	}
	if files == 0 {
		m.noOlderFiles = id
		return false, nil
	}
	m.log.Error().Int64("files", files).Str("example", example.String).Time("catalog_made_at", birth).Str("catalog_id", id).
		Msg("orphan-file deletion HELD: the data path holds files that the catalog doesn't know and that are older than it. " +
			"If the database was lost, restore it: those files are the lake it describes. " +
			"If they may be deleted, set LAKE_SWEEP_OLDER_FILES to catalog_id. See docs/catalog-backup-restore.md")
	return true, nil
}

// sweepCheckFailed counts a failed look like a failed sweep, which then waits for the
// next cycle.
func (m *Maintainer) sweepCheckFailed(err error) (bool, error) {
	maintErrors.WithLabelValues("delete_orphaned_files").Inc()
	m.log.Error().Err(err).Str("step", "delete_orphaned_files").Msg("maintenance step failed")
	return true, err
}
