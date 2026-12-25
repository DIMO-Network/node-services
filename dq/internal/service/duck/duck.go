// Package duck provides an embedded DuckDB query engine that reads the DuckLake
// catalog tables (lake.signals / lake.events / raw_events) attached on the
// service.
package duck

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/internal/duckext"
	"github.com/DIMO-Network/node-services/internal/gcsauth"
	duckdb "github.com/duckdb/duckdb-go/v2"
	zlog "github.com/rs/zerolog/log"
)

// Service wraps a DuckDB-backed *sql.DB.
type Service struct {
	db *sql.DB
	// stopRefresh ends the renewal of the storage credentials, where there is one.
	stopRefresh context.CancelFunc
	// poison is the driver-level poison recovery when Config.PoisonRecovery
	// is set (nil otherwise); kept for tests to observe/override escalation.
	poison *poisonRecovery
	// profileReads / slowRead configure the read probe (read_probe.go): whether
	// lake reads run on a checked-out connection with DuckDB profiling enabled,
	// and the threshold above which one logs a slow-read line.
	profileReads bool
	slowRead     time.Duration
	// tempDir is DUCKDB_TEMP_DIRECTORY, reused as the scratch location for
	// per-read profiling JSON (see Service.profilePath).
	tempDir string
	// profileBroken latches once DuckDB profiling panics, so the pinned-connection
	// path is abandoned for the life of the process. See lakeRows.observeProfile.
	profileBroken atomic.Bool
	// profileUnrecognized latches the first profile with no operator tree the
	// parser recognizes, so that warning logs once. See lakeRows.observeProfile.
	profileUnrecognized atomic.Bool
}

// gcsSecretPlaceholder marks where bootstrapQueries wants the GCS secret; the
// first connection swaps in a statement carrying the current token.
const gcsSecretPlaceholder = "-- gcs secret --"

// createSecret begins every statement that writes a storage secret.
const createSecret = "CREATE OR REPLACE SECRET"

// NewService opens an in-memory DuckDB database and applies the bootstrap
// configuration (pragmas, extensions, the lake) on every new connection. The storage
// secret belongs to the database: the first connection writes it.
func NewService(cfg Config) (*Service, error) {
	cfg = cfg.withDefaults()
	bootstrap := bootstrapQueries(cfg)

	var gcs *gcsauth.Secret
	if gcsauth.IsGCSPath(cfg.DataPath) {
		scope := gcsauth.ScopeReadWrite
		if cfg.ReadOnly {
			scope = gcsauth.ScopeReadOnly
		}
		var err error
		gcs, err = gcsauth.New(context.Background(), gcsauth.Options{
			Name:        "dq_gcs",
			Scope:       scope,
			TokenSource: cfg.GCSTokenSource,
			Endpoint:    cfg.GCSEndpoint,
		})
		if err != nil {
			return nil, err
		}
	}

	// The connections share one DuckDB and so one storage secret. The first connection
	// writes it, before it attaches the lake, and refreshSecret or gcs.Run renews it. The
	// others leave it alone: DuckDB fails the second of two that replace a secret at once,
	// and a connection must neither wait for STS or Google nor fail with them while the
	// credentials that DuckDB holds are good.
	var secret sync.Mutex
	secretWritten := false
	writeSecret := func(execer driver.ExecerContext, query string) error {
		secret.Lock()
		defer secret.Unlock()
		if secretWritten {
			return nil
		}
		exec := func(stmt string) error {
			_, err := execer.ExecContext(context.Background(), stmt, nil)
			return err
		}
		var err error
		if query == gcsSecretPlaceholder {
			err = gcs.ExecWith(exec)
		} else {
			err = exec(query)
		}
		secretWritten = err == nil
		return err
	}
	connector, err := duckdb.NewConnector("", func(execer driver.ExecerContext) error {
		for _, query := range bootstrap {
			var err error
			if query == gcsSecretPlaceholder || strings.HasPrefix(query, createSecret) {
				err = writeSecret(execer, query)
			} else {
				_, err = execer.ExecContext(context.Background(), query, nil)
			}
			if err != nil {
				if tempDirAlreadyPinned(execer, query, err, cfg.TempDirectory) {
					continue
				}
				return fmt.Errorf("failed to run bootstrap query %q: %w", redactQuery(query), err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create duckdb connector: %w", err)
	}

	// Poison recovery (#21) observes every query at the driver level; see
	// poison.go. Wired here — not per call site — so GraphQL reads, fetch
	// RPCs, and the /ready probe all funnel through one recovery.
	var rec *poisonRecovery
	dbConnector := driver.Connector(connector)
	if cfg.PoisonRecovery {
		rec = newPoisonRecovery()
		dbConnector = &recoveringConnector{Connector: connector, rec: rec}
	}

	db := sql.OpenDB(dbConnector)
	if rec != nil {
		rec.db = db // before Ping: the first connection is already observed
	}
	db.SetMaxOpenConns(cfg.MaxConns)
	db.SetMaxIdleConns(cfg.MaxConns)
	// Recycle connections so a DuckLake→Postgres catalog attach poisoned by a
	// PG blip is dropped and re-bootstrapped, not pinned in the pool (CHD-21).
	db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	db.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	// Force one connection open so bootstrap errors surface at startup
	// instead of on the first query.
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to initialize duckdb connection: %w", err)
	}

	label := cfg.MetricsPoolLabel
	if label == "" {
		label = "query"
	}
	poolStats.track(label, db)

	svc := &Service{db: db, poison: rec, profileReads: cfg.ProfileReads, slowRead: cfg.SlowReadThreshold, tempDir: cfg.TempDirectory}
	ctx, cancel := context.WithCancel(context.Background())
	svc.stopRefresh = cancel
	switch {
	case gcs != nil:
		go gcs.Run(ctx, db, cfg.GCSRefreshInterval, func(err error) {
			zlog.Warn().Err(err).Msg("duck: GCS token refresh failed; retrying")
		})
	case cfg.S3Enabled && cfg.S3AWSAccessKeyID == "":
		go refreshSecret(ctx, db, createS3SecretSQL(cfg), cfg.S3RefreshInterval)
	}
	return svc, nil
}

// defaultS3RefreshInterval leaves several tries before temporary credentials end: a
// role's last an hour unless it is set otherwise, and never less than 15 minutes.
const defaultS3RefreshInterval = 10 * time.Minute

// refreshSecret writes the S3 secret again every interval until ctx ends, so that
// DuckDB holds credentials with time left.
func refreshSecret(ctx context.Context, db *sql.DB, query string, interval time.Duration) {
	if interval <= 0 {
		interval = defaultS3RefreshInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := db.ExecContext(ctx, query); err != nil && ctx.Err() == nil {
				zlog.Warn().Err(err).Msg("duck: renewing the S3 credentials failed; trying again")
			}
		}
	}
}

// DB returns the underlying *sql.DB.
func (s *Service) DB() *sql.DB {
	return s.db
}

// Close closes the underlying database and its connector.
func (s *Service) Close() error {
	if s.stopRefresh != nil {
		s.stopRefresh()
	}
	return s.db.Close()
}

// tempDirAlreadyPinned reports whether a failed bootstrap statement is the one
// benign case: re-running `SET temp_directory` after the shared database has
// already spilled to it. Unlike the session-scoped SETs in the bootstrap,
// temp_directory is DATABASE-scoped, and DuckDB refuses to move it once temp
// has been used — even to the identical value. Without this tolerance, the
// first pooled connection minted after a spill fails bootstrap, and so does
// every one after it: the pool can never produce a healthy connection again
// until the process restarts. (Observed 2026-07-23: a poison recycle during a
// spilling catch-up left the materializer failing every pass for the full 1h
// failure window, per pod restart, halving drain throughput.)
//
// The in-use value can only be our own — the database is in-memory and
// process-private, and every pooled connection bootstraps from the same
// Config — but verify via current_setting when the driver exposes a queryer
// anyway, failing closed on a genuine mismatch. A verification error falls
// back to the process-private invariant and tolerates.
func tempDirAlreadyPinned(execer driver.ExecerContext, query string, err error, want string) bool {
	if !strings.HasPrefix(query, "SET temp_directory") ||
		!strings.Contains(err.Error(), "Cannot switch temporary directory") {
		return false
	}
	queryer, ok := execer.(driver.QueryerContext)
	if !ok {
		return true
	}
	rows, qerr := queryer.QueryContext(context.Background(), "SELECT current_setting('temp_directory')", nil)
	if qerr != nil {
		return true
	}
	defer rows.Close() //nolint:errcheck
	dest := make([]driver.Value, 1)
	if rows.Next(dest) != nil {
		return true
	}
	got, _ := dest[0].(string)
	return got == want
}

// bootstrapQueries builds the per-connection initialization statements.
// All statements are idempotent so they can safely run on every connection
// in the pool against the shared database instance (temp_directory is the
// one exception — database-scoped and un-resettable after a spill — which
// tempDirAlreadyPinned tolerates at exec time).
func bootstrapQueries(cfg Config) []string {
	var queries []string
	if cfg.DuckDBMemoryLimit != "" {
		queries = append(queries, fmt.Sprintf("SET memory_limit = %s", sqlString(cfg.DuckDBMemoryLimit)))
	}
	if cfg.DuckDBThreads > 0 {
		queries = append(queries, fmt.Sprintf("SET threads = %d", cfg.DuckDBThreads))
	}
	if cfg.TempDirectory != "" {
		queries = append(queries, fmt.Sprintf("SET temp_directory = %s", sqlString(cfg.TempDirectory)))
	}
	if cfg.DuckDBMaxTempDirectorySize != "" {
		queries = append(queries, fmt.Sprintf("SET max_temp_directory_size = %s", sqlString(cfg.DuckDBMaxTempDirectorySize)))
	}
	queries = append(queries, "SET enable_object_cache = true")
	// parquet_metadata_cache=true caches parquet footers across reads. DuckLake
	// data files are immutable (a new snapshot writes new paths), so cached
	// metadata is never stale — a safe win for the read fleet re-reading the same
	// files (hot vehicles, the signals_latest/signals layer).
	queries = append(queries, "SET parquet_metadata_cache = true")
	// preserve_insertion_order=false lets DuckDB reorder rows for lower memory and
	// better parallelism on large scans/inserts (DuckDB OOM guidance). Safe: the
	// decoded tables are SORTED BY at the DuckLake layer and every read orders
	// explicitly — nothing relies on implicit row order.
	queries = append(queries, "SET preserve_insertion_order = false")
	// HARD INVARIANT (CHD-35): every connection pins UTC. raw_events."time" and
	// the decoded timestamps are TIMESTAMP WITH TIME ZONE, and the query layer
	// inlines naive make_timestamp literals that DuckDB resolves in the session
	// TimeZone. Correctness of every time comparison, window boundary, and date
	// partition rests on this being UTC on EVERY pooled connection — it is a
	// per-connection bootstrap statement (not session-global) for that reason.
	// Do not remove, and do not rely on TIMESTAMP being zone-less anywhere.
	queries = append(queries, "SET TimeZone = 'UTC'")
	// ProfileReads deliberately adds NOTHING here. Profiling is armed per read on
	// a pinned connection (Service.queryLake) and disarmed before that connection
	// returns to the pool, because DuckDB's default profiling_output is the empty
	// string and that means "print the plan to stdout". Arming the whole pool at
	// bootstrap profiled every query the pool ran, and the many reads that do not
	// route through queryLake (lake_latest.go, lake_rollup.go, latest.go,
	// segments_source.go) never pin a profiling_output — so DuckDB wrote their
	// plans, filter literals and all, to the container log. That put subject DIDs
	// in Cloud Logging and made 100% of dq's log volume plan fragments
	// (~168 lines/min at idle) until it was found on 2026-07-29. Keep profiling
	// out of the bootstrap: the arm/disarm pair must stay on one owned connection.

	// Before any LOAD, so that the image's extensions (see Dockerfile) are found.
	queries = append(queries, duckext.Setup(cfg.DuckDBExtensionDir)...)
	load := func(names ...string) { queries = append(queries, duckext.Load(cfg.DuckDBExtensionDir, names...)...) }

	// spatial backs the geofencing location filters (ST_Distance_Sphere / ST_Contains
	// in aggregations.go). Read/query connections only — its RTreeIndexScanOptimizer
	// crashes the materializer's DuckLake delta read (see Config.LoadSpatial). Baked
	// into the image by installext.
	if cfg.LoadSpatial {
		load("spatial")
		// geometry_always_xy=true makes ST_Distance_Sphere read ST_Point(x, y) as
		// (longitude, latitude) — the order haversineWithinSQL builds. Before DuckDB
		// 2.0, spatial silently assumed [latitude, longitude] for that function, so
		// inCircle measured with the axes swapped (a point 1 km north of a Detroit
		// center came out 121 m, 1 km east came out 1,353 m). DuckDB 2.0 refuses to
		// run ST_Distance_Sphere until the setting is explicit, and 2.1 makes true
		// the default. Lives in the spatial extension, so it must follow LOAD.
		queries = append(queries, "SET geometry_always_xy = true")
	}

	if gcsauth.IsGCSPath(cfg.DataPath) {
		// GCS lake: a bearer-token secret minted from Workload Identity. Its
		// token changes, so NewService writes it in place of the placeholder.
		load("httpfs")
		queries = append(queries, gcsSecretPlaceholder)
	} else if cfg.S3Enabled {
		load("httpfs", "aws") // aws has the credential_chain of the secret
		queries = append(queries, createS3SecretSQL(cfg))
	}

	if cfg.DuckLakeEnabled {
		load("ducklake", "httpfs") // httpfs on a local disk too: DuckDB needs it to write an encrypted lake
		if cfg.CatalogIsPostgres() {
			// The catalog lives in Postgres; the postgres extension backs it.
			load("postgres")
		}
		queries = append(queries, attachDuckLakeSQL(cfg))
		// Attach the catalog's side database as "meta" so the materializer can
		// report consumer progress into din's meta.din_consumer_progress
		// (the snapshot-expiry floor). Same target din attaches.
		queries = append(queries, fmt.Sprintf("ATTACH IF NOT EXISTS %s AS meta%s",
			sqlString(cfg.MetaTarget()), cfg.MetaAttachOpts()))
	}
	return queries
}

// DefaultDuckLakeVersion is the DuckLake catalog format version dq attaches
// with when DUCKLAKE_VERSION is unset.
//
// DuckDB 2.0's ducklake extension reads and writes 1.0 catalogs unchanged and
// never migrates one unless asked (AUTOMATIC_MIGRATION), but it CREATES new
// catalogs at 1.1, which DuckDB 1.5 clients refuse to attach ("catalog version
// is 1.1, but the extension requires version 1.0"). Pinning 1.0 keeps the shared
// Postgres catalog, existing or freshly created (dev wipe, a new environment),
// attachable by din and by any dq still on DuckDB 1.5 during a rollout.
//
// The pin protects Postgres catalogs only. A local file catalog keeps its
// metadata in a .ducklake file, itself a DuckDB database, and DuckDB 2.0's
// ducklake extension writes that file in 2.0's storage format. DuckDB 1.5 can't
// open a .ducklake file 2.0 created or has checkpointed, and before that
// checkpoint it opens the file but silently misses the changes 2.0 left in its
// WAL. So a file catalog is one-way once a DuckDB 2.0 process has written to it,
// whatever DUCKLAKE_VERSION says.
//
// The pin is also a guard after migration: attaching a 1.1 catalog while
// requesting 1.0 fails at boot ("Cannot downgrade"), and requesting 1.1 on a 1.0
// catalog fails unless migration is asked for. Moving to 1.1 is therefore a hard
// cutover: migrate the catalog, then move din and dq (DUCKLAKE_VERSION=1.1) to it
// in the same change. config.Settings.Validate accepts only "1.0" and "1.1".
const DefaultDuckLakeVersion = "1.0"

// attachDuckLakeSQL attaches the DuckLake catalog as schema "lake".
// IF NOT EXISTS makes it idempotent across pooled connections. A reader role
// (cfg.ReadOnly) attaches READ_ONLY so it can never write the shared catalog
// and can read from a Postgres read replica.
func attachDuckLakeSQL(cfg Config) string {
	var opts []string
	if cfg.DataPath != "" {
		opts = append(opts, "DATA_PATH "+sqlString(cfg.DataPath))
	}
	version := cfg.DuckLakeVersion
	if version == "" {
		version = DefaultDuckLakeVersion
	}
	opts = append(opts, "DUCKLAKE_VERSION "+sqlString(version))
	if cfg.OverrideDataPath && cfg.DataPath != "" {
		opts = append(opts, "OVERRIDE_DATA_PATH true")
	}
	if cfg.Encrypted && !cfg.ReadOnly {
		// Only the writable (materializer) attach needs ENCRYPTED: it can't then
		// create a plaintext catalog din rejects. Read-only query pods read an
		// existing encrypted catalog transparently (the per-file keys come from the
		// catalog), so they skip it and avoid any READ_ONLY+ENCRYPTED interaction.
		opts = append(opts, "ENCRYPTED")
	}
	if cfg.ReadOnly {
		opts = append(opts, "READ_ONLY")
	}
	return fmt.Sprintf("ATTACH IF NOT EXISTS %s AS lake (%s)",
		sqlString(cfg.catalogURI()), strings.Join(opts, ", "))
}

// createS3SecretSQL builds the CREATE SECRET statement for S3 access.
// Explicit keys are used when provided; otherwise the AWS credential chain
// (env vars, IRSA, instance profile, ...) is used.
func createS3SecretSQL(cfg Config) string {
	params := []string{"TYPE s3"}

	if cfg.S3AWSAccessKeyID != "" {
		params = append(params,
			fmt.Sprintf("KEY_ID %s", sqlString(cfg.S3AWSAccessKeyID)),
			fmt.Sprintf("SECRET %s", sqlString(cfg.S3AWSSecretAccessKey)),
		)
	} else {
		// A role's credentials run out, after an hour unless it is set otherwise, and
		// DuckDB keeps those it got until refreshSecret writes the secret again.
		// REFRESH is the net under that: a request refused for its credentials gets
		// new ones and is sent again. It has holes: of several queries refused at once
		// DuckDB lets one replace the secret, and fails the others.
		params = append(params, "PROVIDER credential_chain", "REFRESH auto")
	}

	if cfg.S3AWSRegion != "" {
		params = append(params, fmt.Sprintf("REGION %s", sqlString(cfg.S3AWSRegion)))
	}
	if cfg.S3KMSKeyID != "" {
		params = append(params, fmt.Sprintf("KMS_KEY_ID %s", sqlString(cfg.S3KMSKeyID)))
	}

	if cfg.S3Endpoint != "" {
		endpoint := cfg.S3Endpoint
		useSSL := true
		if rest, ok := strings.CutPrefix(endpoint, "http://"); ok {
			endpoint, useSSL = rest, false
		} else if rest, ok := strings.CutPrefix(endpoint, "https://"); ok {
			endpoint = rest
		}
		params = append(params,
			fmt.Sprintf("ENDPOINT %s", sqlString(endpoint)),
			"URL_STYLE 'path'",
			fmt.Sprintf("USE_SSL %t", useSSL),
		)
	}

	return fmt.Sprintf(createSecret+" dq_s3 (%s)", strings.Join(params, ", "))
}

// sqlString quotes a value as a single-quoted SQL string literal.
func sqlString(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "''") + "'"
}

// redactQuery hides credential-bearing bootstrap statements from error messages
// and logs: CREATE SECRET inlines S3 keys and ATTACH carries the Postgres
// DSN/password. Truncates at the first paren/quote so the statement kind stays
// visible for debugging while the secret is dropped. Mirrors din's lake.redact
// (CHD-31).
func redactQuery(q string) string {
	if strings.Contains(q, "SECRET") || strings.Contains(q, "ATTACH") {
		if i := strings.IndexAny(q, "('"); i > 0 {
			return q[:i] + "(…)"
		}
	}
	return q
}
