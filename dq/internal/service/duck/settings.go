package duck

import (
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// Default values applied by Config.withDefaults.
const (
	// DefaultMaxConns is the default maximum number of open DuckDB connections.
	DefaultMaxConns = 6
	// DefaultConnMaxLifetime caps how long a pooled DuckDB connection lives
	// before it is recycled. The DuckLake catalog is reached over a Postgres
	// attach inside each connection; recycling drops a connection whose attach
	// was poisoned by a catalog blip so it re-bootstraps (re-ATTACH) instead of
	// staying broken until pod restart (CHD-21).
	DefaultConnMaxLifetime = 30 * time.Minute
	// DefaultConnMaxIdleTime retires idle connections so a poisoned one is not
	// pinned in the pool indefinitely.
	DefaultConnMaxIdleTime = 5 * time.Minute
)

// Config holds DuckDB query-engine settings.
// It is kept separate from internal/config.Settings; wiring into the shared
// settings struct happens later.
type Config struct {
	// DuckDBMemoryLimit is the value for DuckDB's memory_limit pragma, e.g. "2GiB".
	// Empty means use the DuckDB default (80% of system memory).
	DuckDBMemoryLimit string `yaml:"DUCKDB_MEMORY_LIMIT"`
	// DuckDBThreads is the value for DuckDB's threads pragma. Zero means use the DuckDB default.
	// DuckDBMaxTempDirectorySize is the value for DuckDB's max_temp_directory_size, e.g. "18GiB".
	// Empty means the DuckDB default (90% of the filesystem's free space, which can exceed
	// the spill volume's emptyDir limit).
	DuckDBMaxTempDirectorySize string `yaml:"DUCKDB_MAX_TEMP_DIRECTORY_SIZE"`
	DuckDBThreads              int    `yaml:"DUCKDB_THREADS"`
	// DuckDBExtensionDir is the directory DuckDB loads extensions from
	// (extension_directory pragma). Empty means use the DuckDB default (~/.duckdb).
	DuckDBExtensionDir string `yaml:"DUCKDB_EXTENSION_DIR"`
	// TempDirectory is where DuckDB spills data that exceeds the memory limit.
	TempDirectory string `yaml:"DUCKDB_TEMP_DIRECTORY"`
	// MaxConns caps sql.DB open connections. Zero means DefaultMaxConns.
	MaxConns int `yaml:"DUCKDB_MAX_CONNS"`
	// ProfileReads turns on DuckDB per-query profiling for lake reads, which
	// backs dq_lake_rows_scanned / dq_lake_files_read (see read_probe.go). It
	// costs a connection checkout held for each read's lifetime plus DuckDB's
	// own profiling overhead, so it is an investigation switch to flip for a
	// window — not steady-state instrumentation. Default off.
	ProfileReads bool `yaml:"DUCKDB_PROFILE_READS"`
	// SlowReadThreshold is the duration above which a lake read emits a
	// slow-read log line. Zero means DefaultSlowReadThreshold; negative
	// disables the log.
	SlowReadThreshold time.Duration `yaml:"DUCKDB_SLOW_READ_THRESHOLD"`
	// MetricsPoolLabel names this service's connection pool in the
	// dq_db_pool_* stats (H4). A materializer pod runs two services (query
	// backend + decode loop), so pools are labeled, not separate metric
	// names. Empty = "query".
	MetricsPoolLabel string `yaml:"-"`
	// ConnMaxLifetime / ConnMaxIdleTime recycle pooled DuckDB connections so a
	// connection whose DuckLake→Postgres catalog attach is poisoned by a PG blip
	// is dropped and re-bootstrapped rather than staying broken (CHD-21). Zero
	// means the defaults; negative disables recycling.
	ConnMaxLifetime time.Duration `yaml:"DUCKDB_CONN_MAX_LIFETIME"`
	ConnMaxIdleTime time.Duration `yaml:"DUCKDB_CONN_MAX_IDLE_TIME"`

	// S3Enabled controls whether httpfs/aws extensions are loaded and an S3
	// secret is created. Disable for local-filesystem tests.
	S3Enabled bool `yaml:"DUCKDB_S3_ENABLED"`
	// S3AWSRegion is the AWS region for the S3 secret.
	S3AWSRegion string `yaml:"S3_AWS_REGION"`
	// S3AWSAccessKeyID is an explicit access key. Empty means use credential_chain.
	S3AWSAccessKeyID string `yaml:"S3_AWS_ACCESS_KEY_ID"`
	// S3AWSSecretAccessKey is the secret for S3AWSAccessKeyID.
	S3AWSSecretAccessKey string `yaml:"S3_AWS_SECRET_ACCESS_KEY"`
	// S3KMSKeyID is the KMS key (ARN) of the files DuckDB writes. Empty means the
	// bucket's default.
	S3KMSKeyID string `yaml:"S3_KMS_KEY_ID"`
	// S3Endpoint is a custom S3 endpoint (e.g. MinIO). May include an
	// http:// or https:// scheme; http disables SSL. When set, url_style=path is used.
	S3Endpoint string `yaml:"S3_ENDPOINT"`

	// DuckLakeEnabled attaches a DuckLake catalog as schema "lake" on every
	// connection. The decoded layer then lives as DuckLake tables
	// (lake.signals / lake.events) instead of bucket parquet files.
	DuckLakeEnabled bool `yaml:"DUCKLAKE_ENABLED"`
	// CatalogDSN is the DuckLake catalog. A "postgres:" / "postgresql:" DSN
	// (prod, concurrent writers) loads the postgres extension; anything else
	// is treated as a catalog file path (single-writer; tests, single-node).
	CatalogDSN string `yaml:"DUCKLAKE_CATALOG_DSN"`
	// DataPath is where DuckLake writes parquet data files: an s3:// prefix
	// in prod, a local directory in tests.
	DataPath string `yaml:"DUCKLAKE_DATA_PATH"`
	// OverrideDataPath attaches with OVERRIDE_DATA_PATH (see
	// config.Settings.DuckLakeOverrideDataPath).
	OverrideDataPath bool `yaml:"-"`
	// GCSTokenSource overrides Application Default Credentials for a gs://
	// DataPath (tests). Nil uses ADC: the pod's Workload Identity on GKE.
	GCSTokenSource oauth2.TokenSource `yaml:"-"`
	// GCSEndpoint points httpfs at a GCS-compatible endpoint other than
	// storage.googleapis.com (tests and emulators only).
	GCSEndpoint string `yaml:"-"`
	// GCSRefreshInterval is how often the token is checked; zero means
	// gcsauth.DefaultInterval.
	GCSRefreshInterval time.Duration `yaml:"-"`
	// DuckLakeVersion is the DuckLake catalog format version requested on every
	// ATTACH; empty means DefaultDuckLakeVersion. See DefaultDuckLakeVersion for
	// why it is pinned and when to change it. The catalog is shared with din, so
	// din must stay able to attach whatever version this names.
	DuckLakeVersion string `yaml:"DUCKLAKE_VERSION"`
	// Encrypted attaches the catalog ENCRYPTED. Only a writable (non-read-only)
	// attach carries it — the materializer — so it can't create a plaintext
	// catalog din would reject, while read-only query pods read the existing
	// encrypted catalog transparently. Must match din's LAKE_ENCRYPTION_ENABLED.
	Encrypted bool `yaml:"LAKE_ENCRYPTION_ENABLED"`
	// ReadOnly attaches the DuckLake catalog (and its meta side database) in
	// READ_ONLY mode. Only the single-writer materializer writes the lake; the
	// read/query fleet never does, so it attaches read-only. Besides being
	// defense-in-depth, a read-only attach lets the reader fleet point at a
	// Postgres read replica (CatalogReadDSN) so the catalog read load of many
	// query replicas never lands on the primary that din ingest, din
	// maintenance, and the materializer all write. DuckLake supports
	// `ATTACH 'ducklake:...' (READ_ONLY)`; backend.go forces this off whenever
	// the materializer is enabled so a writer can never come up read-only.
	ReadOnly bool `yaml:"DUCKLAKE_READ_ONLY"`
	// CatalogReadDSN is an optional Postgres read-replica DSN used only by the
	// read-only reader role. Empty reads the primary CatalogDSN. Ignored when
	// ReadOnly is false.
	CatalogReadDSN string `yaml:"DUCKLAKE_CATALOG_READ_DSN"`

	// LoadSpatial loads the spatial extension (for the ST_* geofence filters in
	// aggregations.go) on every connection. Read/query connections only: spatial's
	// RTreeIndexScanOptimizer hooks the planner and crashes (INTERNAL Error) on the
	// materializer's DuckLake delta read, so the materializer leaves this false.
	LoadSpatial bool `yaml:"DUCKDB_LOAD_SPATIAL"`

	// PoisonRecovery enables the query-pool port of the materializer's
	// two-strike ducklake poison recovery (#21): aborted catalog sessions
	// (din maintenance flushing inlined data under an in-flight read) recycle
	// the idle pool; instance-level poison exits the process so the pod
	// supervisor restarts it. Query/read services only — the materializer's
	// decode loop carries its own calibrated recovery (1736873) and must not
	// stack a second one. Role-wired (backend.go), not operator-set.
	PoisonRecovery bool `yaml:"-"`
}

// EffectiveCatalogDSN is the catalog DSN this role connects to: the read
// replica (CatalogReadDSN) for a read-only reader when one is configured,
// otherwise the primary CatalogDSN. Centralizing the choice keeps catalogURI,
// CatalogIsPostgres, and MetaTarget agreeing on a single target.
func (c Config) EffectiveCatalogDSN() string {
	if c.ReadOnly && c.CatalogReadDSN != "" {
		return c.CatalogReadDSN
	}
	return c.CatalogDSN
}

// CatalogIsPostgres reports whether the DuckLake catalog DSN names a Postgres
// database (vs a local catalog file). The DSN is the RAW connection string
// (no "postgres:" prefix) — same convention as din's LAKE_CATALOG_DSN, so an
// operator sets one DSN format for both services attaching the catalog.
func (c Config) CatalogIsPostgres() bool {
	return IsPostgresDSN(c.EffectiveCatalogDSN())
}

// IsPostgresDSN reports whether dsn is a Postgres connection string (URL or
// libpq keyword form) rather than a catalog file path.
func IsPostgresDSN(dsn string) bool {
	return strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") ||
		strings.Contains(dsn, "host=") || strings.Contains(dsn, "dbname=")
}

// pgCatalogConnectTimeout bounds the libpq connect on the catalog/meta ATTACH (seconds).
const pgCatalogConnectTimeout = 10

// catalogConnOptions are the libpq options withCatalogConnectTimeout adds to a
// Postgres catalog DSN when the DSN doesn't already set them, in this order.
//
//   - connect_timeout: a boot against an unreachable catalog fails in seconds
//     (pod restarts + retries) instead of blocking on the OS TCP timeout.
//   - keepalives*: TCP keepalives detect a dead peer or a dropped network
//     path on an idle connection (catalog host gone, failover to a new
//     address, a NAT or conntrack entry dropped) and turn it into an error in
//     about a minute (30s idle + 3 probes 10s apart) instead of the OS
//     default of hours. They do not help when the peer's TCP stack is alive
//     but Postgres doesn't answer (a paused or wedged PG still ACKs the
//     probes), nor while unacknowledged data is in flight (tcp_user_timeout
//     covers that). The postgres extension passes them through to libpq, in
//     URL and keyword form alike.
var catalogConnOptions = []struct{ key, value string }{
	{"connect_timeout", strconv.Itoa(pgCatalogConnectTimeout)},
	{"keepalives", "1"},
	{"keepalives_idle", "30"},
	{"keepalives_interval", "10"},
	{"keepalives_count", "3"},
}

// dsnHasOption reports whether a URL query or keyword DSN already sets key.
// The key must start the DSN or follow a separator, so "keepalives" doesn't
// match inside "keepalives_idle=".
func dsnHasOption(dsn, key string) bool {
	for i := 0; ; {
		j := strings.Index(dsn[i:], key)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(key)
		before := start == 0 || strings.ContainsRune(" \t\n?&", rune(dsn[start-1]))
		after := strings.TrimLeft(dsn[end:], " \t")
		if before && strings.HasPrefix(after, "=") {
			return true
		}
		i = end
	}
}

// withCatalogConnectTimeout adds catalogConnOptions (connect_timeout and TCP
// keepalives) to a Postgres catalog DSN, keeping any of them the DSN already
// sets. No-op for a file catalog. din's lake.withCatalogConnectTimeout adds
// only connect_timeout; the extra options don't change which database either
// attaches. Uses IsPostgresDSN (not CatalogIsPostgres) to stay a pure DSN→DSN transform.
func withCatalogConnectTimeout(dsn string) string {
	if !IsPostgresDSN(dsn) {
		return dsn
	}
	isURL := strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
	var b strings.Builder
	b.WriteString(dsn)
	hasQuery := strings.ContainsRune(dsn, '?')
	for _, o := range catalogConnOptions {
		if dsnHasOption(dsn, o.key) {
			continue
		}
		switch {
		case !isURL:
			b.WriteByte(' ')
		case hasQuery:
			b.WriteByte('&')
		default:
			b.WriteByte('?')
			hasQuery = true
		}
		b.WriteString(o.key + "=" + o.value)
	}
	return b.String()
}

// catalogURI maps the DSN onto a ducklake ATTACH URI, matching din.catalogURI.
func (c Config) catalogURI() string {
	if c.CatalogIsPostgres() {
		return "ducklake:postgres:" + withCatalogConnectTimeout(c.EffectiveCatalogDSN())
	}
	return "ducklake:" + c.EffectiveCatalogDSN()
}

// MetaTarget is the ATTACH target for the side database holding consumer
// progress (din's meta.din_consumer_progress): the catalog Postgres DSN
// itself, or a DuckDB file beside a local catalog. Mirrors din lake.metaTarget
// exactly so both attach the same database.
func (c Config) MetaTarget() string {
	if c.CatalogIsPostgres() {
		return withCatalogConnectTimeout(c.EffectiveCatalogDSN())
	}
	return c.EffectiveCatalogDSN() + ".progress.db"
}

// MetaAttachOpts is the ATTACH options clause for the meta database. A
// read-only reader attaches meta read-only too: it never writes consumer
// progress (only the materializer does), and a read-only attach is what lets
// the reader role sit on a Postgres read replica.
func (c Config) MetaAttachOpts() string {
	if c.CatalogIsPostgres() {
		if c.ReadOnly {
			return " (TYPE postgres, READ_ONLY)"
		}
		return " (TYPE postgres)"
	}
	if c.ReadOnly {
		return " (READ_ONLY)"
	}
	return ""
}

// withDefaults returns a copy of the config with zero values replaced by defaults.
func (c Config) withDefaults() Config {
	if c.MaxConns <= 0 {
		c.MaxConns = DefaultMaxConns
	}
	if c.ConnMaxLifetime == 0 {
		c.ConnMaxLifetime = DefaultConnMaxLifetime
	}
	if c.ConnMaxIdleTime == 0 {
		c.ConnMaxIdleTime = DefaultConnMaxIdleTime
	}
	return c
}
