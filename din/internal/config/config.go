// Package config loads din's runtime configuration from the environment.
// Variable names stay dis-compatible wherever the semantics carried over.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/internal/duckdbsize"
	"github.com/DIMO-Network/node-services/internal/ingest"
)

// Settings is the full runtime configuration.
type Settings struct {
	LogLevel string

	// HTTP servers.
	ConnectionAddr string // DIS_CONNECTION_ADDRESS
	// AttestationAddr is the attestation listener, which serves only
	// POST /v2/documents.
	AttestationAddr string // DIS_ATTESTATION_ADDRESS
	OpsAddr         string
	TLSCertFile     string
	TLSKeyFile      string
	TLSClientCAFile string
	MaxBodyBytes    int64
	// MaxInflightBodyBytes bounds request-body bytes in flight on the mTLS
	// connection listener (MAX_INFLIGHT_BODY_BYTES); <= 0 disables.
	MaxInflightBodyBytes int64
	// MaxInflightBodyBytesPerSource caps one relay's (certificate DID's) share
	// of that budget (MAX_INFLIGHT_BODY_BYTES_PER_SOURCE, default
	// MAX_BODY_BYTES: one full request); 0 turns the per-source cap off.
	MaxInflightBodyBytesPerSource int64
	// MaxInflightDocumentBodyBytes is the same bound for the public documents
	// listener (MAX_INFLIGHT_DOCUMENT_BODY_BYTES), separate so unauthenticated
	// callers cannot starve relay ingest; <= 0 disables.
	MaxInflightDocumentBodyBytes int64
	RateLimitRPS                 float64
	RateLimitBurst               int
	// RelayEventsPerSecond and RelayEventsBurst (RELAY_EVENTS_PER_SECOND,
	// default 500; RELAY_EVENTS_BURST, default 2000) bound each relay's
	// events on the connection port, per pod. The burst is at least
	// MAX_EVENTS_PER_REQUEST so one full batch can always pass.
	RelayEventsPerSecond float64
	RelayEventsBurst     int

	// Sources: relays whose certificate names their DID (did-directory
	// docs/2026-10-24-sources.md). Empty SourcesOrgHostURL turns them away.
	SourcesOrgHostURL   string // SOURCES_ORG_HOST_URL: asked whether a source may write
	SourcesDirectoryURL string // SOURCES_DIRECTORY_URL: resolves signing keys
	SourcesDauthURL     string // SOURCES_DAUTH_URL: where din signs in
	SourcesDID          string // SOURCES_DID: din's own DID, an issuer on the host
	SourcesKeyFile      string // SOURCES_KEY_FILE: PEM P-256 key for SourcesDID#signing
	// SourcesGrantTTL is how long a grant answer is reused per (source,
	// vehicle); it bounds how late a revocation takes effect.
	SourcesGrantTTL time.Duration // SOURCES_GRANT_TTL, default 1m
	// SourcesMaxEventAge is the oldest event time a relay may send; the
	// future bound is AllowableTimeSkew.
	SourcesMaxEventAge time.Duration // MAX_EVENT_AGE, default 8760h
	// SourcesMaxEvents is the most events one relay request may carry (413
	// past it).
	SourcesMaxEvents int // MAX_EVENTS_PER_REQUEST, default 1000
	// SourcesKeyTTL is how long a source's DID document (its signing keys)
	// is reused; it bounds how late a key revocation takes effect.
	SourcesKeyTTL time.Duration // SOURCES_KEY_TTL, default 1m
	// SourcesRelayDIDs, when not empty, are the only relays din takes events
	// from (SOURCES_RELAY_DIDS, comma-separated). Empty takes any relay with a
	// certificate from the client CA.
	SourcesRelayDIDs []string

	// Documents: POST /v2/documents on the attestation listener, where a
	// person writes documents about a did:dimo car they control, under an
	// access token from dauth's /exchange (DPoP-bound, aud din, holding
	// documents:write). Empty DocumentsJWKSURL leaves the route off.
	DocumentsIssuerURL string // DOCUMENTS_TOKEN_ISSUER_URL: dauth's EXCHANGE_ISSUER, e.g. https://dauth.dimo.zone/exchange
	DocumentsJWKSURL   string // DOCUMENTS_TOKEN_JWK_KEY_SET_URL: dauth's <public URL>/exchange/keys
	DocumentsAudience  string // DOCUMENTS_TOKEN_AUDIENCE: the aud tokens must carry, default din
	// DocumentsPublicURL is the origin clients address din's attestation
	// listener at, for the DPoP proof's htu behind a proxy. Empty uses the
	// request's Host and X-Forwarded-Proto.
	DocumentsPublicURL string // DOCUMENTS_PUBLIC_URL
	// DocumentsCORSOrigins are the browser origins that may call the route.
	DocumentsCORSOrigins []string // DOCUMENTS_CORS_ORIGINS, comma-separated

	// NATS.
	NATSMode     string // embedded | external
	NATSURL      string
	NATSStoreDir string
	NATSReplicas int
	// NATSStreamPartitions splits INGEST_RAW into N streams by subject
	// hash. Changing it re-routes subjects; drain the old streams first.
	NATSStreamPartitions int
	// NATSStreamMaxBytes caps each partition stream's on-disk size (bytes), a
	// hard backstop so a prolonged sink stall can't grow the WAL without bound
	// before MaxAge (48h) reclaims it. 0 (default) = unlimited.
	NATSStreamMaxBytes int64
	// NATSDuplicateWindow is the INGEST_RAW Nats-Msg-Id dedup horizon (default
	// 2m). It must EXCEED the slowest device's retry backoff after an
	// unobserved publish success — a retry landing outside the window dedups
	// nowhere: duplicate raw lake row AND duplicate decoded signal to
	// vehicle-triggers (scale review #16). Raise it together with any device
	// backoff-ladder change; the cost is JetStream's per-stream dedup state.
	NATSDuplicateWindow time.Duration // NATS_DUPLICATE_WINDOW
	// SignalsMaxBytes / EventsMaxBytes are the on-disk backstops for the decoded
	// DIMO_SIGNALS / DIMO_EVENTS streams. 0 (default) keeps the prod-sized caps
	// that match vehicle-triggers-api; lower them on small nodes whose JetStream
	// file store can't fit them (a MaxBytes above the store fails creation 10047).
	SignalsMaxBytes int64
	EventsMaxBytes  int64

	// Storage.
	BlobBucket string
	BlobPrefix string
	// BlobEncryptionKey is a base64-encoded 32-byte key. When set, externalized
	// blob payloads are AES-256-GCM sealed before upload so a leaked blob-bucket
	// credential yields ciphertext — the at-rest parity for blobs that DuckLake
	// ENCRYPTED gives the lake. Must match dq's key. Empty leaves blobs as-is
	// (only whatever bucket-default SSE applies).
	BlobEncryptionKey string // BLOB_ENCRYPTION_KEY
	DocumentSizeLimit int    // DOCUMENT_SIZE_THRESHOLD
	S3Region          string
	S3AccessKeyID     string
	S3SecretAccessKey string
	S3Endpoint        string
	// S3KMSKeyID is the customer-managed KMS key ARN for S3 SSE-KMS, applied to
	// both the blob-store PutObject and DuckLake's httpfs Parquet writes. Empty
	// leaves the bucket default (SSE-S3) in place — no per-object KMS key.
	S3KMSKeyID string // S3_KMS_KEY_ID

	// DuckLake. The catalog database is PostgreSQL in production
	// (multi-process writes) or a local file for dev/test; DataPath is
	// where Parquet lands and is immutable once the catalog exists.
	LakeCatalogDSN string // DUCKLAKE_CATALOG_DSN
	LakeDataPath   string // DUCKLAKE_DATA_PATH: s3://bucket/prefix/, gs://bucket/prefix/ or absolute path
	// LakeOverrideDataPath (DUCKLAKE_OVERRIDE_DATA_PATH=true) attaches with
	// DuckLake's OVERRIDE_DATA_PATH, for a catalog whose stored data path names
	// the same objects under another scheme: a GCS lake created as
	// s3://bucket/... (HMAC over the S3 XML API) and now read as gs://bucket/...
	// (Workload Identity). Files are stored relative to the data path, so the
	// override changes only how they are reached. Must match dq's setting.
	LakeOverrideDataPath     bool
	LakeTempDirectory        string // DUCKDB_TEMP_DIRECTORY: DuckDB spill volume (e.g. /tmp/duckdb)
	LakeMemoryLimit          string // DUCKDB_MEMORY_LIMIT, e.g. "1GB"
	LakeMaxTempDirectorySize string // DUCKDB_MAX_TEMP_DIRECTORY_SIZE, e.g. "18GiB": caps DuckDB spill
	LakeThreads              int    // DUCKDB_THREADS
	LakeTargetFileSize       string // LAKE_TARGET_FILE_SIZE, e.g. "512MB"
	LakeRowGroupSize         int    // LAKE_ROW_GROUP_SIZE: parquet rows per row group, raw_events only (default 16384)
	LakeParquetVersion       string // LAKE_PARQUET_VERSION: "1" or "2" (default 2)
	LakeCompression          string // LAKE_COMPRESSION: snappy (default) | zstd | lz4 | uncompressed
	LakeExtensionDir         string // DUCKDB_EXTENSION_DIR: pre-baked DuckDB extensions
	LakeVersion              string // DUCKLAKE_VERSION: catalog format version requested on ATTACH (default lake.DefaultDuckLakeVersion)
	// LakeEncryptionEnabled turns on DuckLake's ENCRYPTED mode: every data file
	// is written with Parquet AES-GCM encryption and its per-file key is kept in
	// the catalog, so a leaked DataPath bucket is useless ciphertext without
	// catalog access. The catalog is the trust root once this is on. Decided at
	// creation; treat as immutable for a given catalog.
	//
	// With it on, din also pins the catalog-global DuckLake option
	// hive_file_pattern=true at every boot. DuckDB 1.5.x needs it: otherwise it
	// writes encrypted inserts to flat paths but flushes inlined rows to hive
	// paths, and its compactor fails every maintenance cycle on the mixed
	// partitions ("Files have different hive partition path"). The cost: object
	// keys carry the partition values (raw_events' type and date, dq's
	// subject_bucket and date), as 1.5.x's flush and 2.0's merge already did.
	// File contents stay encrypted. See lake.Config.Encrypted.
	LakeEncryptionEnabled bool // LAKE_ENCRYPTION_ENABLED

	// Erasure on hard delete (internal/erase). Off unless EraseDirectoryURL is
	// set; there is no other switch. Runs in the maintenance process.
	EraseDirectoryURL string        // ERASE_DIRECTORY_URL: did-directory base URL (export feed + /control)
	EraseInterval     time.Duration // ERASE_POLL_INTERVAL, default 30s
	// EraseSettle is how long after the first lake pass the second runs. It
	// must outlast the sink's fetch-to-commit window: SINK_MAX_AGE_HARD plus
	// the flush timeout min(5m, SINK_MAX_AGE_HARD+2m), and at least
	// SINK_MAX_AGE_HARD + 3m. Default 10m (the floor at the 5m hard cap).
	EraseSettle time.Duration // ERASE_SETTLE

	// Lake maintenance (compaction, snapshot expiry, file cleanup).
	// Run exactly one maintenance process per catalog. SnapshotKeep
	// must exceed the slowest downstream consumer's lag: expiring a
	// snapshot a consumer has not read truncates its change feed.
	LakeMaintenanceEnabled bool          // LAKE_MAINTENANCE_ENABLED
	LakeMaintInterval      time.Duration // LAKE_MAINTENANCE_INTERVAL
	LakeSnapshotKeep       time.Duration // LAKE_SNAPSHOT_RETENTION
	// LakeConsumerStaleness is how long a downstream consumer may go
	// without reporting progress before expiry stops protecting its
	// cursor. Must exceed a healthy consumer's reporting gap, stay well
	// below LakeSnapshotKeep.
	LakeConsumerStaleness time.Duration // LAKE_CONSUMER_STALENESS
	// LakeOrphanRetention is the orphan-file deletion window — the
	// disaster-recovery budget after a catalog restore (B6): orphans younger
	// than this survive the sweep. Negative disables the sweep (post-restore
	// guard). Default 7 days (lake.MaintConfig).
	LakeOrphanRetention time.Duration // LAKE_ORPHAN_RETENTION
	// LakeSweepOlderFiles lets the sweep delete files older than the catalog, for the
	// catalog with this id. The log names it when the sweep holds back for such files.
	LakeSweepOlderFiles string // LAKE_SWEEP_OLDER_FILES
	// LakeCleanupGrace is how long a superseded data file (merged away,
	// rewritten, or without rows) survives before its bytes are deleted, and so
	// how far back the catalog's database can be restored. Must exceed the slowest reader transaction against the lake —
	// readers plan file lists against a pinned snapshot and then read object
	// storage for minutes; immediate deletion 404s them mid-transaction.
	// Negative restores immediate cleanup. Default LAKE_SNAPSHOT_RETENTION
	// (lake.MaintConfig).
	LakeCleanupGrace time.Duration // LAKE_CLEANUP_GRACE
	// LakeWriterConnections is how many pinned DuckDB connections each sink's
	// writer round-robins bundles across, so several bundles' S3 uploads overlap.
	// >1 raises per-partition write throughput; the DuckDB pool is sized for it.
	LakeWriterConnections int // LAKE_WRITER_CONNECTIONS
	// LakeMergeMaxFilesPerCall is an explicit ceiling on how many files one
	// compaction sub-call rewrites (ducklake_merge_adjacent_files'
	// max_compacted_files) — the memory-batching lever. Zero (the default) lets
	// the maintainer derive a memory-safe ceiling from DUCKDB_MEMORY_LIMIT and
	// the observed average file size, and ramp up to it from a small first
	// sub-call. Set a positive value only to pin the ceiling by hand. See
	// lake.MaintConfig.MergeMaxFilesPerCall and issue #11.
	LakeMergeMaxFilesPerCall int // LAKE_MERGE_MAX_FILES_PER_CALL
	// LakeRewriteDeleteThreshold is the deleted-row fraction at which
	// maintenance rewrites a data file live-rows-only
	// (ducklake_rewrite_data_files' delete_threshold), un-blocking
	// merge_adjacent_files on delete-churned tables. Zero takes the default
	// (0.5); negative disables the rewrite step. See
	// lake.MaintConfig.RewriteDeleteThreshold.
	LakeRewriteDeleteThreshold float64 // LAKE_REWRITE_DELETE_THRESHOLD

	// Sink (ingest batching). Zero takes the sink package default. Exposed to
	// tune flush size vs latency — e.g. raise SinkMaxAgeHard to cut tiny Parquet
	// files on low-traffic partitions, at the cost of higher latency-to-durable.
	SinkMaxRowsPerFlush  int           // SINK_MAX_ROWS_PER_FLUSH
	SinkMaxBytesPerFlush int           // SINK_MAX_BYTES_PER_FLUSH
	SinkMinFlushBytes    int           // SINK_MIN_FLUSH_BYTES
	SinkMaxAge           time.Duration // SINK_MAX_AGE
	SinkMaxAgeHard       time.Duration // SINK_MAX_AGE_HARD
	SinkWorkers          int           // SINK_WORKERS
	SinkDrainTimeout     time.Duration // SINK_DRAIN_TIMEOUT

	// Modules.
	DecodeStreamEnabled bool

	// Validation.
	FingerprintValidation bool
	AllowableTimeSkew     time.Duration
}

// Load reads Settings from the environment, applying defaults.
func Load() (Settings, error) {
	s := Settings{
		LogLevel:                 env("LOG_LEVEL", "info"),
		ConnectionAddr:           env("DIS_CONNECTION_ADDRESS", "0.0.0.0:9443"),
		AttestationAddr:          env("DIS_ATTESTATION_ADDRESS", "0.0.0.0:9442"),
		OpsAddr:                  env("OPS_ADDRESS", "0.0.0.0:8080"),
		TLSCertFile:              os.Getenv("TLS_CERT_FILE"),
		TLSKeyFile:               os.Getenv("TLS_KEY_FILE"),
		TLSClientCAFile:          os.Getenv("TLS_CA_CERT_FILE"),
		SourcesOrgHostURL:        os.Getenv("SOURCES_ORG_HOST_URL"),
		SourcesDirectoryURL:      os.Getenv("SOURCES_DIRECTORY_URL"),
		SourcesDauthURL:          os.Getenv("SOURCES_DAUTH_URL"),
		SourcesDID:               os.Getenv("SOURCES_DID"),
		SourcesKeyFile:           os.Getenv("SOURCES_KEY_FILE"),
		NATSMode:                 env("NATS_MODE", "external"),
		NATSURL:                  env("NATS_URL", "nats://localhost:4222"),
		NATSStoreDir:             env("NATS_STORE_DIR", "/data/nats"),
		BlobBucket:               os.Getenv("BLOB_BUCKET"),
		LakeSweepOlderFiles:      os.Getenv("LAKE_SWEEP_OLDER_FILES"),
		BlobPrefix:               env("BLOB_PREFIX", "cloudevent/blobs/"),
		BlobEncryptionKey:        os.Getenv("BLOB_ENCRYPTION_KEY"),
		LakeCatalogDSN:           os.Getenv("DUCKLAKE_CATALOG_DSN"),
		LakeDataPath:             os.Getenv("DUCKLAKE_DATA_PATH"),
		LakeOverrideDataPath:     os.Getenv("DUCKLAKE_OVERRIDE_DATA_PATH") == "true",
		LakeTempDirectory:        os.Getenv("DUCKDB_TEMP_DIRECTORY"),
		LakeMemoryLimit:          os.Getenv("DUCKDB_MEMORY_LIMIT"),
		LakeMaxTempDirectorySize: os.Getenv("DUCKDB_MAX_TEMP_DIRECTORY_SIZE"),
		LakeTargetFileSize:       env("LAKE_TARGET_FILE_SIZE", "512MB"),
		LakeParquetVersion:       env("LAKE_PARQUET_VERSION", "2"),
		LakeCompression:          env("LAKE_COMPRESSION", "snappy"),
		LakeExtensionDir:         os.Getenv("DUCKDB_EXTENSION_DIR"),
		LakeVersion:              os.Getenv("DUCKLAKE_VERSION"),
		S3Region:                 os.Getenv("S3_AWS_REGION"),
		S3AccessKeyID:            os.Getenv("S3_AWS_ACCESS_KEY_ID"),
		S3SecretAccessKey:        os.Getenv("S3_AWS_SECRET_ACCESS_KEY"),
		S3Endpoint:               os.Getenv("S3_ENDPOINT"),
		S3KMSKeyID:               os.Getenv("S3_KMS_KEY_ID"),
	}

	docLimit, err := envInt("DOCUMENT_SIZE_THRESHOLD", 1<<20)
	if err != nil {
		return s, err
	}
	s.DocumentSizeLimit = docLimit

	maxBody, err := envInt64("MAX_BODY_BYTES", 32<<20)
	if err != nil {
		return s, err
	}
	s.MaxBodyBytes = maxBody

	inflight, err := envInt64("MAX_INFLIGHT_BODY_BYTES", 128<<20)
	if err != nil {
		return s, err
	}
	s.MaxInflightBodyBytes = inflight

	perSource, err := envInt64("MAX_INFLIGHT_BODY_BYTES_PER_SOURCE", maxBody)
	if err != nil {
		return s, err
	}
	s.MaxInflightBodyBytesPerSource = perSource

	inflightDocs, err := envInt64("MAX_INFLIGHT_DOCUMENT_BODY_BYTES", 16<<20)
	if err != nil {
		return s, err
	}
	s.MaxInflightDocumentBodyBytes = inflightDocs

	rps, err := envUint("RATE_LIMIT_RPS", 0)
	if err != nil {
		return s, err
	}
	s.RateLimitRPS = float64(rps)
	burst, err := envInt("RATE_LIMIT_BURST", 100)
	if err != nil {
		return s, err
	}
	s.RateLimitBurst = burst

	replicas, err := envInt("NATS_REPLICAS", 1)
	if err != nil {
		return s, err
	}
	s.NATSReplicas = replicas

	parts, err := envInt("NATS_STREAM_PARTITIONS", 1)
	if err != nil {
		return s, err
	}
	if parts < 1 || parts > 256 {
		return s, fmt.Errorf("NATS_STREAM_PARTITIONS must be 1..256, got %d", parts)
	}
	s.NATSStreamPartitions = parts

	maxBytes, err := envInt64("NATS_STREAM_MAX_BYTES", 0)
	if err != nil {
		return s, err
	}
	s.NATSStreamMaxBytes = maxBytes

	if s.NATSDuplicateWindow, err = envDuration("NATS_DUPLICATE_WINDOW", 2*time.Minute); err != nil {
		return s, err
	}
	// The window must fit inside the stream it configures: nats-server
	// hard-rejects a stream whose Duplicates exceeds its MaxAge — 48h for
	// INGEST_RAW (stream.DefaultConfig) — at provisioning, which would
	// CrashLoop the pod instead of failing here with a nameable cause. Zero
	// or negative would ask for no dedup at all, silently defeating the
	// Nats-Msg-Id retry collapse the window exists for.
	if s.NATSDuplicateWindow <= 0 || s.NATSDuplicateWindow > 48*time.Hour {
		return s, fmt.Errorf("NATS_DUPLICATE_WINDOW must be >0 and at most 48h (the INGEST_RAW MaxAge — nats-server rejects a dedup window longer than the stream's retention), got %s", s.NATSDuplicateWindow)
	}

	signalsMax, err := envInt64("SIGNALS_MAX_BYTES", 0)
	if err != nil {
		return s, err
	}
	s.SignalsMaxBytes = signalsMax

	eventsMax, err := envInt64("EVENTS_MAX_BYTES", 0)
	if err != nil {
		return s, err
	}
	s.EventsMaxBytes = eventsMax

	s.DecodeStreamEnabled = envBool("DECODESTREAM_ENABLED", true)
	s.LakeMaintenanceEnabled = envBool("LAKE_MAINTENANCE_ENABLED", false)
	s.LakeEncryptionEnabled = envBool("LAKE_ENCRYPTION_ENABLED", false)
	s.FingerprintValidation = envBool("FINGERPRINT_VALIDATION", true)

	threads, err := envInt("DUCKDB_THREADS", 0)
	if err != nil {
		return s, err
	}
	s.LakeThreads = threads
	if err := duckdbsize.Validate("DUCKDB_MAX_TEMP_DIRECTORY_SIZE", s.LakeMaxTempDirectorySize); err != nil {
		return s, err
	}
	if s.LakeMaintInterval, err = envDuration("LAKE_MAINTENANCE_INTERVAL", 15*time.Minute); err != nil {
		return s, err
	}
	if s.LakeSnapshotKeep, err = envDuration("LAKE_SNAPSHOT_RETENTION", 72*time.Hour); err != nil {
		return s, err
	}
	if s.LakeConsumerStaleness, err = envDuration("LAKE_CONSUMER_STALENESS", time.Hour); err != nil {
		return s, err
	}
	if s.LakeOrphanRetention, err = envDuration("LAKE_ORPHAN_RETENTION", 7*24*time.Hour); err != nil {
		return s, err
	}
	if s.LakeCleanupGrace, err = envDuration("LAKE_CLEANUP_GRACE", 0); err != nil {
		return s, err
	}
	writerConns, err := envInt("LAKE_WRITER_CONNECTIONS", 2)
	if err != nil {
		return s, err
	}
	// 16384 rows per row group for raw_events instead of DuckDB's 122,880:
	// parquet is read at column-chunk granularity, so the default makes a
	// 50-row point read pull tens of MB of the `data` column. Scoped to
	// raw_events only — applied globally it slowed scan-heavy tables like dq's
	// signals ~4x (#17). Set to 0 to keep DuckDB's default.
	rowGroupSize, err := envInt("LAKE_ROW_GROUP_SIZE", 16384)
	if err != nil {
		return s, err
	}
	s.LakeRowGroupSize = rowGroupSize
	mergeMaxFiles, err := envInt("LAKE_MERGE_MAX_FILES_PER_CALL", 0)
	if err != nil {
		return s, err
	}
	s.LakeMergeMaxFilesPerCall = mergeMaxFiles
	if s.LakeRewriteDeleteThreshold, err = envFloat("LAKE_REWRITE_DELETE_THRESHOLD", 0); err != nil {
		return s, err
	}
	s.LakeWriterConnections = max(writerConns, 1) // keep the pool-size math consistent with the writer

	// Sink knobs default to 0 → the sink package applies its own defaults.
	if s.SinkMaxRowsPerFlush, err = envInt("SINK_MAX_ROWS_PER_FLUSH", 0); err != nil {
		return s, err
	}
	if s.SinkMaxBytesPerFlush, err = envInt("SINK_MAX_BYTES_PER_FLUSH", 0); err != nil {
		return s, err
	}
	if s.SinkMinFlushBytes, err = envInt("SINK_MIN_FLUSH_BYTES", 0); err != nil {
		return s, err
	}
	if s.SinkMaxAge, err = envDuration("SINK_MAX_AGE", 0); err != nil {
		return s, err
	}
	if s.SinkMaxAgeHard, err = envDuration("SINK_MAX_AGE_HARD", 0); err != nil {
		return s, err
	}
	if s.SinkWorkers, err = envInt("SINK_WORKERS", 0); err != nil {
		return s, err
	}
	if s.SinkDrainTimeout, err = envDuration("SINK_DRAIN_TIMEOUT", 0); err != nil {
		return s, err
	}

	if v := os.Getenv("SOURCES_RELAY_DIDS"); v != "" {
		for _, did := range strings.Split(v, ",") {
			if did = strings.TrimSpace(did); did == "" {
				continue
			}
			if rest, ok := strings.CutPrefix(did, "did:"); !ok || rest == "" {
				return s, fmt.Errorf("SOURCES_RELAY_DIDS entries must be DIDs (did:...), got %q", did)
			}
			s.SourcesRelayDIDs = append(s.SourcesRelayDIDs, did)
		}
		if len(s.SourcesRelayDIDs) == 0 {
			return s, fmt.Errorf("SOURCES_RELAY_DIDS is set but names no relay: %q (unset it to take any relay)", v)
		}
	}

	if s.SourcesGrantTTL, err = time.ParseDuration(env("SOURCES_GRANT_TTL", ingest.GrantMemory.String())); err != nil || s.SourcesGrantTTL <= 0 {
		return s, fmt.Errorf("SOURCES_GRANT_TTL must be a positive duration: %q", os.Getenv("SOURCES_GRANT_TTL"))
	}
	if s.SourcesKeyTTL, err = time.ParseDuration(env("SOURCES_KEY_TTL", "1m")); err != nil || s.SourcesKeyTTL <= 0 {
		return s, fmt.Errorf("SOURCES_KEY_TTL must be a positive duration: %q", os.Getenv("SOURCES_KEY_TTL"))
	}
	if s.SourcesMaxEventAge, err = time.ParseDuration(env("MAX_EVENT_AGE", "8760h")); err != nil || s.SourcesMaxEventAge <= 0 {
		return s, fmt.Errorf("MAX_EVENT_AGE must be a positive duration: %q", os.Getenv("MAX_EVENT_AGE"))
	}
	if s.SourcesMaxEvents, err = envInt("MAX_EVENTS_PER_REQUEST", 1000); err != nil {
		return s, err
	} else if s.SourcesMaxEvents < 1 {
		return s, errors.New("MAX_EVENTS_PER_REQUEST must be at least 1")
	}
	if s.RelayEventsPerSecond, err = envFloat("RELAY_EVENTS_PER_SECOND", ingest.RelayEventsPerSecond); err != nil {
		return s, err
	} else if !(s.RelayEventsPerSecond > 0) || math.IsInf(s.RelayEventsPerSecond, 0) {
		return s, fmt.Errorf("RELAY_EVENTS_PER_SECOND must be a positive number: %q", os.Getenv("RELAY_EVENTS_PER_SECOND"))
	}
	if s.RelayEventsBurst, err = envInt("RELAY_EVENTS_BURST", ingest.RelayEventsBurst); err != nil {
		return s, err
	} else if s.RelayEventsBurst < s.SourcesMaxEvents {
		return s, fmt.Errorf("RELAY_EVENTS_BURST (%d) must be at least MAX_EVENTS_PER_REQUEST (%d), or a full batch could never pass", s.RelayEventsBurst, s.SourcesMaxEvents)
	}
	if err := s.loadDocuments(); err != nil {
		return s, err
	}
	if err := s.loadErase(); err != nil {
		return s, err
	}
	skew := env("ALLOWABLE_TIME_SKEW", "5m")
	if s.AllowableTimeSkew, err = time.ParseDuration(skew); err != nil {
		return s, fmt.Errorf("parsing ALLOWABLE_TIME_SKEW: %w", err)
	}
	if s.AllowableTimeSkew < 0 {
		return s, fmt.Errorf("ALLOWABLE_TIME_SKEW must not be negative: %s", s.AllowableTimeSkew)
	}

	if s.LakeCatalogDSN == "" {
		return s, errors.New("DUCKLAKE_CATALOG_DSN is required (PostgreSQL DSN, or a local catalog file path for single-node)")
	}
	if s.LakeDataPath == "" {
		return s, errors.New("DUCKLAKE_DATA_PATH is required (s3://bucket/prefix/, gs://bucket/prefix/ or absolute local path)")
	}
	// Paths must be unambiguous: relative values would silently resolve
	// against the working directory.
	for name, v := range map[string]string{"DUCKLAKE_DATA_PATH": s.LakeDataPath, "BLOB_BUCKET": s.BlobBucket} {
		if strings.HasPrefix(v, ".") {
			return s, fmt.Errorf("%s must not be a relative path, got %q", name, v)
		}
	}
	if s.S3KMSKeyID != "" && !isKMSKeyARN(s.S3KMSKeyID) {
		// DuckLake's S3 secret KMS_KEY_ID wants a full ARN (the stricter of the two
		// consumers), so require that form. Catches a pasted bare key-id or a typo
		// here instead of as a runtime PutObject 400 / a CrashLooping write tier.
		return s, fmt.Errorf("S3_KMS_KEY_ID must be a KMS key ARN (arn:aws:kms:...), got %q", s.S3KMSKeyID)
	}
	if s.BlobEncryptionKey != "" {
		// Fail fast: a malformed key means blobs would silently fall back to
		// plaintext or crash on first write. Must be base64 of exactly 32 bytes
		// (AES-256), and must match dq's BLOB_ENCRYPTION_KEY.
		if key, err := base64.StdEncoding.DecodeString(s.BlobEncryptionKey); err != nil || len(key) != 32 {
			return s, fmt.Errorf("BLOB_ENCRYPTION_KEY must be base64 of exactly 32 bytes (AES-256)")
		}
	}
	if err := s.validateMaintenance(); err != nil {
		return s, err
	}
	return s, nil
}

// defaultDocumentsCORSOrigins are the dev login and a local login.
const defaultDocumentsCORSOrigins = "https://login.dev.dimo.org,http://localhost:3000"

// loadDocuments reads the /v2/documents settings. The route is off without a
// JWKS URL; with one, dauth's issuer is required too, and both must be
// absolute URLs.
func (s *Settings) loadDocuments() error {
	s.DocumentsIssuerURL = os.Getenv("DOCUMENTS_TOKEN_ISSUER_URL")
	s.DocumentsJWKSURL = os.Getenv("DOCUMENTS_TOKEN_JWK_KEY_SET_URL")
	s.DocumentsAudience = env("DOCUMENTS_TOKEN_AUDIENCE", "din")
	s.DocumentsPublicURL = os.Getenv("DOCUMENTS_PUBLIC_URL")
	s.DocumentsCORSOrigins = nil
	for _, o := range strings.Split(env("DOCUMENTS_CORS_ORIGINS", defaultDocumentsCORSOrigins), ",") {
		if o = strings.TrimSpace(o); o != "" {
			s.DocumentsCORSOrigins = append(s.DocumentsCORSOrigins, o)
		}
	}
	if s.DocumentsJWKSURL == "" && s.DocumentsIssuerURL == "" {
		return nil
	}
	if s.DocumentsJWKSURL == "" || s.DocumentsIssuerURL == "" {
		return errors.New("DOCUMENTS_TOKEN_ISSUER_URL and DOCUMENTS_TOKEN_JWK_KEY_SET_URL go together: dauth's /exchange issuer and its JWKS")
	}
	for name, v := range map[string]string{
		"DOCUMENTS_TOKEN_ISSUER_URL":      s.DocumentsIssuerURL,
		"DOCUMENTS_TOKEN_JWK_KEY_SET_URL": s.DocumentsJWKSURL,
	} {
		if !isAbsoluteURL(v) {
			return fmt.Errorf("%s must be an absolute URL, got %q", name, v)
		}
	}
	if v := s.DocumentsPublicURL; v != "" {
		u, err := url.Parse(v)
		if err != nil || !isAbsoluteURL(v) || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
			return fmt.Errorf("DOCUMENTS_PUBLIC_URL must be an origin such as https://din-attest.example, got %q", v)
		}
	}
	for _, o := range s.DocumentsCORSOrigins {
		if !isAbsoluteURL(o) {
			return fmt.Errorf("DOCUMENTS_CORS_ORIGINS must list origins such as https://login.dev.dimo.org, got %q", o)
		}
	}
	return nil
}

// defaultSinkMaxAgeHard mirrors sink.DefaultMaxAgeHard, used when
// SINK_MAX_AGE_HARD is unset.
const defaultSinkMaxAgeHard = 5 * time.Minute

// eraseSettleAckMargin is the AckWait margin above SINK_MAX_AGE_HARD (the
// floor before the flush timeout was counted); the floor never drops below it.
const eraseSettleAckMargin = 3 * time.Minute

// eraseSettleFloor is the shortest ERASE_SETTLE din accepts: the sink's worst
// case from fetch to commit, SINK_MAX_AGE_HARD plus its flush timeout
// (min(5m, SINK_MAX_AGE_HARD+2m), as cmd/din derives it), and never less than
// SINK_MAX_AGE_HARD + 3m. 10m at the 5m default. No settle is provably enough
// (a bundle can wait behind slow commits), so the eraser also rechecks the raw
// rows after the settle pass.
func eraseSettleFloor(hard time.Duration) time.Duration {
	if hard <= 0 {
		hard = defaultSinkMaxAgeHard
	}
	flush := min(5*time.Minute, hard+2*time.Minute)
	return hard + max(flush, eraseSettleAckMargin)
}

// loadErase reads the erasure settings. ERASE_DIRECTORY_URL empty leaves the
// eraser off and the other two unchecked. Needs SinkMaxAgeHard loaded first.
func (s *Settings) loadErase() error {
	dirURL := os.Getenv("ERASE_DIRECTORY_URL")
	var err error
	if s.EraseInterval, err = envDuration("ERASE_POLL_INTERVAL", 30*time.Second); err != nil {
		return err
	}
	if s.EraseSettle, err = envDuration("ERASE_SETTLE", 10*time.Minute); err != nil {
		return err
	}
	if dirURL == "" {
		return nil
	}
	if !isAbsoluteURL(dirURL) {
		return fmt.Errorf("ERASE_DIRECTORY_URL must be an absolute http(s) URL: %q", dirURL)
	}
	// The directory client appends "/<did>/control": a trailing slash would
	// give "//<did>/control", a 404 on every tombstone.
	s.EraseDirectoryURL = strings.TrimRight(dirURL, "/")
	if s.EraseInterval <= 0 {
		return fmt.Errorf("ERASE_POLL_INTERVAL must be positive: %s", s.EraseInterval)
	}
	if floor := eraseSettleFloor(s.SinkMaxAgeHard); s.EraseSettle < floor {
		return fmt.Errorf("ERASE_SETTLE (%s) must be at least SINK_MAX_AGE_HARD + the sink flush timeout min(5m, SINK_MAX_AGE_HARD+2m), and at least SINK_MAX_AGE_HARD + 3m (%s): rows the sink still holds would land after the second pass", s.EraseSettle, floor)
	}
	return nil
}

// isAbsoluteURL reports whether v is an http or https URL with a host.
func isAbsoluteURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// isKMSKeyARN reports whether v looks like a KMS key or alias ARN
// (arn:<partition>:kms:...). Deliberately loose on the tail so key and alias
// ARNs across aws / aws-us-gov / aws-cn partitions all pass.
func isKMSKeyARN(v string) bool {
	return strings.HasPrefix(v, "arn:") && strings.Contains(v, ":kms:")
}

// validateMaintenance checks maintenance-tuning invariants. ConsumerStaleness
// must stay below SnapshotKeep: if a consumer may go un-reported for longer than
// snapshots are kept, the expiry floor can never protect its cursor and ranges
// it has not read are reclaimed — silent data loss for that consumer (SR-15).
func (s Settings) validateMaintenance() error {
	if s.LakeConsumerStaleness >= s.LakeSnapshotKeep {
		return fmt.Errorf("LAKE_CONSUMER_STALENESS (%s) must be less than LAKE_SNAPSHOT_RETENTION (%s)",
			s.LakeConsumerStaleness, s.LakeSnapshotKeep)
	}
	return nil
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("parsing %s: %w", key, err)
	}
	return d, nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envInt parses a non-negative int straight into the int it configures, so
// an out-of-range value fails here instead of wrapping in a later conversion.
func envInt(key string, def int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("parsing %s: %w", key, err)
	}
	if n < 0 {
		return 0, fmt.Errorf("parsing %s: must not be negative, got %d", key, n)
	}
	return n, nil
}

// envInt64 is envInt for the int64 byte budgets.
func envInt64(key string, def int64) (int64, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parsing %s: %w", key, err)
	}
	if n < 0 {
		return 0, fmt.Errorf("parsing %s: must not be negative, got %d", key, n)
	}
	return n, nil
}

func envUint(key string, def uint64) (uint64, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parsing %s: %w", key, err)
	}
	return n, nil
}

func envFloat(key string, def float64) (float64, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("parsing %s: %w", key, err)
	}
	return f, nil
}

func envBool(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}
