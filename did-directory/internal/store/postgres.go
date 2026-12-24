package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
)

var errNotFound = errors.New("not found")

// IsNotFound checks if an error is a not-found error.
func IsNotFound(err error) bool {
	return errors.Is(err, errNotFound)
}

// PostgresStore implements Store using PostgreSQL.
type PostgresStore struct {
	pool *pgxpool.Pool
	log  zerolog.Logger
	// lastAcquire is pool.Stat().AcquireCount() at the previous Busy probe.
	lastAcquire atomic.Int64
}

// NewPostgresStore creates a new PostgreSQL-backed store.
func NewPostgresStore(ctx context.Context, connStr string, log zerolog.Logger) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("pgxpool new: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("pgxpool ping: %w", err)
	}

	s := &PostgresStore{
		pool: pool,
		log:  log.With().Str("component", "postgres_store").Logger(),
	}

	if err := s.ensureSchema(ctx); err != nil {
		return nil, fmt.Errorf("ensure schema: %w", err)
	}

	return s, nil
}

func (s *PostgresStore) ensureSchema(ctx context.Context) error {
	query := `
		CREATE TABLE IF NOT EXISTS operations (
			seq         BIGSERIAL PRIMARY KEY,
			did         TEXT NOT NULL,
			cid         TEXT NOT NULL,
			operation   JSONB NOT NULL,
			created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE(did, cid)
		);
		CREATE INDEX IF NOT EXISTS idx_operations_did ON operations(did);
		CREATE INDEX IF NOT EXISTS idx_operations_seq ON operations(seq);
	`
	_, err := s.pool.Exec(ctx, query)
	return err
}

// seqOrderLock is the advisory lock every append takes for its insert and
// commit. BIGSERIAL hands out numbers at insert, not at commit, so two
// appends running at once could commit seq 11 before seq 10; a reader paging
// /export by seq would then move its cursor past 10 for good. Holding one
// lock from nextval to commit makes commit order equal seq order. It is taken
// after the per-DID lock, never before, so the two cannot deadlock.
const seqOrderLock = "did-directory:seq-order"

func (s *PostgresStore) AppendAfter(ctx context.Context, didStr string, expectedHead string, cid string, op *did.Operation) (int64, error) {
	opJSON, err := json.Marshal(op)
	if err != nil {
		return 0, fmt.Errorf("marshal operation: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize writers for this DID. The conflict is between two rows that do
	// not exist yet, so no row lock — and no UNIQUE(did,cid), since the rival
	// operations carry different CIDs — can catch it.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, didStr); err != nil {
		return 0, fmt.Errorf("lock did: %w", err)
	}

	var head string
	err = tx.QueryRow(ctx, `SELECT cid FROM operations WHERE did = $1 ORDER BY seq DESC LIMIT 1`, didStr).Scan(&head)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("query head: %w", err)
	}
	if head != expectedHead {
		return 0, ErrHeadChanged
	}

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, seqOrderLock); err != nil {
		return 0, fmt.Errorf("lock seq order: %w", err)
	}

	var seq int64
	if err := tx.QueryRow(ctx, `INSERT INTO operations (did, cid, operation) VALUES ($1, $2, $3) RETURNING seq`, didStr, cid, opJSON).Scan(&seq); err != nil {
		return 0, fmt.Errorf("insert operation: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return seq, nil
}

func (s *PostgresStore) Replicate(ctx context.Context, rec OperationRecord, expectedHead string) error {
	opJSON, err := json.Marshal(rec.Operation)
	if err != nil {
		return fmt.Errorf("marshal operation: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The same locks, in the same order, as AppendAfter: two mirror replicas
	// sharing one database then cannot both land a record.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, rec.DID); err != nil {
		return fmt.Errorf("lock did: %w", err)
	}
	var head string
	err = tx.QueryRow(ctx, `SELECT cid FROM operations WHERE did = $1 ORDER BY seq DESC LIMIT 1`, rec.DID).Scan(&head)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("query head: %w", err)
	}
	if head != expectedHead {
		return ErrHeadChanged
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, seqOrderLock); err != nil {
		return fmt.Errorf("lock seq order: %w", err)
	}
	var headSeq int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(seq), 0) FROM operations`).Scan(&headSeq); err != nil {
		return fmt.Errorf("query head seq: %w", err)
	}
	if rec.Seq <= headSeq {
		return ErrSeqOrder
	}

	if _, err := tx.Exec(ctx, `INSERT INTO operations (seq, did, cid, operation, created_at) VALUES ($1, $2, $3, $4, $5)`,
		rec.Seq, rec.DID, rec.CID, opJSON, rec.CreatedAt); err != nil {
		return fmt.Errorf("insert operation: %w", err)
	}
	// An explicit seq leaves the BIGSERIAL sequence behind. Move it up, so a
	// mirror promoted to central registry numbers its next append above
	// every seq it replicated. rec.Seq is above every row, so this is safe
	// even where the sequence was further on.
	if _, err := tx.Exec(ctx, `SELECT setval(pg_get_serial_sequence('operations', 'seq'), $1)`, rec.Seq); err != nil {
		return fmt.Errorf("advance seq: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// HeadSeq reads the seq primary key's last entry.
func (s *PostgresStore) HeadSeq(ctx context.Context) (int64, error) {
	var seq int64
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(MAX(seq), 0) FROM operations`).Scan(&seq); err != nil {
		return 0, fmt.Errorf("query head seq: %w", err)
	}
	return seq, nil
}

func (s *PostgresStore) GetLatest(ctx context.Context, didStr string) (*OperationRecord, error) {
	query := `SELECT seq, did, cid, operation, created_at FROM operations WHERE did = $1 ORDER BY seq DESC LIMIT 1`

	var rec OperationRecord
	var opJSON []byte

	err := s.pool.QueryRow(ctx, query, didStr).Scan(&rec.Seq, &rec.DID, &rec.CID, &opJSON, &rec.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query latest: %w", err)
	}
	rec.CreatedAt = rec.CreatedAt.UTC()

	if err := json.Unmarshal(opJSON, &rec.Operation); err != nil {
		return nil, fmt.Errorf("unmarshal operation: %w", err)
	}

	return &rec, nil
}

func (s *PostgresStore) GetLog(ctx context.Context, didStr string) ([]OperationRecord, error) {
	query := `SELECT seq, did, cid, operation, created_at FROM operations WHERE did = $1 ORDER BY seq ASC`

	rows, err := s.pool.Query(ctx, query, didStr)
	if err != nil {
		return nil, fmt.Errorf("query log: %w", err)
	}
	defer rows.Close()

	var records []OperationRecord
	for rows.Next() {
		var rec OperationRecord
		var opJSON []byte
		if err := rows.Scan(&rec.Seq, &rec.DID, &rec.CID, &opJSON, &rec.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}
		// The process's zone must not leak into what is served: a mirror
		// serves the same instant, and it may run in another zone.
		rec.CreatedAt = rec.CreatedAt.UTC()
		if err := json.Unmarshal(opJSON, &rec.Operation); err != nil {
			return nil, fmt.Errorf("unmarshal operation: %w", err)
		}
		records = append(records, rec)
	}

	if records == nil {
		records = []OperationRecord{}
	}

	return records, rows.Err()
}

// Count runs on the did index; no operation is read or decoded.
func (s *PostgresStore) Count(ctx context.Context, didStr string) (int, error) {
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM operations WHERE did = $1`, didStr).Scan(&n); err != nil {
		return 0, fmt.Errorf("count operations: %w", err)
	}
	return int(n), nil
}

func (s *PostgresStore) Exists(ctx context.Context, didStr string) (bool, error) {
	query := `SELECT EXISTS(SELECT 1 FROM operations WHERE did = $1)`
	var exists bool
	err := s.pool.QueryRow(ctx, query, didStr).Scan(&exists)
	return exists, err
}

func (s *PostgresStore) Export(ctx context.Context, afterSeq int64, limit int) ([]OperationRecord, error) {
	query := `SELECT seq, did, cid, operation, created_at FROM operations WHERE seq > $1 ORDER BY seq ASC LIMIT $2`

	rows, err := s.pool.Query(ctx, query, afterSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("query export: %w", err)
	}
	defer rows.Close()

	var records []OperationRecord
	for rows.Next() {
		var rec OperationRecord
		var opJSON []byte
		if err := rows.Scan(&rec.Seq, &rec.DID, &rec.CID, &opJSON, &rec.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}
		// The process's zone must not leak into what is served: a mirror
		// serves the same instant, and it may run in another zone.
		rec.CreatedAt = rec.CreatedAt.UTC()
		if err := json.Unmarshal(opJSON, &rec.Operation); err != nil {
			return nil, fmt.Errorf("unmarshal operation: %w", err)
		}
		records = append(records, rec)
	}

	if records == nil {
		records = []OperationRecord{}
	}

	return records, rows.Err()
}

// Busy reports whether the pool is saturated and still working: every
// connection is acquired and AcquireCount has advanced since the previous
// probe, which proves connections are cycling and so the database answers. A
// saturated pool whose count is flat may be stuck on a dead database, so it
// is not busy and the caller must Ping.
// Busy has a side effect (it records the AcquireCount): only the readiness handler may call it.
func (s *PostgresStore) Busy() bool {
	st := s.pool.Stat()
	return s.busy(st.AcquiredConns(), st.MaxConns(), st.AcquireCount())
}

func (s *PostgresStore) busy(acquired, maxConns int32, acquireCount int64) bool {
	prev := s.lastAcquire.Swap(acquireCount)
	return acquired >= maxConns && acquireCount > prev
}

// Ping checks the database connection.
func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *PostgresStore) Close() error {
	s.pool.Close()
	return nil
}
