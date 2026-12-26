package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
)

// PostgresStore implements Store using PostgreSQL.
type PostgresStore struct {
	pool *pgxpool.Pool
	opts Options
	log  zerolog.Logger
	// cached is the last state folded. See folded for when it still holds.
	cached atomic.Pointer[folded]
	// idleTimeout is the constant, but in this package's tests.
	idleTimeout time.Duration
	// lastAcquire is pool.Stat().AcquireCount() at the previous Busy probe.
	lastAcquire atomic.Int64
}

// NewPostgresStore creates a new PostgreSQL-backed store. It fails when the
// database holds records of the format before receipts, and when the registry
// entries it holds don't fit opts.
func NewPostgresStore(ctx context.Context, connStr string, opts Options, log zerolog.Logger) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("pgxpool new: %w", err)
	}

	s := &PostgresStore{
		pool: pool,
		opts: opts,
		log:  log.With().Str("component", "postgres_store").Logger(),

		idleTimeout: idleTimeout,
	}
	if err := s.open(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *PostgresStore) open(ctx context.Context) error {
	if err := s.pool.Ping(ctx); err != nil {
		return fmt.Errorf("pgxpool ping: %w", err)
	}
	if err := s.ensureSchema(ctx); err != nil {
		return fmt.Errorf("ensure schema: %w", err)
	}
	if _, err := s.Registry(ctx); err != nil {
		return fmt.Errorf("read the registry entries: %w", err)
	}
	return nil
}

// schema is the tables of an empty database. registry_entries takes its seqs
// from the sequence of operations, so the two make one order.
//
// operation is the JSON of the operation, byte for byte as op_bytes counts it. It
// is no JSONB, which refuses the NUL character that a signed string may hold.
//
// receipt_key_n is the number of the entry that authorized the key of the row's
// receipt. It answers up to which seq a key has signed.
const schema = `
	CREATE TABLE IF NOT EXISTS operations (
		seq           BIGSERIAL PRIMARY KEY,
		did           TEXT NOT NULL,
		cid           TEXT NOT NULL,
		operation     TEXT NOT NULL,
		created_at    TIMESTAMPTZ NOT NULL,
		op_bytes      INT NOT NULL,
		pq_sunset     TEXT,
		receipt       TEXT NOT NULL,
		receipt_key_n BIGINT NOT NULL,
		UNIQUE(did, cid)
	);
	CREATE INDEX IF NOT EXISTS idx_operations_did ON operations(did);
	CREATE INDEX IF NOT EXISTS idx_operations_seq ON operations(seq);
	CREATE INDEX IF NOT EXISTS idx_operations_receipt_key ON operations(receipt_key_n, seq);
	CREATE TABLE IF NOT EXISTS registry_entries (
		seq           BIGINT PRIMARY KEY,
		n             BIGINT UNIQUE NOT NULL,
		entry         TEXT NOT NULL,
		created_at    TIMESTAMPTZ NOT NULL,
		receipt       TEXT NOT NULL,
		receipt_key_n BIGINT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS registry_freeze (
		id     BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
		at     TIMESTAMPTZ NOT NULL,
		reason TEXT NOT NULL
	);
`

// upgradeEmpty gives a table from before receipts the columns of schema. It
// works on an empty one only: no row has a value for them, nor could be given
// one, as nobody but the registry of the time could have signed its receipt.
const upgradeEmpty = `
	ALTER TABLE operations
		ADD COLUMN IF NOT EXISTS op_bytes INT NOT NULL,
		ADD COLUMN IF NOT EXISTS pq_sunset TEXT,
		ADD COLUMN IF NOT EXISTS receipt TEXT NOT NULL,
		ADD COLUMN IF NOT EXISTS receipt_key_n BIGINT NOT NULL,
		ALTER COLUMN created_at DROP DEFAULT,
		ALTER COLUMN operation TYPE TEXT USING operation::text;
`

// errOldStore is what the operator of a database from before receipts reads.
var errOldStore = errors.New("the operations table holds records of the format before receipts and registry entries. " +
	"None of them is valid in this format, and none was changed. Reset the registry: give it an empty database and start " +
	"its log with registry entry 1. A mirror's database is emptied too, and it replays the new log")

// ensureSchema makes the tables, all or none of them. The lock is for processes
// that start at once on an empty database.
func (s *PostgresStore) ensureSchema(ctx context.Context) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lock(ctx, tx, "did-directory:schema"); err != nil {
		return err
	}
	// An ALTER TABLE waits for every reader, even if it has nothing to add. So
	// it is only for the table that needs it.
	var old bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('operations') IS NOT NULL AND NOT EXISTS (
			SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('operations') AND attname = 'receipt' AND NOT attisdropped)`,
	).Scan(&old); err != nil {
		return fmt.Errorf("look for an old table: %w", err)
	}
	if old {
		var pg *pgconn.PgError
		_, err := tx.Exec(ctx, upgradeEmpty)
		if errors.As(err, &pg) && pg.Code == "23502" { // not_null_violation: there are rows
			return errOldStore
		}
		if err != nil {
			return fmt.Errorf("upgrade the empty operations table: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, schema); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// seqOrderLock is the advisory lock every write takes, from before it reads
// the end of the log until its commit. The time, the entries in force and the
// next seq that a record is judged and signed with are then still the right ones
// when it becomes visible. A sequence alone hands out numbers at insert, not at
// commit, so two appends running at once could commit seq 11 before seq 10; a
// reader paging /export by seq would then move its cursor past 10 for good.
//
// It is taken after the per-DID lock, never before, so the two cannot deadlock.
const seqOrderLock = "did-directory:seq-order"

func lock(ctx context.Context, tx pgx.Tx, name string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, name); err != nil {
		return fmt.Errorf("lock %s: %w", name, err)
	}
	return nil
}

// idleTimeout is how long the database waits, within a write, for this process's
// next statement before it ends the session and rolls the write back. A write
// holds the lock that every other writer and SetFreeze wait for. If its process
// stops, or is cut off from the network, the database would otherwise keep the
// lock until it finds the connection dead, which can take hours. A write that
// goes well is never idle for more than a few milliseconds. Waiting for a lock is
// not being idle.
const idleTimeout = 5 * time.Second

// begin starts a transaction that takes locks: any write, and the making of the
// tables.
//
// READ COMMITTED is asked for by name, whatever the database's default is: each
// statement then sees all that was committed before it. In a stricter mode every
// statement would see the database as it was before the transaction waited for its
// locks, and would miss the record it waited for.
//
// The timeout is set before the first lock and for this transaction alone, since
// behind a pooler the session goes to somebody else after it.
func (s *PostgresStore) begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`SET LOCAL idle_in_transaction_session_timeout = %d`, s.idleTimeout.Milliseconds())); err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("limit the idle time: %w", err)
	}
	return tx, nil
}

// lockLog takes the locks for a write to a DID's log, and checks that the log's
// head is still expectedHead.
func (s *PostgresStore) lockLog(ctx context.Context, tx pgx.Tx, didStr, expectedHead string) error {
	// Serialize writers for this DID. The conflict is between two rows that do
	// not exist yet, so no row lock can catch it, and no UNIQUE(did,cid) either,
	// since the rival operations carry different CIDs.
	if err := lock(ctx, tx, didStr); err != nil {
		return err
	}
	head, err := headCID(ctx, tx, didStr)
	if err != nil {
		return err
	}
	if head != expectedHead {
		return ErrHeadChanged
	}
	return lock(ctx, tx, seqOrderLock)
}

// headCID is the CID of a DID's latest operation, "" if there is none.
func headCID(ctx context.Context, q querier, didStr string) (string, error) {
	var cid string
	err := q.QueryRow(ctx, `SELECT cid FROM operations WHERE did = $1 ORDER BY seq DESC LIMIT 1`, didStr).Scan(&cid)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("query head: %w", err)
	}
	return cid, nil
}

// moment reads the end of the log. The caller holds the seq-order lock.
func (s *PostgresStore) moment(ctx context.Context, tx pgx.Tx) (*moment, error) {
	var (
		m       moment
		last    *time.Time
		receipt string
	)
	err := tx.QueryRow(ctx, `
		SELECT clock_timestamp(),
			COALESCE(GREATEST((SELECT MAX(seq) FROM operations), (SELECT MAX(seq) FROM registry_entries)), 0),
			GREATEST((SELECT created_at FROM operations ORDER BY seq DESC LIMIT 1),
				(SELECT created_at FROM registry_entries ORDER BY seq DESC LIMIT 1)),
			COALESCE((SELECT receipt FROM registry_entries ORDER BY n DESC LIMIT 1), ''),
			EXISTS (SELECT 1 FROM registry_freeze)`,
	).Scan(&m.clock, &m.head, &last, &receipt, &m.frozen)
	m.pod = s.opts.now()
	if err != nil {
		return nil, fmt.Errorf("read the end of the log: %w", err)
	}
	if last != nil {
		m.last = *last
	}
	if m.folded, err = s.foldedAt(ctx, tx, receipt); err != nil {
		return nil, err
	}
	return &m, nil
}

// foldedAt returns the state after the entry whose receipt is given, the last
// one that q sees. It reads and folds the entries only if that is a new one.
func (s *PostgresStore) foldedAt(ctx context.Context, q querier, receipt string) (*folded, error) {
	if f := s.cached.Load(); f != nil && f.receipt == receipt {
		return f, nil
	}
	entries, err := readEntries(ctx, q)
	if err != nil {
		return nil, err
	}
	f, err := s.opts.fold(ctx, pgRecords{q}, nil, entries)
	if err != nil {
		return nil, err
	}
	s.cached.Store(f)
	return f, nil
}

// nextSeq takes the next seq from the sequence, for a caller that holds the
// seq-order lock. head is the highest seq in use. The sequence is behind it
// after a record that came with its own seq: a replicated one, on a mirror that
// was promoted, or an entry applied after a restore. It can be behind in a copied
// database too. It is then moved on first, since a record in a gap below the end
// would be one that every reader has passed.
func nextSeq(ctx context.Context, tx pgx.Tx, head int64) (int64, error) {
	var seq int64
	const next = `SELECT nextval(pg_get_serial_sequence('operations', 'seq'))`
	if err := tx.QueryRow(ctx, next).Scan(&seq); err != nil {
		return 0, fmt.Errorf("take the next seq: %w", err)
	}
	if seq > head {
		return seq, nil
	}
	if _, err := tx.Exec(ctx, `SELECT setval(pg_get_serial_sequence('operations', 'seq'), $1)`, head); err != nil {
		return 0, fmt.Errorf("move the sequence to %d: %w", head, err)
	}
	if err := tx.QueryRow(ctx, next).Scan(&seq); err != nil {
		return 0, fmt.Errorf("take the next seq: %w", err)
	}
	return seq, nil
}

func insertOperation(ctx context.Context, tx pgx.Tx, r *OperationRecord, keyN int64) error {
	opJSON, err := json.Marshal(&r.Operation)
	if err != nil {
		return fmt.Errorf("marshal operation: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operations
			(seq, did, cid, operation, created_at, op_bytes, pq_sunset, receipt, receipt_key_n)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		r.Seq, r.DID, r.CID, string(opJSON), r.CreatedAt, len(opJSON), r.PQSunset, r.Receipt, keyN); err != nil {
		return fmt.Errorf("insert operation: %w", err)
	}
	return nil
}

func insertEntry(ctx context.Context, tx pgx.Tx, r *EntryRecord, keyN int64) error {
	entry, err := json.Marshal(&r.Entry)
	if err != nil {
		return fmt.Errorf("marshal entry: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO registry_entries (seq, n, entry, created_at, receipt, receipt_key_n)
			VALUES ($1, $2, $3, $4, $5, $6)`,
		r.Seq, r.Entry.Entry.N, string(entry), r.CreatedAt, r.Receipt, keyN); err != nil {
		return fmt.Errorf("insert entry: %w", err)
	}
	return nil
}

// AppendAfter's order is what makes its record one that every mirror takes.
// Each step relies on the locks taken first and on what the steps before read.
func (s *PostgresStore) AppendAfter(ctx context.Context, req AppendRequest) (*OperationRecord, error) {
	if s.opts.ReceiptKey == nil {
		return nil, errNoReceiptKey
	}
	if err := req.check(); err != nil {
		return nil, err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := s.lockLog(ctx, tx, req.DID, req.ExpectedHead); err != nil {
		return nil, err
	}
	m, err := s.moment(ctx, tx)
	if err != nil {
		return nil, err
	}
	// Under the seq-order lock no other DID's head can move either.
	controllerHead, err := s.controllerHead(ctx, tx, &req)
	if err != nil {
		return nil, err
	}
	at, err := m.admit(&req, controllerHead)
	if err != nil {
		return nil, err
	}
	seq, err := nextSeq(ctx, tx, m.head)
	if err != nil {
		return nil, err
	}
	rec, keyN, err := s.opts.seal(ctx, &req, m.state, seq, at)
	if err != nil {
		return nil, err
	}
	if err := insertOperation(ctx, tx, rec, keyN); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}
	s.reportAhead(m, seq, at)
	return rec, nil
}

func (s *PostgresStore) controllerHead(ctx context.Context, tx pgx.Tx, req *AppendRequest) (string, error) {
	if req.Controller == "" {
		return "", nil
	}
	return headCID(ctx, tx, req.Controller)
}

func (s *PostgresStore) ApplyEntry(ctx context.Context, e did.SignedEntry, afterRestore bool) (*EntryRecord, error) {
	if s.opts.ReceiptKey == nil {
		return nil, errNoReceiptKey
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lock(ctx, tx, seqOrderLock); err != nil {
		return nil, err
	}
	m, err := s.moment(ctx, tx)
	if err != nil {
		return nil, err
	}
	if h, ok := m.state.HashAt(e.Entry.N); ok && h == e.Entry.Hash() {
		return nil, ErrEntryHeld
	}
	at, err := m.stamp()
	if err != nil {
		return nil, err
	}
	free, err := nextSeq(ctx, tx, m.head)
	if err != nil {
		return nil, err
	}
	seq := entrySeq(&e.Entry, free, afterRestore)
	after, err := next(ctx, pgRecords{tx}, m.state, &e, seq, at)
	if err != nil {
		return nil, err
	}
	rec, keyN, err := s.opts.sealEntry(ctx, e, m.state, after, seq, at)
	if err != nil {
		return nil, err
	}
	if err := insertEntry(ctx, tx, rec, keyN); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}
	s.reportAhead(m, seq, at)
	return rec, nil
}

// reportAhead logs a stamp that is further ahead of the database's clock than
// two clocks may be apart. Both clocks were fast once, and the log keeps that
// time until they catch up with it. From five minutes on, mirrors wait. It is
// called after the commit, so what it reports is stored, and no lock is held.
func (s *PostgresStore) reportAhead(m *moment, seq int64, at time.Time) {
	if at.Sub(m.clock) <= maxClockGap {
		return
	}
	s.log.Error().Int64("seq", seq).Str("createdAt", did.FormatCreatedAt(at)).Str("clock", did.FormatCreatedAt(m.clock)).
		Msg("The log runs ahead of the database's clock: a record was stamped with a time that has not come yet")
}

// Replicate takes AppendAfter's locks in the same order, so two mirror replicas
// sharing one database cannot both land a record, whatever each was fed.
func (s *PostgresStore) Replicate(ctx context.Context, line did.OpLine, req AppendRequest, after, entryN int64) error {
	req.DID, req.CID, req.Op = line.DID, line.CID, &line.Operation
	if err := req.check(); err != nil {
		return err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := s.lockLog(ctx, tx, req.DID, req.ExpectedHead); err != nil {
		return err
	}
	m, err := s.moment(ctx, tx)
	if err != nil {
		return err
	}
	controllerHead, err := s.controllerHead(ctx, tx, &req)
	if err != nil {
		return err
	}
	rec, keyN, err := m.replicated(&line, &req, after, entryN, controllerHead)
	if err != nil {
		return err
	}
	if err := insertOperation(ctx, tx, rec, keyN); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (s *PostgresStore) ReplicateEntry(ctx context.Context, line did.EntryLine, after int64) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lock(ctx, tx, seqOrderLock); err != nil {
		return err
	}
	m, err := s.moment(ctx, tx)
	if err != nil {
		return err
	}
	rec, keyN, err := m.replicatedEntry(ctx, pgRecords{tx}, &line, after)
	if err != nil {
		return err
	}
	if err := insertEntry(ctx, tx, rec, keyN); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// querier is a pool or a transaction.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// pgRecords are the records q sees.
type pgRecords struct{ q querier }

func (r pgRecords) headBelow(ctx context.Context, seq int64) (int64, error) {
	return r.max(ctx, `SELECT COALESCE(GREATEST(
		(SELECT MAX(seq) FROM operations WHERE seq < $1),
		(SELECT MAX(seq) FROM registry_entries WHERE seq < $1)), 0)`, seq)
}

func (r pgRecords) signedBelow(ctx context.Context, seq, keyN int64) (int64, error) {
	return r.max(ctx, `SELECT COALESCE(GREATEST(
		(SELECT MAX(seq) FROM operations WHERE receipt_key_n = $2 AND seq < $1),
		(SELECT MAX(seq) FROM registry_entries WHERE receipt_key_n = $2 AND seq < $1)), 0)`, seq, keyN)
}

func (r pgRecords) max(ctx context.Context, sql string, args ...any) (int64, error) {
	var seq int64
	if err := r.q.QueryRow(ctx, sql, args...).Scan(&seq); err != nil {
		return 0, fmt.Errorf("query the records before an entry: %w", err)
	}
	return seq, nil
}

func (s *PostgresStore) SetFreeze(ctx context.Context, f *Freeze) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// A write under way read the flag after it took this lock.
	if err := lock(ctx, tx, seqOrderLock); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM registry_freeze`); err != nil {
		return fmt.Errorf("lift the freeze: %w", err)
	}
	if f != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO registry_freeze (at, reason) VALUES ($1, $2)`, f.At, f.Reason); err != nil {
			return fmt.Errorf("set the freeze: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (s *PostgresStore) Freeze(ctx context.Context) (*Freeze, error) { return readFreeze(ctx, s.pool) }

func readFreeze(ctx context.Context, q querier) (*Freeze, error) {
	var f Freeze
	err := q.QueryRow(ctx, `SELECT at, reason FROM registry_freeze`).Scan(&f.At, &f.Reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // no freeze is not an error (Store.Freeze)
	}
	if err != nil {
		return nil, fmt.Errorf("query the freeze: %w", err)
	}
	f.At = f.At.UTC()
	return &f, nil
}

func (s *PostgresStore) WriteReady(ctx context.Context) error {
	f, err := s.folded(ctx)
	if err != nil {
		return err
	}
	return s.opts.writeReady(f)
}

func (s *PostgresStore) Registry(ctx context.Context) (*did.RegistryState, error) {
	f, err := s.folded(ctx)
	if err != nil {
		return nil, err
	}
	return f.state, nil
}

// folded is the state now, outside a write.
func (s *PostgresStore) folded(ctx context.Context) (*folded, error) {
	var receipt string
	err := s.pool.QueryRow(ctx, `SELECT receipt FROM registry_entries ORDER BY n DESC LIMIT 1`).Scan(&receipt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("query the last registry entry: %w", err)
	}
	return s.foldedAt(ctx, s.pool, receipt)
}

func (s *PostgresStore) Entries(ctx context.Context) ([]EntryRecord, error) {
	return readEntries(ctx, s.pool)
}

func readEntries(ctx context.Context, q querier) ([]EntryRecord, error) {
	rows, err := q.Query(ctx, `SELECT seq, entry, created_at, receipt FROM registry_entries ORDER BY n`)
	if err != nil {
		return nil, fmt.Errorf("query registry entries: %w", err)
	}
	defer rows.Close()

	entries := []EntryRecord{}
	for rows.Next() {
		var (
			rec   EntryRecord
			entry string
		)
		if err := rows.Scan(&rec.Seq, &entry, &rec.CreatedAt, &rec.Receipt); err != nil {
			return nil, fmt.Errorf("scan entry: %w", err)
		}
		if err := rec.read(entry); err != nil {
			return nil, err
		}
		entries = append(entries, rec)
	}
	return entries, rows.Err()
}

// read sets what a row holds in another form than the record does.
func (r *EntryRecord) read(entry string) error {
	r.CreatedAt = r.CreatedAt.UTC()
	if err := json.Unmarshal([]byte(entry), &r.Entry); err != nil {
		return fmt.Errorf("unmarshal entry at seq %d: %w", r.Seq, err)
	}
	return nil
}

func (r *OperationRecord) read(operation []byte) error {
	// The process's zone must not leak into what is served: a mirror
	// serves the same instant, and it may run in another zone.
	r.CreatedAt = r.CreatedAt.UTC()
	if err := json.Unmarshal(operation, &r.Operation); err != nil {
		return fmt.Errorf("unmarshal operation: %w", err)
	}
	return nil
}

func (s *PostgresStore) HeadSeq(ctx context.Context) (int64, error) {
	var seq int64
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(GREATEST(
			(SELECT MAX(seq) FROM operations), (SELECT MAX(seq) FROM registry_entries)), 0)`).Scan(&seq); err != nil {
		return 0, fmt.Errorf("query head seq: %w", err)
	}
	return seq, nil
}

func (s *PostgresStore) Now(ctx context.Context) (time.Time, error) {
	var now time.Time
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, fmt.Errorf("query the clock: %w", err)
	}
	return now.UTC(), nil
}

// opColumns are what scanOperation reads.
const opColumns = `seq, did, cid, operation, created_at, pq_sunset, receipt`

func scanOperation(row pgx.Row) (*OperationRecord, error) {
	var (
		rec    OperationRecord
		opJSON []byte
	)
	if err := row.Scan(&rec.Seq, &rec.DID, &rec.CID, &opJSON, &rec.CreatedAt, &rec.PQSunset, &rec.Receipt); err != nil {
		return nil, fmt.Errorf("scan row: %w", err)
	}
	return &rec, rec.read(opJSON)
}

func (s *PostgresStore) GetLatest(ctx context.Context, didStr string) (*OperationRecord, error) {
	rec, err := scanOperation(s.pool.QueryRow(ctx,
		`SELECT `+opColumns+` FROM operations WHERE did = $1 ORDER BY seq DESC LIMIT 1`, didStr))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query latest: %w", err)
	}
	return rec, nil
}

func (s *PostgresStore) Head(ctx context.Context, didStr string) (*did.Operation, string, bool, error) {
	return headOf(s.GetLatest(ctx, didStr))
}

func (s *PostgresStore) GetLog(ctx context.Context, didStr string) ([]OperationRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+opColumns+` FROM operations WHERE did = $1 ORDER BY seq ASC`, didStr)
	if err != nil {
		return nil, fmt.Errorf("query log: %w", err)
	}
	defer rows.Close()

	records := []OperationRecord{}
	for rows.Next() {
		rec, err := scanOperation(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, *rec)
	}
	return records, rows.Err()
}

// LogSize runs on the did index; no operation is decoded.
func (s *PostgresStore) LogSize(ctx context.Context, didStr string) (int, int64, error) {
	var ops, bytes int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*), COALESCE(SUM(op_bytes), 0) FROM operations WHERE did = $1`, didStr).Scan(&ops, &bytes); err != nil {
		return 0, 0, fmt.Errorf("size the log: %w", err)
	}
	return int(ops), bytes, nil
}

func (s *PostgresStore) Exists(ctx context.Context, didStr string) (bool, error) {
	query := `SELECT EXISTS(SELECT 1 FROM operations WHERE did = $1)`
	var exists bool
	err := s.pool.QueryRow(ctx, query, didStr).Scan(&exists)
	return exists, err
}

// Export reads both tables in one statement, which sees one moment. Between two
// statements an operation and then an entry could be stored, and a reader who
// got the entry alone would pass the operation for good.
func (s *PostgresStore) Export(ctx context.Context, afterSeq int64, limit int) ([]did.Line, error) {
	rows, err := s.pool.Query(ctx, `
		(SELECT `+opColumns+`, NULL::text AS entry FROM operations WHERE seq > $1 ORDER BY seq LIMIT $2)
		UNION ALL
		(SELECT seq, NULL, NULL, NULL, created_at, NULL, receipt, entry FROM registry_entries WHERE seq > $1 ORDER BY seq LIMIT $2)
		ORDER BY seq LIMIT $2`, afterSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("query export: %w", err)
	}
	defer rows.Close()

	lines := []did.Line{}
	for rows.Next() {
		var (
			seq               int64
			didStr, cid       *string
			opJSON            []byte
			createdAt         time.Time
			receipt           string
			sunset, entryJSON *string
		)
		if err := rows.Scan(&seq, &didStr, &cid, &opJSON, &createdAt, &sunset, &receipt, &entryJSON); err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}
		if entryJSON != nil {
			rec := EntryRecord{Seq: seq, CreatedAt: createdAt, Receipt: receipt}
			if err := rec.read(*entryJSON); err != nil {
				return nil, err
			}
			line := rec.Line()
			lines = append(lines, did.Line{Entry: &line})
			continue
		}
		rec := OperationRecord{Seq: seq, DID: *didStr, CID: *cid, CreatedAt: createdAt, PQSunset: sunset, Receipt: receipt}
		if err := rec.read(opJSON); err != nil {
			return nil, err
		}
		line := rec.Line()
		lines = append(lines, did.Line{Op: &line})
	}
	return lines, rows.Err()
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
