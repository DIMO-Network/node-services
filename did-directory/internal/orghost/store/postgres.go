package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
)

// PostgresStore implements Store using PostgreSQL.
type PostgresStore struct {
	pool *pgxpool.Pool
	log  zerolog.Logger
	// lastAcquire is pool.Stat().AcquireCount() at the previous Busy probe.
	lastAcquire atomic.Int64
	// stop ends the backfill, and filled is closed when it is over.
	stop   context.CancelFunc
	filled chan struct{}
}

// NewPostgresStore connects to connStr and ensures the schema exists.
func NewPostgresStore(ctx context.Context, connStr string, log zerolog.Logger) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("pgxpool new: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("pgxpool ping: %w", err)
	}
	s := &PostgresStore{pool: pool, log: log.With().Str("component", "orghost_postgres_store").Logger()}
	if err := s.ensureSchema(ctx); err != nil {
		return nil, fmt.Errorf("ensure schema: %w", err)
	}
	fillCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	s.stop, s.filled = stop, make(chan struct{})
	go func() {
		defer close(s.filled)
		if n, err := s.fillOpenings(fillCtx); err != nil && fillCtx.Err() == nil {
			s.log.Warn().Err(err).Int("done", n).Msg("working out the openings of earlier records; the lookups go on doing it")
		}
	}()
	return s, nil
}

// The schema follows plan §4. The commit's record is kept as the canonical JSON
// text that was signed, since a signature has to be checked against the bytes it
// was made over and jsonb does not promise to give those back; record_json is
// derived from it for the resolver's queries and indexes.
func (s *PostgresStore) ensureSchema(ctx context.Context) error {
	query := `
		CREATE TABLE IF NOT EXISTS orgs (
			did             TEXT PRIMARY KEY,
			signing_key_enc BYTEA,
			signing_key_ref TEXT,
			created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		-- The register daily cap counts the orgs created in the last day.
		CREATE INDEX IF NOT EXISTS orgs_created_at_idx ON orgs (created_at);
		-- Each change of the table only when it is due: the statements take the
		-- strongest lock also when there is nothing to do, and every write of a
		-- commit is in their way.
		DO $$
		BEGIN
			IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid = 'orgs'::regclass AND attname = 'signing_key_ref') THEN
				ALTER TABLE orgs ADD COLUMN signing_key_ref TEXT;
			END IF;
			-- How far each org's log is on the commit feed (spec 2026-12-02 §5).
			IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid = 'orgs'::regclass AND attname = 'published_seq') THEN
				ALTER TABLE orgs ADD COLUMN published_seq BIGINT NOT NULL DEFAULT 0;
			END IF;
			IF EXISTS (SELECT FROM pg_attribute WHERE attrelid = 'orgs'::regclass AND attname = 'signing_key_enc' AND attnotnull) THEN
				ALTER TABLE orgs ALTER COLUMN signing_key_enc DROP NOT NULL;
			END IF;
			-- Exactly one of the sealed key and the KMS key (R4-F11). Postgres has no
			-- ADD CONSTRAINT IF NOT EXISTS, so it is added once to a table that
			-- predates it; a start over rows that break it fails, naming it.
			IF NOT EXISTS (SELECT FROM pg_constraint
					WHERE conname = 'orgs_one_signing_key' AND conrelid = 'orgs'::regclass) THEN
				ALTER TABLE orgs ADD CONSTRAINT orgs_one_signing_key
					CHECK ((signing_key_enc IS NULL) <> (signing_key_ref IS NULL));
			END IF;
		END $$;
		CREATE TABLE IF NOT EXISTS commits (
			org          TEXT NOT NULL REFERENCES orgs(did),
			seq          BIGINT NOT NULL,
			cid          TEXT NOT NULL,
			prev         TEXT NOT NULL,
			rev          TEXT NOT NULL,
			op           TEXT NOT NULL,
			collection   TEXT NOT NULL,
			rkey         TEXT NOT NULL,
			record       TEXT,
			record_json  JSONB GENERATED ALWAYS AS (record::jsonb) STORED,
			committed_by TEXT NOT NULL,
			approved_by  TEXT[] NOT NULL,
			committed_at TIMESTAMPTZ NOT NULL,
			sig          TEXT NOT NULL,
			PRIMARY KEY (org, seq),
			UNIQUE (org, cid),
			UNIQUE (org, collection, rkey, rev)
		);
		CREATE TABLE IF NOT EXISTS heads (
			org           TEXT NOT NULL,
			collection    TEXT NOT NULL,
			rkey          TEXT NOT NULL,
			record_seq    BIGINT NOT NULL,
			tombstone_seq BIGINT,
			PRIMARY KEY (org, collection, rkey),
			FOREIGN KEY (org, record_seq) REFERENCES commits(org, seq),
			FOREIGN KEY (org, tombstone_seq) REFERENCES commits(org, seq)
		);
		CREATE TABLE IF NOT EXISTS parties (
			did      TEXT PRIMARY KEY,
			kind     TEXT NOT NULL,
			operator BOOLEAN NOT NULL,
			set_at   TIMESTAMPTZ NOT NULL
		);
		-- Accepted DPoP proofs, so a proof is accepted once by every replica on
		-- this database (R5-F6); expired rows are deleted by DeleteExpiredProofs.
		CREATE TABLE IF NOT EXISTS dpop_proofs (
			jkt        TEXT NOT NULL,
			jti        TEXT NOT NULL,
			subject    TEXT NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY (jkt, jti)
		);
		CREATE TABLE IF NOT EXISTS pending (
			org          TEXT NOT NULL REFERENCES orgs(did),
			id           TEXT NOT NULL,
			collection   TEXT NOT NULL,
			rkey         TEXT NOT NULL,
			record       TEXT NOT NULL,
			committed_by TEXT NOT NULL,
			reasons      TEXT[] NOT NULL,
			created_at   TIMESTAMPTZ NOT NULL,
			PRIMARY KEY (org, id)
		);
		-- Customer nodes' dauth issuers and the DIDs each may assert (issuer registry).
		CREATE TABLE IF NOT EXISTS issuer_registrations (
			node_id      TEXT PRIMARY KEY,
			dauth_issuer TEXT NOT NULL UNIQUE,
			jwks_url     TEXT NOT NULL,
			issuer_dids  TEXT[] NOT NULL,
			updated_by   TEXT NOT NULL,
			updated_at   TIMESTAMPTZ NOT NULL
		);
	`
	if err := s.step(ctx, query); err != nil {
		return err
	}
	var steps []string
	// Not IF NOT EXISTS: that takes the strongest lock also when there is nothing
	// to do, and every start would hold up whoever reads or writes.
	var opens bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_attribute WHERE attrelid = to_regclass('commits') AND attname = 'opens' AND NOT attisdropped)`).Scan(&opens); err != nil {
		return fmt.Errorf("query columns: %w", err)
	}
	if !opens {
		steps = append(steps, `ALTER TABLE commits ADD COLUMN IF NOT EXISTS opens TEXT`)
	}
	rows, err := s.pool.Query(ctx, `SELECT indexname, indexdef LIKE '%md5(%' FROM pg_indexes WHERE schemaname = current_schema()`)
	if err != nil {
		return fmt.Errorf("query indexes: %w", err)
	}
	hashed := map[string]bool{}
	var name string
	var md5 bool
	if _, err := pgx.ForEachRow(rows, []any{&name, &md5}, func() error { hashed[name] = md5; return nil }); err != nil {
		return fmt.Errorf("scan indexes: %w", err)
	}
	for _, ix := range indexes {
		h, ok := hashed[ix.name]
		switch {
		case !ok:
			steps = append(steps, `CREATE INDEX IF NOT EXISTS `+ix.name+` ON `+ix.on)
		case !h && ix.rehash:
			steps = append(steps, `DROP INDEX IF EXISTS `+ix.name+`; CREATE INDEX `+ix.name+` ON `+ix.on)
		}
	}
	for _, step := range steps {
		if err := s.step(ctx, step); err != nil {
			return err
		}
	}
	return nil
}

// step is one transaction of a start. Each takes its locks, does what is quick,
// and lets go: with two in one, a start and a writer could wait for each other.
func (s *PostgresStore) step(ctx context.Context, sql string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Two instances starting at once would race to create the same tables,
		// which Postgres reports as a duplicate type rather than tolerating.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('org_host_schema'))`); err != nil {
			return err
		}
		// Whoever comes after a waiting ALTER waits too. So rather than behind a
		// long transaction, this waits for the next start.
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '10s'`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, sql)
		return err
	})
}

// index is one the lookups need, over an expression of theirs.
type index struct {
	name, on string
	// rehash says that an index of this name over whole DIDs, from an earlier
	// version, is made again. It can't stay for old replicas' sake, as others do:
	// it is what a long DID can't be written into. An old replica reads without it
	// until it is replaced, which is slower. The name stays the same, so one that
	// starts again does not try to make its own.
	rehash bool
}

// The resolver's lookups (plan §3.3), as partial expression indexes over the
// derived jsonb. They index every version of a record; the join to heads is what
// picks the current one. Delegations and roles are ODRL policies: to is the
// assignee, covers is the one permission's target, basis and exclusive are profile
// terms.
//
// A btree row holds 2,704 bytes at most, and a post-quantum did:key is longer. So
// wherever a DID may be one, the index is of its hash, and the lookup compares the
// DID as well.
var indexes = []index{
	{name: "dpop_proofs_subject_idx", on: `dpop_proofs (md5(subject), expires_at)`, rehash: true},
	{name: "dpop_proofs_expires_idx", on: `dpop_proofs (expires_at)`},
	{name: "commits_membership_idx", on: `commits (org, (record_json->>'tag'), (record_json->>'vehicle')) WHERE collection = 'network.dimo.org.tagMembership'`},
	{name: "commits_membership_vehicle_idx", on: `commits (org, (record_json->>'vehicle')) WHERE collection = 'network.dimo.org.tagMembership'`},
	{name: "commits_custody_idx", on: `commits (md5(record_json->>'vehicle'), md5(record_json->>'holder')) WHERE collection = 'network.dimo.org.custody'`, rehash: true},
	{name: "commits_role_assignee_idx", on: `commits (org, md5(record_json->>'assignee')) WHERE collection = 'network.dimo.org.role'`, rehash: true},
	// The same, host-wide, for a caller asking what it holds. One hash of both, so
	// that no lookup of one org's roles can use it: it is as long as strangers make
	// it.
	{name: "commits_assignee_idx", on: `commits (md5(collection || ' ' || (record_json->>'assignee'))) WHERE collection IN ('network.dimo.org.role', 'network.dimo.delegation')`, rehash: true},
	// And for one asking what it holds over one vehicle (grantedVehicleSQL).
	{name: "commits_assignee_vehicle_hash_idx", on: `commits (md5(record_json->>'assignee'), md5(` + grantedVehicleSQL(`record_json`) + `)) WHERE collection = 'network.dimo.delegation'`},
	// What an authorization reads (GrantsUnder): the delegations at one link of a
	// chain, by the org that wrote them first, since an index without the org is read
	// through whatever strangers wrote. The second is for those with several bases,
	// of which the first index has one.
	{name: "commits_link_idx", on: `commits (org, md5(` + firstBasisSQL + `), md5(` + targetSQL + `)) WHERE collection = 'network.dimo.delegation'`},
	{name: "commits_links_idx", on: `commits (org, md5(` + targetSQL + `)) WHERE collection = 'network.dimo.delegation' AND record_json->'dimo:basis'->>1 IS NOT NULL`},
	// For replicas of the version before these, during an update and after a
	// rollback. Nothing here uses them: drop them in the release after.
	{name: "commits_membership_vehicle_hash_idx", on: `commits (md5(record_json->>'vehicle')) WHERE collection = 'network.dimo.org.tagMembership'`},
	{name: "commits_exclusive_target_idx", on: `commits ((record_json->'permission'->0->>'target')) WHERE collection = 'network.dimo.delegation' AND jsonb_typeof(record_json->'dimo:exclusive') = 'array'`},
	// commits.opens is the control commitment that a version of a vehicleControl
	// record opens, empty when it opens none, and NULL when nobody worked it out
	// yet: code from before the column wrote it, perhaps just now, during a rolling
	// update. Controllers works those out itself, so the second index is of what is
	// left, which strangers can't make large.
	{name: "commits_opens_idx", on: `commits (opens, rkey) WHERE collection = 'network.dimo.org.vehicleControl' AND opens IS NOT NULL`},
	{name: "commits_unopened_idx", on: `commits (rkey) WHERE collection = 'network.dimo.org.vehicleControl' AND opens IS NULL AND record IS NOT NULL`},
	{name: "commits_target_idx", on: `commits (org, (record_json->'permission'->0->>'target')) WHERE collection = 'network.dimo.delegation'`},
	{name: "commits_author_idx", on: `commits (org, md5(committed_by), committed_at)`, rehash: true},
	{name: "commits_dimo_basis_idx", on: `commits USING GIN ((record_json->'dimo:basis')) WHERE collection = 'network.dimo.delegation'`},
}

func (s *PostgresStore) CreateOrg(ctx context.Context, org Org) error {
	if err := org.checkKey(); err != nil {
		return err
	}
	if org.CreatedAt.IsZero() {
		org.CreatedAt = time.Now().UTC()
	}
	var keyEnc []byte // NULL, not an empty bytea, for a KMS org
	if len(org.KeyEnc) > 0 {
		keyEnc = org.KeyEnc
	}
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO orgs (did, signing_key_enc, signing_key_ref, created_at) VALUES ($1, $2, NULLIF($3, ''), $4) ON CONFLICT (did) DO NOTHING`,
		org.DID, keyEnc, org.KeyRef, org.CreatedAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23514" && pgErr.ConstraintName == "orgs_one_signing_key" {
		return ErrOrgKey
	}
	if err != nil {
		return fmt.Errorf("insert org: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrOrgExists
	}
	return nil
}

func (s *PostgresStore) CountOrgsSince(ctx context.Context, since time.Time) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM orgs WHERE created_at > $1`, since).Scan(&n); err != nil {
		return 0, fmt.Errorf("count orgs: %w", err)
	}
	return n, nil
}

func (s *PostgresStore) AnyKMSKeyRef(ctx context.Context) (string, error) {
	var ref string
	err := s.pool.QueryRow(ctx, `SELECT signing_key_ref FROM orgs WHERE signing_key_ref IS NOT NULL LIMIT 1`).Scan(&ref)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("query kms orgs: %w", err)
	}
	return ref, nil
}

func (s *PostgresStore) RecordProof(ctx context.Context, p Proof, now time.Time, perSubject int) error {
	if perSubject > 0 {
		// LIMIT bounds the count's cost at the cap, however many proofs the
		// subject has.
		var n int
		if err := s.pool.QueryRow(ctx,
			`SELECT count(*) FROM (SELECT 1 FROM dpop_proofs WHERE md5(subject) = md5($1::text) AND subject = $1 AND expires_at > $2 LIMIT $3) live`,
			p.Subject, now, perSubject).Scan(&n); err != nil {
			return fmt.Errorf("count dpop proofs: %w", err)
		}
		if n >= perSubject {
			return ErrProofLimit
		}
	}
	// An expired row with the same key and id may be taken over; a live one
	// is a replay.
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO dpop_proofs (jkt, jti, subject, expires_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (jkt, jti) DO UPDATE SET subject = EXCLUDED.subject, expires_at = EXCLUDED.expires_at
			WHERE dpop_proofs.expires_at <= $5`,
		p.JKT, p.JTI, p.Subject, p.Expires, now)
	if err != nil {
		return fmt.Errorf("record dpop proof: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrProofReplayed
	}
	return nil
}

func (s *PostgresStore) DeleteExpiredProofs(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM dpop_proofs WHERE expires_at <= $1`, now)
	if err != nil {
		return 0, fmt.Errorf("delete expired dpop proofs: %w", err)
	}
	return tag.RowsAffected(), nil
}

func (s *PostgresStore) HasLocalOrgs(ctx context.Context) (bool, error) {
	var has bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM orgs WHERE signing_key_enc IS NOT NULL)`).Scan(&has); err != nil {
		return false, fmt.Errorf("query local orgs: %w", err)
	}
	return has, nil
}

func (s *PostgresStore) GetOrg(ctx context.Context, did string) (*Org, error) {
	var org Org
	err := s.pool.QueryRow(ctx, `SELECT did, signing_key_enc, COALESCE(signing_key_ref, ''), created_at FROM orgs WHERE did = $1`, did).
		Scan(&org.DID, &org.KeyEnc, &org.KeyRef, &org.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query org: %w", err)
	}
	org.CreatedAt = org.CreatedAt.UTC()
	return &org, nil
}

func (s *PostgresStore) OrgDIDs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT did FROM orgs ORDER BY did`)
	if err != nil {
		return nil, fmt.Errorf("query orgs: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (s *PostgresStore) PublishedSeq(ctx context.Context, org string) (int64, error) {
	var seq int64
	err := s.pool.QueryRow(ctx, `SELECT published_seq FROM orgs WHERE did = $1`, org).Scan(&seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("query published seq: %w", err)
	}
	return seq, nil
}

func (s *PostgresStore) SetPublishedSeq(ctx context.Context, org string, seq int64) error {
	tag, err := s.pool.Exec(ctx, `UPDATE orgs SET published_seq = GREATEST(published_seq, $2) WHERE did = $1`, org, seq)
	if err != nil {
		return fmt.Errorf("set published seq: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) Head(ctx context.Context, org string) (Head, error) {
	return s.head(ctx, s.pool, org)
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *PostgresStore) head(ctx context.Context, q querier, org string) (Head, error) {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM orgs WHERE did = $1)`, org).Scan(&exists); err != nil {
		return Head{}, fmt.Errorf("query org: %w", err)
	}
	if !exists {
		return Head{}, ErrNotFound
	}
	var h Head
	err := q.QueryRow(ctx, `SELECT seq, cid, rev FROM commits WHERE org = $1 ORDER BY seq DESC LIMIT 1`, org).
		Scan(&h.Seq, &h.CID, &h.Rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return Head{}, nil
	}
	if err != nil {
		return Head{}, fmt.Errorf("query head: %w", err)
	}
	return h, nil
}

func (s *PostgresStore) AppendAfter(ctx context.Context, expectedHead Head, commits ...repo.Committed) error {
	if len(commits) == 0 {
		return nil
	}
	org := commits[0].DID
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize writers for this org. The conflict is between two rows that do
	// not exist yet, so no row lock can catch it; the primary key on (org, seq)
	// would, but only after both writers had signed rival commits.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, org); err != nil {
		return fmt.Errorf("lock org: %w", err)
	}
	head, err := s.head(ctx, tx, org)
	if err != nil {
		return err
	}
	if head != expectedHead {
		return ErrHeadChanged
	}
	if err := chained(expectedHead, commits); err != nil {
		return err
	}

	for _, c := range commits {
		var record *string
		if len(c.Record) > 0 {
			r := string(c.Record)
			record = &r
		}
		approved := c.ApprovedBy
		if approved == nil {
			approved = []string{}
		}
		var opens *string
		if record != nil && c.Collection == collectionVehicleControl {
			o := openedCommitment(c.DID, c.Record)
			opens = &o
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO commits (org, seq, cid, prev, rev, op, collection, rkey, record, committed_by, approved_by, committed_at, sig, opens)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
			c.DID, c.Seq, c.CID, c.Prev, c.Rev, c.Op, c.Collection, c.RKey, record, c.CommittedBy, approved, c.CommittedAt, c.Sig, opens,
		); err != nil {
			return fmt.Errorf("insert commit: %w", err)
		}

		var upsert string
		switch c.Op {
		case repo.OpTombstone:
			upsert = `UPDATE heads SET tombstone_seq = $4 WHERE org = $1 AND collection = $2 AND rkey = $3`
		default:
			upsert = `INSERT INTO heads (org, collection, rkey, record_seq, tombstone_seq) VALUES ($1, $2, $3, $4, NULL)
				ON CONFLICT (org, collection, rkey) DO UPDATE SET record_seq = EXCLUDED.record_seq, tombstone_seq = NULL`
		}
		tag, err := tx.Exec(ctx, upsert, c.DID, c.Collection, c.RKey, c.Seq)
		if err != nil {
			return fmt.Errorf("update head: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("update head: %s of %s/%s touched %d rows", c.Op, c.Collection, c.RKey, tag.RowsAffected())
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// opening is one version of a vehicleControl record: whose, and what it opens.
type opening struct {
	org   string
	seq   int64
	opens string
}

const unopened = `collection = 'network.dimo.org.vehicleControl' AND opens IS NULL AND record IS NOT NULL`

func scanOpening(row pgx.CollectableRow) (o opening, err error) {
	var record string
	err = row.Scan(&o.org, &o.seq, &record)
	o.opens = openedCommitment(o.org, []byte(record))
	return o, err
}

// storeOpenings stores what list opens, but for rows that somebody else is at.
func storeOpenings(ctx context.Context, tx pgx.Tx, list []opening) error {
	orgs, seqs, opens := make([]string, len(list)), make([]int64, len(list)), make([]string, len(list))
	for i, o := range list {
		orgs[i], seqs[i], opens[i] = o.org, o.seq, o.opens
	}
	if _, err := tx.Exec(ctx, `UPDATE commits c SET opens = o.opens FROM unnest($1::text[], $2::bigint[], $3::text[]) AS o (org, seq, opens),
		LATERAL (SELECT FROM commits l WHERE l.org = o.org AND l.seq = o.seq AND l.opens IS NULL FOR NO KEY UPDATE SKIP LOCKED) l
		WHERE c.org = o.org AND c.seq = o.seq`, orgs, seqs, opens); err != nil {
		return fmt.Errorf("store openings: %w", err)
	}
	return nil
}

// workOutOpenings returns the openings of vehicle that were stored without their
// commitment, and stores it. What it returns is right also when storing fails.
func (s *PostgresStore) workOutOpenings(ctx context.Context, vehicle string) ([]opening, error) {
	rows, err := s.pool.Query(ctx, `SELECT org, seq, record FROM commits WHERE `+unopened+` AND rkey = $1`, vehicle)
	if err != nil {
		return nil, fmt.Errorf("query openings: %w", err)
	}
	out, err := pgx.CollectRows(rows, scanOpening)
	if err != nil {
		return nil, fmt.Errorf("scan openings: %w", err)
	}
	if len(out) > 0 {
		if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return storeOpenings(ctx, tx, out) }); err != nil {
			s.log.Warn().Err(err).Str("vehicle", vehicle).Msg("openings read, but not stored")
		}
	}
	return out, nil
}

// fillBatch is how many openings fillOpenings does in one transaction.
const fillBatch = 500

// fillOpenings works out the openings that earlier versions stored without their
// commitment, a few at a time. Nobody waits for it: it takes no lock but on the
// rows of a batch, which nobody else writes, and a lookup that comes to one first
// works it out itself.
func (s *PostgresStore) fillOpenings(ctx context.Context) (done int, err error) {
	for {
		var list []opening
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT org, seq, record FROM commits WHERE `+unopened+` LIMIT $1 FOR NO KEY UPDATE SKIP LOCKED`, fillBatch)
			if err != nil {
				return fmt.Errorf("query openings: %w", err)
			}
			if list, err = pgx.CollectRows(rows, scanOpening); err != nil {
				return fmt.Errorf("scan openings: %w", err)
			}
			return storeOpenings(ctx, tx, list)
		})
		if err != nil || len(list) == 0 {
			return done, err
		}
		done += len(list)
		select {
		case <-ctx.Done():
			return done, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

const storedColumns = `
	r.org, r.seq, r.cid, r.rev, r.collection, r.rkey, r.record, r.committed_by, r.approved_by, r.committed_at,
	t.seq, t.cid, t.committed_by, t.committed_at`

// storedFrom is the current view of records. (org, seq) alone finds r, but a
// record's commits all carry its collection and rkey, and saying so lets a query
// that starts from an index on commits read each head by its primary key, instead
// of scanning every head in the collection.
const storedFrom = `
	FROM heads h
	JOIN commits r ON r.org = h.org AND r.seq = h.record_seq AND r.collection = h.collection AND r.rkey = h.rkey
	LEFT JOIN commits t ON t.org = h.org AND t.seq = h.tombstone_seq`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanStored(row rowScanner) (*Stored, error) {
	var (
		st        Stored
		org       string
		record    *string
		tSeq      *int64
		tCID, tBy *string
		tAt       *time.Time
	)
	if err := row.Scan(&org, &st.Seq, &st.CID, &st.Rev, &st.Collection, &st.RKey, &record, &st.CommittedBy, &st.ApprovedBy, &st.CommittedAt,
		&tSeq, &tCID, &tBy, &tAt); err != nil {
		return nil, err
	}
	st.URI = "at://" + org + "/" + st.Collection + "/" + st.RKey
	if record != nil {
		st.Record = []byte(*record)
	}
	if len(st.ApprovedBy) == 0 {
		st.ApprovedBy = nil
	}
	st.CommittedAt = st.CommittedAt.UTC()
	if tSeq != nil {
		st.Tombstone = &Tombstone{At: tAt.UTC(), By: *tBy, Seq: *tSeq, CID: *tCID}
	}
	return &st, nil
}

func (s *PostgresStore) Current(ctx context.Context, org, collection, rkey string) (*Stored, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+storedColumns+storedFrom+` WHERE h.org = $1 AND h.collection = $2 AND h.rkey = $3`,
		org, collection, rkey)
	st, err := scanStored(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query record: %w", err)
	}
	return st, nil
}

func (s *PostgresStore) List(ctx context.Context, org, collection, afterRKey string, limit int) ([]Stored, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 1 << 30
	}
	rows, err := s.pool.Query(ctx, `SELECT `+storedColumns+storedFrom+`
		WHERE h.org = $1 AND h.collection = $2 AND h.rkey > $3 AND h.tombstone_seq IS NULL
		ORDER BY h.rkey ASC LIMIT $4`, org, collection, afterRKey, limit)
	if err != nil {
		return nil, fmt.Errorf("query records: %w", err)
	}
	defer rows.Close()
	out := []Stored{}
	for rows.Next() {
		st, err := scanStored(rows)
		if err != nil {
			return nil, fmt.Errorf("scan record: %w", err)
		}
		out = append(out, *st)
	}
	return out, rows.Err()
}

// queryStored runs a query over the current view of records. where is applied
// to the head row h and the record commit r, with args numbered from $1.
func (s *PostgresStore) queryStored(ctx context.Context, where string, args ...any) ([]Stored, error) {
	return s.collect(ctx, `SELECT `+storedColumns+storedFrom+` WHERE `+where+` ORDER BY r.org, r.seq`, args...)
}

// collect runs a query of storedColumns.
func (s *PostgresStore) collect(ctx context.Context, query string, args ...any) ([]Stored, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query records: %w", err)
	}
	defer rows.Close()
	out := []Stored{}
	for rows.Next() {
		st, err := scanStored(rows)
		if err != nil {
			return nil, fmt.Errorf("scan record: %w", err)
		}
		out = append(out, *st)
	}
	return out, rows.Err()
}

// memberValues runs a query over the live memberships m that where selects and
// returns the distinct values of field in those whose interval contains at.
//
// The interval is compared here and not in SQL. Its times are whatever text a
// member of some org wrote, and one that Postgres can't cast would fail the
// whole statement, which for Exclusives is another party's /authorize.
func (s *PostgresStore) memberValues(ctx context.Context, field string, at time.Time, where string, args ...any) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT COALESCE(m.record_json->>'`+field+`', ''), COALESCE(m.record_json->>'joinedAt', ''), COALESCE(m.record_json->>'leftAt', '')
		FROM heads h JOIN commits m ON m.org = h.org AND m.seq = h.record_seq AND m.collection = h.collection AND m.rkey = h.rkey
		WHERE h.collection = 'network.dimo.org.tagMembership' AND h.tombstone_seq IS NULL AND `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("query memberships: %w", err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	out := []string{}
	for rows.Next() {
		var v, joined, left string
		if err := rows.Scan(&v, &joined, &left); err != nil {
			return nil, fmt.Errorf("scan membership: %w", err)
		}
		if !seen[v] && intervalContains(joined, left, at) {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out, rows.Err()
}

func (s *PostgresStore) Memberships(ctx context.Context, org, tag, vehicle string) ([]Stored, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	return s.queryStored(ctx, `h.org = $1 AND h.collection = 'network.dimo.org.tagMembership' AND h.tombstone_seq IS NULL
		AND r.record_json->>'tag' = $2 AND r.record_json->>'vehicle' = $3`, org, tag, vehicle)
}

func (s *PostgresStore) TagSize(ctx context.Context, org, tag string, at time.Time) (int, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return 0, err
	}
	vehicles, err := s.memberValues(ctx, "vehicle", at, `h.org = $1 AND m.record_json->>'tag' = $2`, org, tag)
	return len(vehicles), err
}

func (s *PostgresStore) Custody(ctx context.Context, org, vehicle, holder string) ([]Stored, error) {
	return s.queryStored(ctx, `h.org = $1 AND h.collection = 'network.dimo.org.custody' AND h.tombstone_seq IS NULL
		AND r.collection = 'network.dimo.org.custody' AND md5(r.record_json->>'vehicle') = md5($2::text) AND md5(r.record_json->>'holder') = md5($3::text)
		AND r.record_json->>'vehicle' = $2 AND r.record_json->>'holder' = $3`, org, vehicle, holder)
}

func (s *PostgresStore) Roles(ctx context.Context, org, member string) ([]Stored, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	return s.queryStored(ctx, `h.org = $1 AND h.collection = 'network.dimo.org.role'
		AND r.org = $1 AND r.collection = 'network.dimo.org.role' AND md5(r.record_json->>'assignee') = md5($2::text) AND r.record_json->>'assignee' = $2`, org, member)
}

func (s *PostgresStore) Assigned(ctx context.Context, collection, assignee string) ([]Stored, error) {
	return s.queryStored(ctx, `h.collection = $1 AND r.collection IN ('network.dimo.org.role', 'network.dimo.delegation')
		AND md5(r.collection || ' ' || (r.record_json->>'assignee')) = md5($1::text || ' ' || $2::text) AND r.record_json->>'assignee' = $2`, collection, assignee)
}

// grantedVehicleSQL is the SQL for the vehicle a delegation names, empty when it
// names none: its target is a tag, or inherited. record is the record_json
// column. commits_assignee_vehicle_hash_idx is over the hash of this exact
// expression.
func grantedVehicleSQL(record string) string {
	target := record + `->'permission'->0->>'target'`
	return `(CASE WHEN ` + target + ` LIKE 'did:%' THEN ` + target + ` ELSE '' END)`
}

// namesNoOtherVehicle holds for a delegation r that names vehicle $2, or none.
var namesNoOtherVehicle = `md5(` + grantedVehicleSQL(`r.record_json`) + `) IN (md5($2::text), md5('')) AND ` + grantedVehicleSQL(`r.record_json`) + ` IN ($2, '')`

func (s *PostgresStore) AssignedOver(ctx context.Context, assignee, vehicle string) ([]Stored, error) {
	return s.queryStored(ctx, `h.collection = 'network.dimo.delegation' 
		AND md5(r.record_json->>'assignee') = md5($1::text) AND r.record_json->>'assignee' = $1
		AND `+namesNoOtherVehicle, assignee, vehicle)
}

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

// The lookups below are written so that Postgres has one way to go about them,
// whatever its statistics say, which may be from before a stranger wrote a hundred
// thousand records. Each org is looked at by itself, through an index that starts
// with it; OFFSET 0, or a scalar subquery, keeps the planner from turning that
// around; and a condition that an index with less in it could serve is written so
// that it can't (|| '').

// gaveRoleSQL is whether the org that org names ever gave member a role.
func gaveRoleSQL(org, member string) string {
	return `COALESCE((SELECT true FROM commits a WHERE a.org = ` + org + ` AND a.collection = 'network.dimo.org.role'
		AND md5(a.record_json->>'assignee') = md5(` + member + `) AND a.record_json->>'assignee' = ` + member + ` LIMIT 1), false)`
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

// tagsOf returns the tags of each org that any version of a live membership puts
// vehicle in, limit at most.
func (s *PostgresStore) tagsOf(ctx context.Context, vehicle string, orgs []string, limit int) (map[string][]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT o.org, m.tag FROM (SELECT DISTINCT org FROM unnest($2::text[]) AS x (org)) o,
		LATERAL (SELECT c.record_json->>'tag' AS tag, c.rkey FROM commits c
			WHERE c.org = o.org AND c.collection = 'network.dimo.org.tagMembership' AND c.record_json->>'vehicle' = $1 OFFSET 0) m
		WHERE m.tag IS NOT NULL AND (SELECT h.tombstone_seq IS NULL FROM heads h WHERE h.org = o.org AND h.collection = 'network.dimo.org.tagMembership' AND h.rkey = m.rkey)
		LIMIT $3`, vehicle, orgs, limit)
	if err != nil {
		return nil, fmt.Errorf("query tags: %w", err)
	}
	out := map[string][]string{}
	var org, tag string
	if _, err := pgx.ForEachRow(rows, []any{&org, &tag}, func() error { out[org] = append(out[org], tag); return nil }); err != nil {
		return nil, fmt.Errorf("scan tags: %w", err)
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
	args := []any{lorgs, bases, targets, q.At, q.At.Add(-24 * time.Hour).UTC().Format("2006-01-02T15:04:05Z"), q.Limit}
	if q.Member != "" {
		want = `r.record_json->>'assignee' = $7 OR r.record_json->'dimo:redelegate'->>'mode' <> 'none' OR ` + gaveRoleSQL(`r.record_json->>'assignee'`, `$7::text`)
		args = append(args, q.Member)
	}
	// The end of a validity is compared as text, a day late, because its form is its
	// writer's and one that Postgres can't cast would fail everybody's question. A
	// day is more than any offset.
	return s.collect(ctx, `SELECT `+storedColumns+` FROM (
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
		ORDER BY r.org, r.seq LIMIT $6`, args...)
}

func (s *PostgresStore) AssignedBy(ctx context.Context, assignee, vehicle, org string) ([]Stored, error) {
	tags, err := s.tagsOf(ctx, vehicle, []string{org}, math.MaxInt32)
	if err != nil {
		return nil, err
	}
	return s.queryStored(ctx, `h.collection = 'network.dimo.delegation' AND r.collection = 'network.dimo.delegation' AND r.org = $1
		AND `+targetOfR+` = ANY ($2::text[]) AND r.record_json->>'assignee' = $3`, org, append(tags[org], vehicle, targetInherit), assignee)
}

// strings runs a query of one text column.
func (s *PostgresStore) strings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	out, err := pgx.AppendRows([]string{}, rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	return out, nil
}

func (s *PostgresStore) DelegationsOver(ctx context.Context, org, target string) ([]Stored, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	return s.queryStored(ctx, `h.org = $1 AND h.collection = 'network.dimo.delegation' AND h.tombstone_seq IS NULL
		AND r.record_json->'permission'->0->>'target' = $2`, org, target)
}

func (s *PostgresStore) VehicleTags(ctx context.Context, org, vehicle string) ([]string, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT r.record_json->>'tag' `+storedFrom+`
		WHERE h.org = $1 AND h.collection = 'network.dimo.org.tagMembership' AND h.tombstone_seq IS NULL
			AND r.record_json->>'vehicle' = $2
		ORDER BY 1`, org, vehicle)
	if err != nil {
		return nil, fmt.Errorf("query vehicle tags: %w", err)
	}
	defer rows.Close()
	tags := []string{}
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, fmt.Errorf("scan vehicle tag: %w", err)
		}
		tags = append(tags, tag)
	}
	return tags, rows.Err()
}

func (s *PostgresStore) TagVehicles(ctx context.Context, org, tag string) ([]string, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT r.record_json->>'vehicle' `+storedFrom+`
		WHERE h.org = $1 AND h.collection = 'network.dimo.org.tagMembership' AND h.tombstone_seq IS NULL
			AND r.record_json->>'tag' = $2
		ORDER BY 1`, org, tag)
	if err != nil {
		return nil, fmt.Errorf("query tag vehicles: %w", err)
	}
	defer rows.Close()
	vehicles := []string{}
	for rows.Next() {
		var vehicle string
		if err := rows.Scan(&vehicle); err != nil {
			return nil, fmt.Errorf("scan tag vehicle: %w", err)
		}
		vehicles = append(vehicles, vehicle)
	}
	return vehicles, rows.Err()
}

func (s *PostgresStore) DelegationsWithBasis(ctx context.Context, uri string) ([]Stored, error) {
	return s.queryStored(ctx, `h.collection = 'network.dimo.delegation' AND h.tombstone_seq IS NULL
		AND jsonb_typeof(r.record_json->'dimo:basis') = 'array' AND r.record_json->'dimo:basis' ? $1`, uri)
}

func (s *PostgresStore) Authored(ctx context.Context, org, member string, since time.Time) ([]Stored, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	return s.queryStored(ctx, `h.org = $1 AND h.tombstone_seq IS NULL AND r.org = $1 AND md5(r.committed_by) = md5($2::text) AND r.committed_by = $2 AND r.committed_at > $3`, org, member, since)
}

func (s *PostgresStore) AddPending(ctx context.Context, p Pending) error {
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	reasons := p.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO pending (org, id, collection, rkey, record, committed_by, reasons, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		p.Org, p.ID, p.Collection, p.RKey, string(p.Record), p.CommittedBy, reasons, p.CreatedAt)
	if err != nil {
		if isForeignKeyViolation(err) {
			return ErrNotFound
		}
		return fmt.Errorf("insert pending: %w", err)
	}
	return nil
}

const pendingColumns = `org, id, collection, rkey, record, committed_by, reasons, created_at`

func scanPending(row rowScanner) (*Pending, error) {
	var p Pending
	var record string
	if err := row.Scan(&p.Org, &p.ID, &p.Collection, &p.RKey, &record, &p.CommittedBy, &p.Reasons, &p.CreatedAt); err != nil {
		return nil, err
	}
	p.Record = []byte(record)
	p.CreatedAt = p.CreatedAt.UTC()
	return &p, nil
}

func (s *PostgresStore) GetPending(ctx context.Context, org, id string) (*Pending, error) {
	p, err := scanPending(s.pool.QueryRow(ctx, `SELECT `+pendingColumns+` FROM pending WHERE org = $1 AND id = $2`, org, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query pending: %w", err)
	}
	return p, nil
}

func (s *PostgresStore) ListPending(ctx context.Context, org string) ([]Pending, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+pendingColumns+` FROM pending WHERE org = $1 ORDER BY created_at, id`, org)
	if err != nil {
		return nil, fmt.Errorf("query pending: %w", err)
	}
	defer rows.Close()
	out := []Pending{}
	for rows.Next() {
		p, err := scanPending(rows)
		if err != nil {
			return nil, fmt.Errorf("scan pending: %w", err)
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeletePending(ctx context.Context, org, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM pending WHERE org = $1 AND id = $2`, org, id)
	if err != nil {
		return fmt.Errorf("delete pending: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// isForeignKeyViolation reports a Postgres foreign_key_violation.
func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

func (s *PostgresStore) SetParty(ctx context.Context, p Party) error {
	if p.SetAt.IsZero() {
		p.SetAt = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO parties (did, kind, operator, set_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (did) DO UPDATE SET kind = EXCLUDED.kind, operator = EXCLUDED.operator, set_at = EXCLUDED.set_at`,
		p.DID, p.Kind, p.Operator, p.SetAt)
	if err != nil {
		return fmt.Errorf("upsert party: %w", err)
	}
	return nil
}

func (s *PostgresStore) GetParty(ctx context.Context, did string) (*Party, error) {
	var p Party
	err := s.pool.QueryRow(ctx, `SELECT did, kind, operator, set_at FROM parties WHERE did = $1`, did).
		Scan(&p.DID, &p.Kind, &p.Operator, &p.SetAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query party: %w", err)
	}
	p.SetAt = p.SetAt.UTC()
	return &p, nil
}

func (s *PostgresStore) Commits(ctx context.Context, org string, afterSeq int64, limit int) ([]repo.Committed, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 1 << 30
	}
	return s.queryCommits(ctx, `org = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3`, org, afterSeq, limit)
}

func (s *PostgresStore) KeyCommits(ctx context.Context, org, collection, rkey string) ([]repo.Committed, error) {
	if _, err := s.head(ctx, s.pool, org); err != nil {
		return nil, err
	}
	return s.queryCommits(ctx, `org = $1 AND collection = $2 AND rkey = $3 ORDER BY seq ASC`, org, collection, rkey)
}

func (s *PostgresStore) queryCommits(ctx context.Context, where string, args ...any) ([]repo.Committed, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT org, seq, cid, prev, rev, op, collection, rkey, record, committed_by, approved_by, committed_at, sig
		FROM commits WHERE `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("query commits: %w", err)
	}
	defer rows.Close()
	out := []repo.Committed{}
	for rows.Next() {
		var c repo.Committed
		var record *string
		if err := rows.Scan(&c.DID, &c.Seq, &c.CID, &c.Prev, &c.Rev, &c.Op, &c.Collection, &c.RKey, &record,
			&c.CommittedBy, &c.ApprovedBy, &c.CommittedAt, &c.Sig); err != nil {
			return nil, fmt.Errorf("scan commit: %w", err)
		}
		if record != nil {
			c.Record = []byte(*record)
		}
		if len(c.ApprovedBy) == 0 {
			c.ApprovedBy = nil
		}
		c.CommittedAt = c.CommittedAt.UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

const issuerColumns = `node_id, dauth_issuer, jwks_url, issuer_dids, updated_by, updated_at`

func scanIssuer(row rowScanner) (IssuerRegistration, error) {
	var r IssuerRegistration
	err := row.Scan(&r.NodeID, &r.DauthIssuer, &r.JWKSURL, &r.IssuerDIDs, &r.UpdatedBy, &r.UpdatedAt)
	r.UpdatedAt = r.UpdatedAt.UTC()
	return r, err
}

// oneIssuer returns row's registration, nil when there is none.
func oneIssuer(row rowScanner) (*IssuerRegistration, error) {
	r, err := scanIssuer(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *PostgresStore) PutIssuer(ctx context.Context, reg IssuerRegistration) (*IssuerRegistration, error) {
	if reg.UpdatedAt.IsZero() {
		reg.UpdatedAt = time.Now().UTC()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("put issuer: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// No constraint can say "one node per DID" of an array, so writers take
	// turns: two nodes cannot both pass the check below. Writes are rare.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('issuer_registrations'))`); err != nil {
		return nil, fmt.Errorf("lock issuer registrations: %w", err)
	}
	var did string
	err = tx.QueryRow(ctx, `SELECT d FROM issuer_registrations, unnest(issuer_dids) d
		WHERE node_id <> $1 AND d = ANY($2) AND d <> $3 LIMIT 1`, reg.NodeID, reg.IssuerDIDs, SharedIssuerDID).Scan(&did)
	if err == nil {
		return nil, fmt.Errorf("%w: %s", ErrDIDTaken, did)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("check issuer DIDs: %w", err)
	}
	prev, err := oneIssuer(tx.QueryRow(ctx, `SELECT `+issuerColumns+` FROM issuer_registrations WHERE node_id = $1 FOR UPDATE`, reg.NodeID))
	if err != nil {
		return nil, fmt.Errorf("query issuer: %w", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO issuer_registrations (`+issuerColumns+`) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (node_id) DO UPDATE SET dauth_issuer = EXCLUDED.dauth_issuer, jwks_url = EXCLUDED.jwks_url,
			issuer_dids = EXCLUDED.issuer_dids, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
		reg.NodeID, reg.DauthIssuer, reg.JWKSURL, reg.IssuerDIDs, reg.UpdatedBy, reg.UpdatedAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "issuer_registrations_dauth_issuer_key" {
		return nil, ErrIssuerTaken
	}
	if err != nil {
		return nil, fmt.Errorf("put issuer: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("put issuer: %w", err)
	}
	return prev, nil
}

func (s *PostgresStore) DeleteIssuer(ctx context.Context, nodeID string) (*IssuerRegistration, error) {
	old, err := oneIssuer(s.pool.QueryRow(ctx, `DELETE FROM issuer_registrations WHERE node_id = $1 RETURNING `+issuerColumns, nodeID))
	if err != nil {
		return nil, fmt.Errorf("delete issuer: %w", err)
	}
	return old, nil
}

func (s *PostgresStore) ListIssuers(ctx context.Context) ([]IssuerRegistration, error) {
	// In byte order, as the memory store sorts, whatever the database's collation.
	rows, err := s.pool.Query(ctx, `SELECT `+issuerColumns+` FROM issuer_registrations ORDER BY node_id COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("query issuers: %w", err)
	}
	defer rows.Close()
	out := []IssuerRegistration{}
	for rows.Next() {
		r, err := scanIssuer(rows)
		if err != nil {
			return nil, fmt.Errorf("scan issuer: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Busy reports whether the pool is saturated and still working: every
// connection is acquired and AcquireCount has advanced since the previous
// probe, which proves connections are cycling and so the database answers. A
// saturated pool whose count is flat may be stuck on a dead database, so it is
// not busy and the caller must Ping. Only the /health handler may call it: it
// records the count.
func (s *PostgresStore) Busy() bool {
	st := s.pool.Stat()
	return s.busy(st.AcquiredConns(), st.MaxConns(), st.AcquireCount())
}

func (s *PostgresStore) busy(acquired, maxConns int32, acquireCount int64) bool {
	prev := s.lastAcquire.Swap(acquireCount)
	return acquired >= maxConns && acquireCount > prev
}

// Ping checks the database connection.
func (s *PostgresStore) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func (s *PostgresStore) Close() error {
	s.stop()
	<-s.filled
	s.pool.Close()
	return nil
}
