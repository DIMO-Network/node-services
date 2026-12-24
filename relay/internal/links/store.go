package links

import (
	"cmp"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

// Errors of Connect.
var (
	ErrDIDTaken  = errors.New("the vehicle DID is connected under another token id")
	ErrNodeFull  = errors.New("the node has as many vehicles as this relay sends to one")
	ErrRelayFull = errors.New("the relay has as many vehicles as it takes")
	// ErrReplayed is a DPoP proof that was used before.
	ErrReplayed = errors.New("the proof was used before")
)

// Limits on connections.
type Limits struct{ PerNode, Total int }

// Store keeps the links in Postgres. Every time in it is the database's.
type Store struct {
	pool   *pgxpool.Pool
	limits Limits
}

// Open connects and creates the schema. Running it again changes nothing.
func Open(ctx context.Context, url string, limits Limits) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("open the database: %w", err)
	}
	s := &Store{pool: pool, limits: limits}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// Two pods starting at once would race to create the tables.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('node_relay_schema'))`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("create the schema: %w", err)
	}
	return s, nil
}

// Close closes the pool.
func (s *Store) Close() { s.pool.Close() }

// Ping is whether the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

const columns = `token_id, vehicle_did, node_id, address, address_at, version, controller_did, owner_address, state, reason, linked_at, created_at, last_sent_at, seen_owner`

func scan(row pgx.CollectableRow) (Link, error) {
	var l Link
	var tok int64
	err := row.Scan(&tok, &l.VehicleDID, &l.NodeID, &l.Address, &l.AddressAt, &l.Version, &l.Controller, &l.Owner, &l.State, &l.Reason, &l.LinkedAt, &l.CreatedAt, &l.LastSentAt, &l.SeenOwner)
	l.TokenID = uint64(tok)
	return l, err
}

func (s *Store) list(ctx context.Context, where string, args ...any) ([]Link, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+columns+` FROM links `+where, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scan)
}

// All is every link.
func (s *Store) All(ctx context.Context) ([]Link, error) { return s.list(ctx, `ORDER BY token_id`) }

// Checked is every linked vehicle, the longest unchecked owner first.
func (s *Store) Checked(ctx context.Context) ([]Link, error) {
	return s.list(ctx, `WHERE state = 'linked' ORDER BY owner_checked, token_id`)
}

// Returning is Checked and the vehicles that were stopped because their owner
// changed, which may come back when it is the same again (OwnersEnd).
func (s *Store) Returning(ctx context.Context) ([]Link, error) {
	return s.list(ctx, `WHERE state = 'linked' OR (state = 'stopped' AND reason = $1) ORDER BY owner_checked, token_id`, OwnerChanged)
}

// Of is the links of a controller or an owner; an empty one matches nothing.
func (s *Store) Of(ctx context.Context, controller, owner string) ([]Link, error) {
	return s.list(ctx, `WHERE ($1 <> '' AND controller_did = $1) OR ($2 <> '' AND owner_address = $2) ORDER BY token_id`, controller, owner)
}

// Connect writes l's choice: its token, DID, node, controller, owner and the
// address its document publishes now. A row the same person already had for the
// same node goes on where it is, so calling again loses nothing; any other
// change starts from now. known is whether the DID had a row with this address
// already, which the feed then kept.
func (s *Store) Connect(ctx context.Context, l Link) (out Link, known bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// One at a time, so the counts below hold.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('node_relay_connect'))`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM links WHERE token_id = $1 AND vehicle_did = $2 AND address = $3)`,
			int64(l.TokenID), l.VehicleDID, l.Address).Scan(&known); err != nil {
			return err
		}
		var onNode, total int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE node_id = $1), count(*) FROM links WHERE state = 'linked' AND token_id <> $2`,
			l.NodeID, int64(l.TokenID)).Scan(&onNode, &total); err != nil {
			return err
		}
		if onNode >= s.limits.PerNode {
			return ErrNodeFull
		}
		if total >= s.limits.Total {
			return ErrRelayFull
		}
		// The caller controls the DID now, so a row that is stopped, or that an
		// earlier controller made, is history and must not keep the DID.
		if _, err := tx.Exec(ctx, `DELETE FROM links WHERE vehicle_did = $1 AND token_id <> $2 AND (state = 'stopped' OR controller_did <> $3)`,
			l.VehicleDID, int64(l.TokenID), l.Controller); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			INSERT INTO links AS l (token_id, vehicle_did, node_id, address, controller_did, owner_address, state, owner_checked)
			VALUES ($1, $2, $3, $4, $5, $6, 'linked', now())
			ON CONFLICT (token_id) DO UPDATE SET
				linked_at = CASE WHEN l.state = 'linked' AND l.vehicle_did = EXCLUDED.vehicle_did AND l.node_id = EXCLUDED.node_id
					AND l.controller_did = EXCLUDED.controller_did AND l.owner_address = EXCLUDED.owner_address THEN l.linked_at ELSE now() END,
				address_at = CASE WHEN l.address = EXCLUDED.address AND l.vehicle_did = EXCLUDED.vehicle_did THEN l.address_at ELSE now() END,
				last_sent_at = CASE WHEN l.controller_did = EXCLUDED.controller_did THEN l.last_sent_at END,
				created_at = CASE WHEN l.controller_did = EXCLUDED.controller_did THEN l.created_at ELSE now() END,
				vehicle_did = EXCLUDED.vehicle_did, node_id = EXCLUDED.node_id, address = EXCLUDED.address, version = l.version + 1,
				controller_did = EXCLUDED.controller_did, owner_address = EXCLUDED.owner_address, state = 'linked', reason = '',
				refused_since = NULL, owner_checked = now(), updated_at = now()
			RETURNING `+columns, int64(l.TokenID), l.VehicleDID, l.NodeID, l.Address, l.Controller, l.Owner)
		if err != nil {
			return err
		}
		out, err = pgx.CollectExactlyOneRow(rows, scan)
		return err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "links_vehicle_did_key" {
		return Link{}, false, ErrDIDTaken
	}
	return out, known, err
}

// Delete removes token's row when controller or owner is its own, and reports
// whether there was one.
func (s *Store) Delete(ctx context.Context, token uint64, controller, owner string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM links WHERE token_id = $1 AND (($2 <> '' AND controller_did = $2) OR ($3 <> '' AND owner_address = $3))`,
		int64(token), controller, owner)
	return tag.RowsAffected() > 0, err
}

// StopOwner stops l unless its owner is not the one that was checked any more.
// newest is the newest vehicle that identity-api knows.
func (s *Store) StopOwner(ctx context.Context, l Link, newest uint64) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET state = 'stopped', reason = $3, sold_at = now(), sold_newest = $4, back_since = NULL, back_open = false, updated_at = now()
		WHERE token_id = $1 AND owner_address = $2 AND state = 'linked'`, int64(l.TokenID), l.Owner, OwnerChanged, int64(newest))
	return err
}

// When StopOwner is undone.
const (
	// UndoFor is how old a stop may be. After that the driver connects again.
	UndoFor = 72 * time.Hour
	// UndoAfter is how long the same owner has to be named in every check.
	UndoAfter = time.Hour
	// UndoGap is how far apart two checks may be: twice the time from one to the next.
	UndoGap = 20 * time.Minute
)

// OwnersSeen records that tokens' owners were checked just now, so that a check that
// was cut short goes on with the others.
func (s *Store) OwnersSeen(ctx context.Context, tokens []uint64) error {
	ids := make([]int64, len(tokens))
	for i, t := range tokens {
		ids[i] = int64(t)
	}
	_, err := s.pool.Exec(ctx, `UPDATE links SET owner_checked = now() WHERE token_id = ANY($1)`, ids)
	return err
}

// OwnersBegin begins a check of the owners, which OwnersEnd ends. After one that
// never ended nobody knows what it would have found, so no vehicle is on its way
// back any more.
func (s *Store) OwnersBegin(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET back_since = CASE WHEN NOT back_open THEN back_since END, back_open = true
		WHERE state = 'stopped' AND reason = $1`, OwnerChanged)
	return err
}

// OwnersEnd records whom identity-api named in this check, by token, "" for nobody.
//
// And it undoes StopOwner for those of back, which are the stopped vehicles that
// identity-api names the old owner of, for which every check has said so for
// UndoAfter, with no more than UndoGap between two. They go on from now: what was
// recorded meanwhile may be somebody else's. Every other stopped one begins anew. A
// check that is no proof calls it without back.
//
// identity-api may be behind, and name the owner from before a sale. It is, for
// sure, when it knows no vehicle as new as at the time of the stop.
func (s *Store) OwnersEnd(ctx context.Context, seen map[uint64]string, back []uint64, newest uint64) error {
	var ids, backs []int64
	var names []string
	for t, owner := range seen {
		ids, names = append(ids, int64(t)), append(names, cmp.Or(owner, NoOwner))
	}
	for _, t := range back {
		backs = append(backs, int64(t))
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE links SET seen_owner = o.name FROM unnest($1::bigint[], $2::text[]) AS o (token, name) WHERE token_id = o.token`, ids, names); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE links SET back_open = false, back_last = now(),
				back_since = CASE WHEN token_id = ANY($2) AND sold_at > now() - $3::interval AND sold_newest <= $4
					THEN CASE WHEN back_last > now() - $5::interval THEN COALESCE(back_since, now()) ELSE now() END END
			WHERE state = 'stopped' AND reason = $1`, OwnerChanged, backs, UndoFor, int64(newest), UndoGap); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE links SET state = 'linked', reason = '', linked_at = now(), back_since = NULL, updated_at = now()
			WHERE state = 'stopped' AND reason = $1 AND back_since <= now() - $2::interval`, OwnerChanged, UndoAfter)
		return err
	})
}

// NoOwner is a Link's SeenOwner for a vehicle that identity-api doesn't know.
const NoOwner = "none"

// SetAddress writes what l's document publishes, unless the address was
// written since l was read.
func (s *Store) SetAddress(ctx context.Context, l Link, address string) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET address = $3, address_at = now(), version = version + 1, updated_at = now()
		WHERE token_id = $1 AND version = $2 AND address <> $3`, int64(l.TokenID), l.Version, address)
	return err
}

// StopDeleted stops every link of a vehicle whose DID is deactivated.
func (s *Store) StopDeleted(ctx context.Context, vehicleDID string) error {
	_, err := s.pool.Exec(ctx, stopDeleted, vehicleDID, VehicleDeleted)
	return err
}

const stopDeleted = `UPDATE links SET state = 'stopped', reason = $2, address = '', address_at = now(), version = version + 1, updated_at = now()
	WHERE vehicle_did = $1 AND (state = 'linked' OR reason = '` + OwnerChanged + `')`

// GrantRefused records that a node found no grant for the vehicle, and stops
// the link once that has lasted for limit.
func (s *Store) GrantRefused(ctx context.Context, node, vehicleDID string, limit time.Duration) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET refused_since = COALESCE(refused_since, now()), updated_at = now(),
			state = CASE WHEN refused_since < now() - $3::interval THEN 'stopped' ELSE state END,
			reason = CASE WHEN refused_since < now() - $3::interval THEN $4 ELSE reason END
		WHERE vehicle_did = $1 AND node_id = $2 AND state = 'linked'`, vehicleDID, node, limit, NoGrant)
	return err
}

// Delivered records that a node took the vehicle's events.
func (s *Store) Delivered(ctx context.Context, node string, vehicleDIDs []string) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET last_sent_at = now(), refused_since = NULL WHERE node_id = $1 AND vehicle_did = ANY($2)`, node, vehicleDIDs)
	return err
}

// StopNode stops every link to a node that no longer exists.
func (s *Store) StopNode(ctx context.Context, node string) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET state = 'stopped', reason = $2, updated_at = now() WHERE node_id = $1 AND state = 'linked'`, node, NodeGone)
	return err
}

// Purge deletes rows stopped for longer than keep.
func (s *Store) Purge(ctx context.Context, keep time.Duration) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM links WHERE state = 'stopped' AND updated_at < now() - $1::interval`, keep)
	return err
}

// UseProof records a DPoP proof as used, or says it was already. The database
// remembers it, so a copied request gets nowhere on the other pod either.
func (s *Store) UseProof(ctx context.Context, jkt, jti string, keep time.Duration) error {
	tag, err := s.pool.Exec(ctx, `INSERT INTO proofs (jkt, jti, expires) VALUES ($1, $2, now() + $3::interval) ON CONFLICT DO NOTHING`, jkt, jti, keep)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrReplayed
	}
	return nil
}

// ForgetProofs deletes the proofs that are too old to be accepted anyway.
func (s *Store) ForgetProofs(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM proofs WHERE expires < now()`)
	return err
}

// Checks is how the relay's checks stand, by the database's clock.
type Checks struct {
	FeedSeq              int64
	OwnerAge, AddressAge time.Duration
}

// Checks reads them; ok is false before StartFeed.
func (s *Store) Checks(ctx context.Context) (c Checks, ok bool, err error) {
	var owner, address float64
	err = s.pool.QueryRow(ctx, `SELECT feed_seq, extract(epoch FROM now() - owners_ok_at)::float8, extract(epoch FROM now() - address_ok_at)::float8 FROM checks`).
		Scan(&c.FeedSeq, &owner, &address)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, false, nil
	}
	c.OwnerAge, c.AddressAge = time.Duration(owner*float64(time.Second)), time.Duration(address*float64(time.Second))
	return c, err == nil, err
}

// StartFeed sets the first cursor, and starts both checks' clocks.
func (s *Store) StartFeed(ctx context.Context, seq int64) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO checks (feed_seq, address_ok_at, owners_ok_at) VALUES ($1, now(), now()) ON CONFLICT DO NOTHING`, seq)
	return err
}

// OwnersOK records a complete owner pass.
func (s *Store) OwnersOK(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE checks SET owners_ok_at = now()`)
	return err
}

// AddressesOK records that every address is as the directory has it.
func (s *Store) AddressesOK(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE checks SET address_ok_at = now()`)
	return err
}

// Change is what the directory's feed says of one DID.
type Change struct {
	DID string
	// Address is what the DID's document publishes now, "" for none.
	Address string
	// Deleted is a tombstone.
	Deleted bool
}

// Apply writes a page of the feed and moves the cursor to seq, together.
// Changes about vehicles that aren't linked do nothing.
func (s *Store) Apply(ctx context.Context, changes []Change, seq int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var dids, addresses []string
		for _, c := range changes {
			if c.Deleted {
				if _, err := tx.Exec(ctx, stopDeleted, c.DID, VehicleDeleted); err != nil {
					return err
				}
				continue
			}
			dids, addresses = append(dids, c.DID), append(addresses, c.Address)
		}
		if _, err := tx.Exec(ctx, `UPDATE links SET address = c.address, address_at = now(), version = version + 1, updated_at = now()
			FROM unnest($1::text[], $2::text[]) AS c (did, address) WHERE links.vehicle_did = c.did AND links.address <> c.address`, dids, addresses); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE checks SET feed_seq = $1`, seq)
		return err
	})
}

// Lead runs f while this pod holds the relay's one leader lock, and returns
// false at once when another pod holds it. f's ctx ends when the lock is lost.
func (s *Store) Lead(ctx context.Context, f func(ctx context.Context)) (bool, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	// The lock is the session's: closing the connection is what frees it.
	defer func() { _ = conn.Hijack().Close(context.WithoutCancel(ctx)) }()
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtext('node_relay_leader'))`).Scan(&got); err != nil || !got {
		return false, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); f(ctx) }()
	for {
		select {
		case <-done:
			return true, nil
		case <-time.After(5 * time.Second):
			ping, stop := context.WithTimeout(ctx, 5*time.Second)
			err := conn.Ping(ping)
			stop()
			if err != nil {
				cancel()
				<-done
				return true, fmt.Errorf("leader lock lost: %w", err)
			}
		}
	}
}
