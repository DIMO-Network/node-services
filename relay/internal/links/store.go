package links

import (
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

const columns = `token_id, vehicle_did, node_id, address, address_at, version, controller_did, owner_address, state, reason, linked_at, connected_at, created_at, last_sent_at, refused_since`

func scan(row pgx.CollectableRow) (Link, error) {
	var l Link
	var tok int64
	err := row.Scan(&tok, &l.VehicleDID, &l.NodeID, &l.Address, &l.AddressAt, &l.Version, &l.Controller, &l.Owner, &l.State, &l.Reason, &l.LinkedAt, &l.ConnectedAt, &l.CreatedAt, &l.LastSentAt, &l.RefusedSince)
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

// Of is the links of a controller or an owner; an empty one matches nothing.
func (s *Store) Of(ctx context.Context, controller, owner string) ([]Link, error) {
	return s.list(ctx, `WHERE ($1 <> '' AND controller_did = $1) OR ($2 <> '' AND owner_address = $2) ORDER BY token_id`, controller, owner)
}

// Connect writes l's choice: its token, DID, node, controller, owner and the
// address its document publishes now. A row the same person already had for the
// same node goes on where it is, so calling again loses nothing, unless there was
// no grant: then this is the choice with a new one, and starts from now like any
// other change. known is whether the DID had a row with this address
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
				linked_at = CASE WHEN l.state = 'linked' AND l.refused_since IS NULL AND l.vehicle_did = EXCLUDED.vehicle_did AND l.node_id = EXCLUDED.node_id
					AND l.controller_did = EXCLUDED.controller_did AND l.owner_address = EXCLUDED.owner_address THEN l.linked_at ELSE now() END,
				address_at = CASE WHEN l.address = EXCLUDED.address AND l.vehicle_did = EXCLUDED.vehicle_did THEN l.address_at ELSE now() END,
				last_sent_at = CASE WHEN l.controller_did = EXCLUDED.controller_did AND l.node_id = EXCLUDED.node_id AND l.vehicle_did = EXCLUDED.vehicle_did THEN l.last_sent_at END,
				created_at = CASE WHEN l.controller_did = EXCLUDED.controller_did THEN l.created_at ELSE now() END,
				vehicle_did = EXCLUDED.vehicle_did, node_id = EXCLUDED.node_id, address = EXCLUDED.address, version = l.version + 1,
				controller_did = EXCLUDED.controller_did, owner_address = EXCLUDED.owner_address, state = 'linked', reason = '',
				connected_at = now(), grant_ok_at = now(), refused_since = NULL, no_since = NULL, owner_checked = now(), updated_at = now()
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
func (s *Store) StopOwner(ctx context.Context, l Link) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET state = 'stopped', reason = $3, updated_at = now() WHERE token_id = $1 AND owner_address = $2 AND state = 'linked'`,
		int64(l.TokenID), l.Owner, OwnerChanged)
	return err
}

// OwnersSeen records that the owners of tokens were read just now.
func (s *Store) OwnersSeen(ctx context.Context, tokens []uint64) error {
	ids := make([]int64, len(tokens))
	for i, t := range tokens {
		ids[i] = int64(t)
	}
	_, err := s.pool.Exec(ctx, `UPDATE links SET owner_checked = now() WHERE token_id = ANY($1)`, ids)
	return err
}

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
	WHERE vehicle_did = $1 AND state = 'linked'`

// GrantMissing records that the org host finds no grant for l, and stops the link
// once that has lasted for limit. Not when l was connected again since it was read:
// there was a grant then. limit counts from the org host's first no (no_since), not
// from when nobody could answer about l (GrantsOK): nothing is sent from either on.
func (s *Store) GrantMissing(ctx context.Context, l Link, limit time.Duration) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET refused_since = COALESCE(refused_since, now()), no_since = COALESCE(no_since, now()), updated_at = now(),
			state = CASE WHEN no_since < now() - $3::interval THEN 'stopped' ELSE state END,
			reason = CASE WHEN no_since < now() - $3::interval THEN $4 ELSE reason END
		WHERE token_id = $1 AND connected_at = $2 AND state = 'linked'`, int64(l.TokenID), l.ConnectedAt, limit, NoGrant)
	return err
}

// GrantFound records that l has a grant again. Nothing from the time without one is
// ever sent, so the choice counts from now. l is as it was read before the org host
// was asked: a refusal since then stays.
func (s *Store) GrantFound(ctx context.Context, l Link) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET refused_since = NULL, no_since = NULL, grant_ok_at = now(), linked_at = now(), updated_at = now()
		WHERE token_id = $1 AND refused_since = $2 AND state = 'linked'`, int64(l.TokenID), l.RefusedSince)
	return err
}

// GrantsSeen records that these links' grants are still there.
func (s *Store) GrantsSeen(ctx context.Context, tokens []int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET grant_ok_at = now() WHERE token_id = ANY($1) AND state = 'linked'`, tokens)
	return err
}

// Delivered records that a node took the vehicle's events.
func (s *Store) Delivered(ctx context.Context, node string, vehicleDIDs []string) error {
	_, err := s.pool.Exec(ctx, `UPDATE links SET last_sent_at = now() WHERE node_id = $1 AND vehicle_did = ANY($2)`, node, vehicleDIDs)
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

// KeepNodes implements nodes.Kept. Of two pods' answers the newer one stays,
// whichever is written last. One from the future, which only a clock that was put
// back can leave, doesn't stand in the way.
func (s *Store) KeepNodes(ctx context.Context, list []byte, age time.Duration) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO node_list (nodes, at) VALUES ($1, now() - $2::interval)
		ON CONFLICT (id) DO UPDATE SET nodes = EXCLUDED.nodes, at = EXCLUDED.at WHERE node_list.at < EXCLUDED.at OR node_list.at > now()`, list, age)
	return err
}

// KeptNodes implements nodes.Kept.
func (s *Store) KeptNodes(ctx context.Context) (list []byte, age time.Duration, err error) {
	var seconds float64
	err = s.pool.QueryRow(ctx, `SELECT nodes, extract(epoch FROM now() - at)::float8 FROM node_list WHERE at <= now()`).Scan(&list, &seconds)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, nil
	}
	return list, time.Duration(seconds * float64(time.Second)), err
}

// Checks is how the relay's checks stand, by the database's clock.
type Checks struct {
	FeedSeq                        int64
	OwnerAge, AddressAge, GrantAge time.Duration
}

// Checks reads them; ok is false before StartFeed.
func (s *Store) Checks(ctx context.Context) (c Checks, ok bool, err error) {
	var owner, address, grant float64
	err = s.pool.QueryRow(ctx, `SELECT feed_seq, extract(epoch FROM now() - owners_ok_at)::float8, extract(epoch FROM now() - address_ok_at)::float8, extract(epoch FROM now() - grants_ok_at)::float8 FROM checks`).
		Scan(&c.FeedSeq, &owner, &address, &grant)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, false, nil
	}
	age := func(seconds float64) time.Duration { return time.Duration(seconds * float64(time.Second)) }
	c.OwnerAge, c.AddressAge, c.GrantAge = age(owner), age(address), age(grant)
	return c, err == nil, err
}

// StartFeed sets the first cursor, and starts the checks' clocks.
func (s *Store) StartFeed(ctx context.Context, seq int64) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO checks (feed_seq, address_ok_at, owners_ok_at, grants_ok_at) VALUES ($1, now(), now(), now()) ON CONFLICT DO NOTHING`, seq)
	return err
}

// OwnersOK records a complete owner pass.
func (s *Store) OwnersOK(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE checks SET owners_ok_at = now()`)
	return err
}

// GrantsOK records a complete grant pass. Every link whose grant wasn't seen for limit
// is one without a grant from now on, until it is seen again (GrantFound); stopped is
// how many are new. Of the time since the pass before, in which nobody could see a
// grant, no more than half of limit counts, so that one unanswered question after it
// stops no link, and passes that are always late do. That holds from half of limit on
// and not only past limit, where nothing was sent either: the relay may have been away
// for a little less, and a time just under limit must not count for more than one just
// over it.
func (s *Store) GrantsOK(ctx context.Context, limit time.Duration) (stopped int64, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE links SET grant_ok_at = LEAST(now(), grant_ok_at + (now() - grants_ok_at - $1::interval / 2))
			FROM checks WHERE state = 'linked' AND grants_ok_at < now() - $1::interval / 2`, limit); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE links SET refused_since = now(), updated_at = now()
			WHERE state = 'linked' AND refused_since IS NULL AND grant_ok_at < now() - $1::interval`, limit)
		if err != nil {
			return err
		}
		stopped = tag.RowsAffected()
		_, err = tx.Exec(ctx, `UPDATE checks SET grants_ok_at = now()`)
		return err
	})
	return stopped, err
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
	// Moved is whether it published another one in between, so that the address
	// counts from now also when it is the one from before.
	Moved bool
	// Deleted is a tombstone.
	Deleted bool
}

// Apply writes a page of the feed and moves the cursor to seq, together.
// Changes about vehicles that aren't linked do nothing.
func (s *Store) Apply(ctx context.Context, changes []Change, seq int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var dids, addresses []string
		var moved []bool
		for _, c := range changes {
			if c.Deleted {
				if _, err := tx.Exec(ctx, stopDeleted, c.DID, VehicleDeleted); err != nil {
					return err
				}
				continue
			}
			dids, addresses, moved = append(dids, c.DID), append(addresses, c.Address), append(moved, c.Moved)
		}
		if _, err := tx.Exec(ctx, `UPDATE links SET address = c.address, address_at = now(), version = version + 1, updated_at = now()
			FROM unnest($1::text[], $2::text[], $3::bool[]) AS c (did, address, moved) WHERE links.vehicle_did = c.did AND (links.address <> c.address OR c.moved)`, dids, addresses, moved); err != nil {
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
	if got, err := lock(ctx, conn.Conn()); err != nil || !got {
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
		case <-time.After(leadPing):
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

// leadPing is how often a leader makes sure that it still has the lock. Tests
// shorten it.
var leadPing = 5 * time.Second

// lock tries to take the leader lock for conn's session. When a pod's machine is gone
// without a word, the server ends the session, and with it the lock, only once TCP
// keepalive finds out: by default after two hours, and the relay stops sending after
// one without checks. So this session asks for a minute. Any user may set that for its
// own sessions.
func lock(ctx context.Context, conn *pgx.Conn) (got bool, err error) {
	if _, err := conn.Exec(ctx, `SELECT set_config('tcp_keepalives_idle', '30', false), set_config('tcp_keepalives_interval', '10', false), set_config('tcp_keepalives_count', '3', false)`); err != nil {
		return false, err
	}
	err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtext('node_relay_leader'))`).Scan(&got)
	return got, err
}
