package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
)

// ErrNoRegistry is returned by Inspect for a database without a registry's
// tables.
var ErrNoRegistry = errors.New("the database holds no registry: it does not have the tables, which the first registry apply makes")

// Inspector is a registry's database for a person who examines it or stops it.
//
// NewPostgresStore refuses a database whose entries don't fit the root keys and
// the network it is given. That is right for a process that writes, and wrong for
// the on-call freeze, which must work from a pod whose settings are the problem.
// So an Inspector asks for the connection alone.
type Inspector struct{ st *PostgresStore }

// Inspect opens the registry's database at connStr. It makes no tables: a
// database without them is another one than the caller means, and a freeze there
// would stop nothing. That is ErrNoRegistry.
func Inspect(ctx context.Context, connStr string) (*Inspector, error) {
	pool, err := pgxpool.New(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("pgxpool new: %w", err)
	}
	var ok bool
	err = pool.QueryRow(ctx, `SELECT to_regclass('operations') IS NOT NULL AND to_regclass('registry_entries') IS NOT NULL
		AND to_regclass('registry_freeze') IS NOT NULL`).Scan(&ok)
	if err == nil && !ok {
		err = ErrNoRegistry
	}
	if err != nil {
		pool.Close()
		return nil, err
	}
	return &Inspector{&PostgresStore{pool: pool, log: zerolog.Nop(), idleTimeout: idleTimeout}}, nil
}

// SetFreeze is Store.SetFreeze.
func (i *Inspector) SetFreeze(ctx context.Context, f *Freeze) error { return i.st.SetFreeze(ctx, f) }

// Freeze is Store.Freeze.
func (i *Inspector) Freeze(ctx context.Context) (*Freeze, error) { return i.st.Freeze(ctx) }

// HeadSeq is Store.HeadSeq.
func (i *Inspector) HeadSeq(ctx context.Context) (int64, error) { return i.st.HeadSeq(ctx) }

// Close closes the connections.
func (i *Inspector) Close() { i.st.pool.Close() }

// View is what a registry's database holds at one moment.
type View struct {
	Entries []EntryRecord
	Head    int64     // the highest seq of any record, 0 if there is none
	Clock   time.Time // the database's
	Freeze  *Freeze   // nil if there is none
	// Signed is, for the number of each entry that authorized a receipt key, the
	// highest seq whose receipt that key signed, 0 if none.
	Signed map[int64]int64

	// State is what Entries put in force under the options that Look was given.
	// If they don't fit those it is nil, and Unfit says why (ErrEntriesUnfit).
	State *did.RegistryState
	Unfit error
	// Gate is why a process with those options takes no writes while its receipt
	// key is in force: ErrWriteGate, or nil. It is nil too without a State.
	Gate error
}

// Look reads the database as a process with opts sees it. All of it is of one
// moment, while the registry goes on writing: a seq in it can be passed by the
// time the caller reads it, but no two parts of it contradict each other.
func (i *Inspector) Look(ctx context.Context, opts Options) (*View, error) {
	tx, err := i.st.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var v View
	records := pgRecords{tx}
	if v.Entries, err = readEntries(ctx, tx); err != nil {
		return nil, err
	}
	if v.Head, err = records.headBelow(ctx, math.MaxInt64); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&v.Clock); err != nil {
		return nil, fmt.Errorf("query the clock: %w", err)
	}
	v.Clock = v.Clock.UTC()
	if v.Freeze, err = readFreeze(ctx, tx); err != nil {
		return nil, err
	}
	v.Signed = map[int64]int64{}
	for _, rec := range v.Entries {
		e := &rec.Entry.Entry
		if e.Kind == did.KindReceiptRecovery || e.Kind == did.KindReceiptKey && e.LastSeq == nil {
			if v.Signed[e.N], err = records.signedBelow(ctx, math.MaxInt64, e.N); err != nil {
				return nil, err
			}
		}
	}

	switch f, err := opts.fold(ctx, records, nil, v.Entries); {
	case err == nil:
		v.State, v.Gate = f.state, f.gate
	case errors.Is(err, ErrEntriesUnfit):
		v.Unfit = err
	default:
		return nil, err
	}
	return &v, nil
}
