// Package storetest opens stores for tests, with a registry's keys and its first
// entry in place. The keys are fixed and public: a log written with one Fixture
// verifies with another.
package storetest

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/jackc/pgx/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// DatabaseURLEnv names a Postgres database that the tests may make schemas in.
// Without it they run on the memory store only.
const DatabaseURLEnv = "DID_DIRECTORY_TEST_DATABASE_URL"

// Fixture is a registry of the network prod: its keys, and the chain of its
// entries as far as Sign has signed it. A copy of a Fixture signs a branch of
// its own.
type Fixture struct {
	Roots             [2]didkey.Signer // ML-DSA-87, both pinned from entry 1 on
	Receipt, Receipt2 didkey.Signer    // ML-DSA-65; First authorizes Receipt
	Pins              []did.RootPin
	First             did.SignedEntry // entry 1

	// DSN is the database of the store that Each or Postgres opened, "" for a
	// memory store. It leads to the store's own schema.
	DSN string

	tb   testing.TB
	n    int64
	prev string
}

// New returns a Fixture whose chain holds First.
func New(tb testing.TB) *Fixture {
	tb.Helper()
	f := &Fixture{
		Roots:    [2]didkey.Signer{signer(tb, mldsa.MLDSA87(), 0xa1), signer(tb, mldsa.MLDSA87(), 0xa2)},
		Receipt:  signer(tb, mldsa.MLDSA65(), 0xb1),
		Receipt2: signer(tb, mldsa.MLDSA65(), 0xb2),
		tb:       tb,
	}
	for _, r := range f.Roots {
		f.Pins = append(f.Pins, did.RootPin{Key: r.DIDKey(), FromN: 1})
	}
	f.First = f.Sign(did.KindReceiptKey, nil, Ptr(f.Receipt.DIDKey()), nil)
	return f
}

func signer(tb testing.TB, params mldsa.Parameters, seed byte) didkey.Signer {
	tb.Helper()
	key, err := mldsa.NewPrivateKey(params, bytes.Repeat([]byte{seed}, 32))
	require.NoError(tb, err)
	s, err := didkey.NewMLDSASigner(key)
	require.NoError(tb, err)
	return s
}

// Ptr returns a pointer to v, for the fields of an entry.
func Ptr[T any](v T) *T { return &v }

// Options are those of a registry's process that signs with Receipt. It lists
// entry 1, which every store made here holds, so its write gate is open.
func (f *Fixture) Options() store.Options {
	return store.Options{Network: did.NetworkProd, RootPins: f.Pins, ReceiptKey: f.Receipt, Required: []did.SignedEntry{f.First}}
}

// MirrorOptions are those of a mirror's process, which has no receipt key.
func (f *Fixture) MirrorOptions() store.Options {
	return store.Options{Network: did.NetworkProd, RootPins: f.Pins}
}

// Sign signs the entry after the last one signed here. Without roots, those sign
// that the kind takes.
func (f *Fixture) Sign(kind string, value, key *string, lastSeq *int64, roots ...didkey.Signer) did.SignedEntry {
	f.tb.Helper()
	if len(roots) == 0 {
		roots = f.Roots[:1]
		if kind == did.KindRootKey || kind == did.KindReceiptRecovery {
			roots = f.Roots[:]
		}
	}
	e, err := did.SignEntry(context.Background(), did.RegistryEntry{N: f.n + 1, Network: did.NetworkProd,
		Prev: f.prev, Kind: kind, Value: value, Key: key, LastSeq: lastSeq}, roots...)
	require.NoError(f.tb, err)
	f.n, f.prev = e.Entry.N, e.Entry.Hash()
	return *e
}

// Memory returns a memory store that holds entry 1.
func Memory(tb testing.TB) *store.MemoryStore {
	tb.Helper()
	return New(tb).Memory(tb)
}

// Memory returns a memory store that holds f's entry 1.
func (f *Fixture) Memory(tb testing.TB) *store.MemoryStore {
	tb.Helper()
	st, err := store.NewMemoryStore(f.Options())
	require.NoError(tb, err)
	f.begin(tb, st)
	return st
}

// Postgres returns a Postgres store that holds entry 1, in a schema of its own
// that is dropped when the test ends. Without a database it skips the test.
func Postgres(tb testing.TB) *store.PostgresStore {
	tb.Helper()
	return New(tb).Postgres(tb)
}

// Postgres is the function Postgres for f's entry 1.
func (f *Fixture) Postgres(tb testing.TB) *store.PostgresStore {
	tb.Helper()
	f.DSN = Schema(tb)
	st := f.open(tb, f.Options())
	f.begin(tb, st)
	return st
}

func (f *Fixture) begin(tb testing.TB, st store.Store) {
	tb.Helper()
	_, err := st.ApplyEntry(context.Background(), f.First, false)
	require.NoError(tb, err)
}

func (f *Fixture) open(tb testing.TB, opts store.Options) *store.PostgresStore {
	tb.Helper()
	st, err := store.NewPostgresStore(context.Background(), f.DSN, opts, zerolog.Nop())
	require.NoError(tb, err)
	tb.Cleanup(func() { _ = st.Close() })
	return st
}

// Reopen opens the records of st, which f made, a second time with other
// options, as a second process does. On Postgres it has connections of its own.
func (f *Fixture) Reopen(tb testing.TB, st store.Store, opts store.Options) store.Store {
	tb.Helper()
	if m, ok := st.(*store.MemoryStore); ok {
		again, err := m.Reopen(opts)
		require.NoError(tb, err)
		return again
	}
	return f.open(tb, opts)
}

// Schema makes an empty schema that is dropped when the test ends, and returns a
// connection string that leads to it. Without a database it skips the test.
func Schema(tb testing.TB) string {
	tb.Helper()
	base := os.Getenv(DatabaseURLEnv)
	if base == "" {
		tb.Skip(DatabaseURLEnv + " is not set")
	}
	var random [8]byte
	_, _ = rand.Read(random[:])
	name := "didtest_" + hex.EncodeToString(random[:])
	exec := func(sql string) {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, base)
		require.NoError(tb, err)
		defer func() { _ = conn.Close(ctx) }()
		_, err = conn.Exec(ctx, sql)
		require.NoError(tb, err)
	}
	exec("CREATE SCHEMA " + name)
	tb.Cleanup(func() { exec("DROP SCHEMA " + name + " CASCADE") })

	u, err := url.Parse(base)
	require.NoError(tb, err)
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	return u.String()
}

// Each runs f on a memory store and on a Postgres store, each with a Fixture of
// its own and entry 1 in place.
func Each(t *testing.T, f func(t *testing.T, fx *Fixture, st store.Store)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) {
		fx := New(t)
		f(t, fx, fx.Memory(t))
	})
	t.Run("postgres", func(t *testing.T) {
		fx := New(t)
		f(t, fx, fx.Postgres(t))
	})
}

// Verify checks lines, a whole log from its first record, as a mirror with f's
// pins and nothing else would: the order, every entry, and every receipt. It
// returns the state after them, and the number of the entry that authorized each
// line's receipt key.
func (f *Fixture) Verify(tb testing.TB, lines []did.Line) (*did.RegistryState, []int64) {
	tb.Helper()
	state, err := did.NewRegistryState(did.NetworkProd, f.Pins)
	require.NoError(tb, err)
	var (
		held   did.Held
		last   string
		keyNs  []int64
		signed = map[int64]int64{} // entry number -> the last seq its key signed
	)
	for _, l := range lines {
		require.Greater(tb, l.Seq(), held.Head, "seqs go up")
		var (
			keyN      int64
			createdAt string
		)
		if l.Op != nil {
			createdAt = l.Op.CreatedAt
			keyN, err = state.VerifyOperationReceipt(l.Op)
			require.NoError(tb, err, "the receipt at seq %d", l.Seq())
		} else {
			createdAt = l.Entry.CreatedAt
			at, err := did.ParseCreatedAt(createdAt)
			require.NoError(tb, err)
			held.SignedByKey = 0
			if key := l.Entry.Entry.Key; key != nil {
				if n, ok := state.ReceiptKeyN(*key, l.Seq()); ok {
					held.SignedByKey = signed[n]
				}
			}
			after, err := state.Next(&did.SignedEntry{Entry: l.Entry.Entry, Sigs: l.Entry.Sigs}, l.Seq(), at, held)
			require.NoError(tb, err, "entry %d at seq %d", l.Entry.Entry.N, l.Seq())
			keyN, err = did.VerifyEntryReceipt(state, after, l.Entry)
			require.NoError(tb, err, "the receipt of entry %d at seq %d", l.Entry.Entry.N, l.Seq())
			state = after
		}
		_, err := did.ParseCreatedAt(createdAt)
		require.NoError(tb, err)
		require.Greater(tb, createdAt, last, "createdAt goes up, at seq %d", l.Seq()) // one form, so text compares as time
		last, held.Head, signed[keyN] = createdAt, l.Seq(), l.Seq()
		keyNs = append(keyNs, keyN)
	}
	return state, keyNs
}
