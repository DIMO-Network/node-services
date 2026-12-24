package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/jackc/pgx/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Two processes on one database write to shared DIDs and to DIDs of their own.
// The whole log then has strictly rising times and receipts that verify, no
// write failed but for a lost race, and none did on a DID that only one writes.
func TestCreatedAtStrictlyIncreasesUnderConcurrentWriters(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		const writers, dids = 16, 20
		replicas := []store.Store{st, fx.Reopen(t, st, fx.Options())}
		var wg sync.WaitGroup
		for w := range writers {
			wg.Go(func() {
				replica := replicas[w%2]
				own := ""
				for _, i := range rand.Perm(dids) {
					req := genesis(i)
					req.CID = fmt.Sprintf("cid-%d-%d", w, i)
					if _, err := replica.AppendAfter(ctx, req); err != nil {
						assert.ErrorIs(t, err, store.ErrHeadChanged)
					}
					if i%4 == 0 {
						_, err := replica.AppendAfter(ctx, request(fmt.Sprintf("did:dimo:own%d", w), own, req.CID, classical()))
						assert.NoError(t, err, "nobody else writes this DID")
						own = req.CID
					}
				}
			})
		}
		wg.Wait()
		lines := wholeLog(t, st)
		assert.Len(t, lines, 1+dids+writers*dids/4, "one genesis for each shared DID")
		fx.Verify(t, lines)
	})
}

// A process whose clock and the store's are more than a second apart writes
// nothing. When they agree, and are behind the last record, the next one follows
// that by a microsecond.
func TestClockGuard(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		for _, off := range []time.Duration{2 * time.Second, -2 * time.Second} {
			shifted := fx.Reopen(t, st, with(fx.Options(), func(o *store.Options) {
				o.Now = func() time.Time { return time.Now().Add(off) }
			}))
			_, err := shifted.AppendAfter(ctx, genesis(1))
			assert.ErrorIs(t, err, store.ErrClockSkew, "%s", off)
			fork := *fx
			_, err = shifted.ApplyEntry(ctx, fork.Sign(did.KindSunset, value(time.Now()), nil, nil), false)
			assert.ErrorIs(t, err, store.ErrClockSkew, "%s", off)
			assert.Equal(t, int64(1), headSeq(t, st), "nothing was stored")
		}
		near := fx.Reopen(t, st, with(fx.Options(), func(o *store.Options) {
			o.Now = func() time.Time { return time.Now().Add(-500 * time.Millisecond) }
		}))
		began := storeNow(t, st).Truncate(time.Microsecond)
		first := write(t, near, genesis(1))
		assert.False(t, first.CreatedAt.Before(began), "the time is the store's")
		assert.Equal(t, first.CreatedAt, first.CreatedAt.Truncate(time.Microsecond))

		// Both clocks are right again, but the last record is from when they were
		// ahead.
		last := storeNow(t, st).Add(time.Hour).Truncate(time.Microsecond)
		ahead := genesis(2)
		require.NoError(t, replicate(ctx, st, sealed(t, fx.Receipt, first.Seq+5, ahead, last, nil), ahead, 1))
		assert.Equal(t, last.Add(time.Microsecond), write(t, st, genesis(3)).CreatedAt)
		assert.Equal(t, last.Add(2*time.Microsecond), apply(t, st, fx.Sign(did.KindSunset, value(last.Add(time.Hour)), nil, nil)).CreatedAt)
		fx.Verify(t, wholeLog(t, st))
	})
}

// The memory store's clock steps back, which Postgres' cannot be made to do.
func TestStoreClockStepsBack(t *testing.T) {
	fx := storetest.New(t)
	now := time.Now()
	st, err := store.NewMemoryStore(with(fx.Options(), func(o *store.Options) { o.Now = func() time.Time { return now } }))
	require.NoError(t, err)
	apply(t, st, fx.First)
	first := write(t, st, genesis(1))
	now = now.Add(-500 * time.Millisecond)
	assert.Equal(t, first.CreatedAt.Add(time.Microsecond), write(t, st, genesis(2)).CreatedAt)
}

// An operation passed its checks before the sunset, or before the controller
// moved on, and is stored after: the store judges it at the time it stamps.
func TestRecheckAtTheStampedTime(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		refused := func(req store.AppendRequest) error {
			t.Helper()
			before := headSeq(t, st)
			rec, err := st.AppendAfter(ctx, req)
			assert.Nil(t, rec)
			var r *store.Refused
			require.ErrorAs(t, err, &r)
			assert.Equal(t, before, headSeq(t, st), "nothing was stored")
			return err
		}

		// A transfer's time has drifted out of the skew.
		now := storeNow(t, st)
		write(t, st, request("did:dimo:car", "", "car1", signedBy(didkey.AlgES256, did.Operation{Type: did.OpTypeTransfer, EffectiveAt: value(now)})))
		drifted := signedBy(didkey.AlgES256, did.Operation{Type: did.OpTypeTransfer, EffectiveAt: value(now.Add(-did.MaxClockSkew - 2*time.Second))})
		assert.ErrorContains(t, refused(request("did:dimo:car", "car1", "car2", drifted)), "effectiveAt must be within")
		// Whether a tombstone has a time to check, only the head tells.
		end := request("did:dimo:car", "car1", "car2", signedBy(didkey.AlgES256, did.Operation{Type: did.OpTypeTombstone, EffectiveAt: drifted.EffectiveAt}))
		end.HeadControlled = true
		assert.ErrorContains(t, refused(end), "effectiveAt must be within")

		// The commitments open, and classical keys end, at the sunset.
		write(t, st, request("did:dimo:ctrl", "", "ctrl1", locked(fx)))
		take := reveal(fx, "did:dimo:car", "car1", "car2", "did:dimo:ctrl", "ctrl1")
		assert.ErrorIs(t, refused(take), did.ErrRevealBeforeSunset)
		apply(t, st, fx.Sign(did.KindSunset, value(now.Add(-time.Hour)), nil, nil))
		assert.ErrorIs(t, refused(genesis(1)), did.ErrClassicalAfterSunset)
		classicalEnd := did.Operation{RotationKeys: []string{"did:key:classical"}}
		assert.ErrorIs(t, refused(request("did:dimo:ctrl", "ctrl1", "ctrl2", signedBy(didkey.AlgMLDSA65, classicalEnd))), did.ErrNoPQPath)

		// The controller moves on.
		write(t, st, request("did:dimo:ctrl", "ctrl1", "ctrl2", locked(fx)))
		assert.ErrorIs(t, refused(take), did.ErrStaleControllerHead)
		assert.ErrorIs(t, refused(reveal(fx, "did:dimo:car", "car1", "car2", "did:dimo:nobody", "ctrl2")), did.ErrStaleControllerHead)
		write(t, st, reveal(fx, "did:dimo:car", "car1", "car2", "did:dimo:ctrl", "ctrl2"))
		fx.Verify(t, wholeLog(t, st))
	})
}

// A request that contradicts its operation is the caller's mistake, not a
// refusal of the operation: with the wrong class or without the controller, a
// rule would not run.
func TestRequestMustMatchItsOperation(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		apply(t, st, fx.Sign(did.KindSunset, value(time.Now().Add(-time.Hour)), nil, nil))
		write(t, st, request("did:dimo:ctrl", "", "ctrl1", locked(fx)))
		take := func() store.AppendRequest { return reveal(fx, "did:dimo:car", "", "car1", "did:dimo:ctrl", "ctrl0") }
		for name, edit := range map[string]func(*store.AppendRequest){
			"a classical signature as post-quantum": func(r *store.AppendRequest) { r.Op.Alg = didkey.AlgES256 },
			"no class":                              func(r *store.AppendRequest) { r.Class = "" },
			"no controller":                         func(r *store.AppendRequest) { r.Controller, r.ControllerHead = "", "" },
			"another controller":                    func(r *store.AppendRequest) { r.Controller = "did:dimo:other" },
			"another controller head":               func(r *store.AppendRequest) { r.ControllerHead = "ctrl1" },
			"no DID":                                func(r *store.AppendRequest) { r.DID = "" },
			"no CID":                                func(r *store.AppendRequest) { r.CID = "" },
			"no operation":                          func(r *store.AppendRequest) { r.Op = nil },
		} {
			req := take()
			edit(&req)
			_, err := st.AppendAfter(context.Background(), req)
			require.Error(t, err, name)
			var r *store.Refused
			assert.False(t, errors.As(err, &r), "%s: %v", name, err)
		}
		assert.Equal(t, int64(3), headSeq(t, st))
	})
}

// What Export serves verifies against Registry and against the log alone, and
// is what AppendAfter returned.
func TestReceiptVerifies(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		before := write(t, st, genesis(1))
		assert.Nil(t, before.PQSunset)
		sunset := value(time.Now().Add(time.Hour))
		apply(t, st, fx.Sign(did.KindSunset, sunset, nil, nil))
		op := request("did:dimo:a", "", "a1", signedBy(didkey.AlgMLDSA65, did.Operation{RotationKeys: []string{fx.Receipt2.DIDKey()},
			AlsoKnownAs: []string{"at://<é>\u2028", "a NUL \x00 is a character like any other"}, Services: map[string]did.Service{"b": {Type: "t"}, "a": {}}}))
		after := write(t, st, op)
		require.Equal(t, sunset, after.PQSunset)

		lines := wholeLog(t, st)
		require.Len(t, lines, 4)
		state, err := st.Registry(ctx)
		require.NoError(t, err)
		_, err = state.VerifyOperationReceipt(lines[3].Op)
		require.NoError(t, err)
		assert.Equal(t, after.Line(), *lines[3].Op)
		assert.Equal(t, before.Line(), *lines[1].Op)
		_, keyNs := fx.Verify(t, lines)
		assert.Equal(t, []int64{1, 1, 1, 1}, keyNs)

		log, err := st.GetLog(ctx, "did:dimo:a")
		require.NoError(t, err)
		require.Len(t, log, 1)
		assert.Equal(t, after, &log[0])
		latest, err := st.GetLatest(ctx, "did:dimo:a")
		require.NoError(t, err)
		assert.Equal(t, after, latest)
	})
}

// signerFunc runs something when it is asked to sign, or signs otherwise.
type signerFunc struct {
	didkey.Signer
	sign func(ctx context.Context, domain string, msg []byte) (string, error)
}

func (s signerFunc) SignDomain(ctx context.Context, domain string, msg []byte) (string, error) {
	return s.sign(ctx, domain, msg)
}

// A transaction that ends between the signature and the commit returns no
// record, so its receipt vouches for nothing anybody has, and leaves nothing.
func TestNoReceiptWithoutCommit(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		var end context.CancelFunc
		signed := 0
		dying := fx.Reopen(t, st, with(fx.Options(), func(o *store.Options) {
			o.ReceiptKey = signerFunc{fx.Receipt, func(ctx context.Context, domain string, msg []byte) (string, error) {
				defer end()
				signed++
				return fx.Receipt.SignDomain(ctx, domain, msg)
			}}
		}))
		fork := *fx
		entry := fork.Sign(did.KindSunset, value(time.Now()), nil, nil)
		for name, write := range map[string]func(context.Context) (bool, error){
			"an operation": func(ctx context.Context) (bool, error) {
				rec, err := dying.AppendAfter(ctx, genesis(1))
				return rec == nil, err
			},
			"an entry": func(ctx context.Context) (bool, error) {
				rec, err := dying.ApplyEntry(ctx, entry, false)
				return rec == nil, err
			},
		} {
			ctx, cancel := context.WithCancel(context.Background())
			end, signed = cancel, 0
			none, err := write(ctx)
			cancel()
			assert.ErrorIs(t, err, context.Canceled, name)
			assert.True(t, none, name)
			assert.Equal(t, 1, signed, name)
			assert.Len(t, wholeLog(t, st), 1, name)
		}
		write(t, st, genesis(1)) // the locks are free
		fx.Verify(t, wholeLog(t, st))
	})
}

// The four ways to store a record, each as a function of the store that writes it.
// st holds entry 1 and nothing else.
func recordWrites(t *testing.T, fx *storetest.Fixture, st store.Store) map[string]func(context.Context, store.Store) (stored bool, err error) {
	t.Helper()
	fork := *fx
	entry := fork.Sign(did.KindSunset, value(time.Now().Add(time.Hour)), nil, nil)
	op, at := genesis(1), storeNow(t, st).Add(time.Millisecond)
	line, entryLine := sealed(t, fx.Receipt, 9, op, at, nil), sealedEntry(t, fx.Receipt, 9, entry, at)
	return map[string]func(context.Context, store.Store) (bool, error){
		"AppendAfter": func(ctx context.Context, st store.Store) (bool, error) {
			rec, err := st.AppendAfter(ctx, op)
			return rec != nil, err
		},
		"ApplyEntry": func(ctx context.Context, st store.Store) (bool, error) {
			rec, err := st.ApplyEntry(ctx, entry, false)
			return rec != nil, err
		},
		"Replicate": func(ctx context.Context, st store.Store) (bool, error) {
			err := replicate(ctx, st, line, op, 1)
			return err == nil, err
		},
		"ReplicateEntry": func(ctx context.Context, st store.Store) (bool, error) {
			err := replicateEntry(ctx, st, entryLine)
			return err == nil, err
		},
	}
}

// The database refuses the commit itself, after every statement went well. The
// write must not say that it stored the record, nor give its receipt out.
func TestFailedCommitIsNoRecord(t *testing.T) {
	ctx := context.Background()
	const refuse = `
		CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused at commit'; END $$;
		CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON operations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse();
		CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON registry_entries DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse();
		CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON registry_freeze DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()`
	for _, name := range []string{"AppendAfter", "ApplyEntry", "Replicate", "ReplicateEntry"} {
		t.Run(name, func(t *testing.T) {
			fx := storetest.New(t)
			st := fx.Postgres(t)
			write := recordWrites(t, fx, st)[name]
			conn := connect(t, fx)
			_, err := conn.Exec(ctx, refuse)
			require.NoError(t, err)
			stored, err := write(ctx, st)
			assert.ErrorContains(t, err, "refused at commit")
			assert.False(t, stored)
			assert.Len(t, wholeLog(t, st), 1)

			_, err = conn.Exec(ctx, `DROP FUNCTION refuse CASCADE`)
			require.NoError(t, err)
			stored, err = write(ctx, st)
			require.NoError(t, err, "the same write, once the database takes it")
			assert.True(t, stored)
			fx.Verify(t, wholeLog(t, st))
		})
	}
	t.Run("SetFreeze", func(t *testing.T) {
		fx := storetest.New(t)
		st := fx.Postgres(t)
		_, err := connect(t, fx).Exec(ctx, refuse)
		require.NoError(t, err)
		assert.ErrorContains(t, st.SetFreeze(ctx, &store.Freeze{At: time.Now(), Reason: "r"}), "refused at commit")
		f, err := st.Freeze(ctx)
		require.NoError(t, err)
		assert.Nil(t, f)
	})
}

// A process stops in the middle of a write, as one does that is cut off from the
// network, with the locks that every other writer and the freeze wait for. The
// database takes them back. The write is lost, and its process can go on.
func TestStalledWriterLosesItsLocks(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"AppendAfter", "ApplyEntry", "Replicate", "ReplicateEntry"} {
		t.Run(name, func(t *testing.T) {
			fx := storetest.New(t)
			st := fx.Postgres(t)
			write := recordWrites(t, fx, st)[name]
			held, released := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(released) })
			var once sync.Once
			stall := func() { once.Do(func() { close(held); <-released }) }
			stalled := fx.Reopen(t, st, with(fx.Options(), func(o *store.Options) {
				if strings.HasPrefix(name, "Replicate") {
					// It signs nothing. It reads its clock under the lock.
					o.Now = func() time.Time { stall(); return time.Now() }
					return
				}
				o.ReceiptKey = signerFunc{fx.Receipt, func(ctx context.Context, domain string, msg []byte) (string, error) {
					stall()
					return fx.Receipt.SignDomain(ctx, domain, msg)
				}}
			}))
			t.Cleanup(release) // before the store is closed, which waits for the write
			stalled.(*store.PostgresStore).SetIdleTimeout(200 * time.Millisecond)
			lost := make(chan error, 1)
			go func() {
				stored, err := write(ctx, stalled)
				assert.False(t, stored)
				lost <- err
			}()
			<-held

			// The others wait for no longer than that.
			patience, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			rec, err := st.AppendAfter(patience, genesis(2))
			require.NoError(t, err)
			require.NoError(t, fx.Reopen(t, st, fx.Options()).SetFreeze(patience, &store.Freeze{At: time.Now(), Reason: "on call"}))

			release()
			require.Error(t, <-lost)
			assert.Equal(t, rec.Seq, headSeq(t, st), "nothing of the stalled write is stored")
			assert.Len(t, wholeLog(t, st), 2)
			_, err = stalled.AppendAfter(ctx, request("did:dimo:a", "", "a1", locked(fx)))
			require.NoError(t, err, "its process writes again")
			fx.Verify(t, wholeLog(t, st))
		})
	}
}

// A log that runs ahead of the clock stops the mirrors once it is five minutes
// ahead, so it is reported from the first second on.
func TestRunningAheadIsLogged(t *testing.T) {
	ctx := context.Background()
	fx := storetest.New(t)
	st := fx.Postgres(t)
	var logged bytes.Buffer
	loud, err := store.NewPostgresStore(ctx, fx.DSN, fx.Options(), zerolog.New(&logged))
	require.NoError(t, err)
	defer func() { _ = loud.Close() }()
	ahead := func(seq int64, by time.Duration) time.Time {
		t.Helper()
		last := storeNow(t, st).Add(by).Truncate(time.Microsecond)
		op := genesis(int(seq))
		require.NoError(t, replicate(ctx, st, sealed(t, fx.Receipt, seq, op, last, nil), op, 1))
		return last
	}

	write(t, loud, genesis(1))
	ahead(10, 900*time.Millisecond)
	write(t, loud, genesis(2))
	assert.Empty(t, logged.String(), "a small step back is no matter")

	last := ahead(20, time.Hour)
	for _, stamp := range []func() int64{
		func() int64 { return write(t, loud, genesis(3)).Seq },
		func() int64 { return apply(t, loud, fx.Sign(did.KindSunset, value(last.Add(time.Hour)), nil, nil)).Seq },
	} {
		logged.Reset()
		seq := stamp()
		last = last.Add(time.Microsecond)
		var line struct {
			Level, CreatedAt, Clock string
			Seq                     int64
		}
		require.NoError(t, json.Unmarshal(logged.Bytes(), &line), "one line: %s", logged.String())
		assert.Equal(t, "error", line.Level)
		assert.Equal(t, seq, line.Seq)
		assert.Equal(t, did.FormatCreatedAt(last), line.CreatedAt)
		clock, err := did.ParseCreatedAt(line.Clock)
		require.NoError(t, err)
		assert.WithinDuration(t, last.Add(-time.Hour), clock, time.Minute)
	}
}

// A receipt that no mirror could verify is not stored, whatever the signer says
// its key is.
func TestSignerThatSignsWithAnotherKeyWritesNothing(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		wrong := fx.Reopen(t, st, with(fx.Options(), func(o *store.Options) {
			o.ReceiptKey = signerFunc{fx.Receipt, fx.Receipt2.SignDomain}
		}))
		_, err := wrong.AppendAfter(context.Background(), genesis(1))
		assert.ErrorIs(t, err, did.ErrReceipt)
		_, err = wrong.ApplyEntry(context.Background(), fx.Sign(did.KindSunset, value(time.Now()), nil, nil), false)
		assert.ErrorIs(t, err, did.ErrReceipt)
		assert.Equal(t, int64(1), headSeq(t, st))
	})
}

// watched is fx for processes whose waits waiting can count. Their database
// sessions also have the strictest isolation that a write must work in, whatever
// the database's default is.
func watched(t *testing.T, fx *storetest.Fixture) (out *storetest.Fixture, waiting func(n int)) {
	t.Helper()
	ctx := context.Background()
	u, err := url.Parse(fx.DSN)
	require.NoError(t, err)
	q := u.Query()
	app := q.Get("search_path") + "_watched"
	q.Set("application_name", app)
	q.Set("default_transaction_isolation", "repeatable read")
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20") // pgx reads a + as itself
	w := *fx
	w.DSN = u.String()

	conn := connect(t, fx)
	return &w, func(n int) {
		t.Helper()
		require.Eventually(t, func() bool {
			var got int
			err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
				WHERE application_name = $1 AND wait_event_type = 'Lock'`, app).Scan(&got)
			return assert.NoError(t, err) && got == n
		}, 10*time.Second, 2*time.Millisecond, "%d processes never waited for a lock", n)
	}
}

// connect opens a plain connection to fx's schema.
func connect(t *testing.T, fx *storetest.Fixture) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), fx.DSN)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// turn is a write by a process with the options given.
type turn struct {
	opts  store.Options
	write func(st store.Store) error
}

// inTurn runs writes on Postgres that all wait for the seq-order lock at once,
// in the order given. Each one but the first has then begun its transaction
// before the one in front of it commits.
func inTurn(t *testing.T, fx *storetest.Fixture, writes ...turn) []error {
	t.Helper()
	ctx := context.Background()
	fx, waiting := watched(t, fx)
	tx, err := connect(t, fx).Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('did-directory:seq-order', 0))`)
	require.NoError(t, err)

	errs := make([]error, len(writes))
	var wg sync.WaitGroup
	for i, w := range writes {
		st := fx.Reopen(t, nil, w.opts)
		wg.Go(func() { errs[i] = w.write(st) })
		waiting(i + 1)
	}
	require.NoError(t, tx.Commit(ctx))
	wg.Wait()
	return errs
}

// Two processes, one database: a write that waited for another judges the log
// that the other left, not the one it saw when it began.
func TestWriteSeesWhatItWaitedFor(t *testing.T) {
	ctx := context.Background()
	keys := storetest.New(t)
	appending := func(req store.AppendRequest) turn {
		return turn{keys.Options(), func(st store.Store) error { return errOf(st.AppendAfter(ctx, req)) }}
	}
	applying := func(e did.SignedEntry) turn {
		return turn{keys.Options(), func(st store.Store) error { return errOf(st.ApplyEntry(ctx, e, false)) }}
	}
	start := func(t *testing.T) (*storetest.Fixture, store.Store) {
		fx := storetest.New(t)
		return fx, fx.Postgres(t)
	}

	t.Run("the time and the seq", func(t *testing.T) {
		fx, st := start(t)
		for _, err := range inTurn(t, fx, appending(genesis(1)), appending(genesis(2)), appending(genesis(3))) {
			require.NoError(t, err)
		}
		lines := wholeLog(t, st)
		require.Len(t, lines, 4)
		fx.Verify(t, lines)
	})
	t.Run("the sunset", func(t *testing.T) {
		fx, st := start(t)
		errs := inTurn(t, fx, applying(fx.Sign(did.KindSunset, value(time.Now()), nil, nil)), appending(genesis(1)))
		require.NoError(t, errs[0])
		assert.ErrorIs(t, errs[1], did.ErrClassicalAfterSunset)
		assert.Equal(t, int64(2), headSeq(t, st))
	})
	t.Run("the controller's head", func(t *testing.T) {
		fx, st := start(t)
		apply(t, st, fx.Sign(did.KindSunset, value(time.Now()), nil, nil))
		write(t, st, request("did:dimo:ctrl", "", "ctrl1", locked(fx)))
		errs := inTurn(t, fx, appending(request("did:dimo:ctrl", "ctrl1", "ctrl2", locked(fx))),
			appending(reveal(fx, "did:dimo:car", "", "car1", "did:dimo:ctrl", "ctrl1")))
		require.NoError(t, errs[0])
		assert.ErrorIs(t, errs[1], did.ErrStaleControllerHead)
	})
	t.Run("what a retired key signed", func(t *testing.T) {
		fx, st := start(t)
		apply(t, st, addReceipt2(fx))
		retire := applying(retireReceipt(fx, 2))
		retire.opts.ReceiptKey = fx.Receipt2
		errs := inTurn(t, fx, appending(genesis(1)), retire)
		require.NoError(t, errs[0])
		assert.ErrorIs(t, errs[1], did.ErrRegistryEntry)
	})
	t.Run("the receipt keys", func(t *testing.T) {
		fx, st := start(t)
		apply(t, st, addReceipt2(fx))
		retire := applying(retireReceipt(fx, 2))
		retire.opts.ReceiptKey = fx.Receipt2
		errs := inTurn(t, fx, retire, appending(genesis(1)))
		require.NoError(t, errs[0])
		assert.ErrorIs(t, errs[1], store.ErrReceiptKeyNotInForce)
	})
	t.Run("a replicated record", func(t *testing.T) {
		fx, st := start(t)
		op, other := genesis(1), genesis(2)
		at := storeNow(t, st).Add(time.Minute)
		replicating := func(line did.OpLine, req store.AppendRequest) turn {
			return turn{fx.MirrorOptions(), func(st store.Store) error { return replicate(ctx, st, line, req, 1) }}
		}
		// Three replicas, the last two fed other streams than the first.
		errs := inTurn(t, fx, replicating(sealed(t, fx.Receipt, 5, op, at, nil), op),
			replicating(sealed(t, fx.Receipt, 5, other, at, nil), other),
			replicating(sealed(t, fx.Receipt, 6, other, at, nil), other))
		require.NoError(t, errs[0])
		assert.ErrorIs(t, errs[1], store.ErrSeqOrder)
		assert.ErrorIs(t, errs[2], store.ErrSeqOrder, "its seq is free, but it was checked after the one before")
	})
}

// A copied database can lose its place in the sequence. The next record goes
// after the last one all the same, never into a gap below it.
func TestSequenceBehindTheLog(t *testing.T) {
	fx := storetest.New(t)
	st := fx.Postgres(t)
	op := genesis(1)
	require.NoError(t, replicate(context.Background(), st, sealed(t, fx.Receipt, 40, op, storeNow(t, st), nil), op, 1))
	_, err := connect(t, fx).Exec(context.Background(), `SELECT setval('operations_seq_seq', 7)`)
	require.NoError(t, err)

	assert.Equal(t, int64(41), write(t, st, genesis(2)).Seq)
	assert.Equal(t, int64(42), write(t, st, genesis(3)).Seq)
	fx.Verify(t, wholeLog(t, st))
}

// A database from before receipts is not opened: its records have none, and no
// mirror would take them. It is left as it was. An empty one is brought up to
// date.
func TestOldStoreRefused(t *testing.T) {
	ctx := context.Background()
	open := func(t *testing.T, rows int) (*pgx.Conn, *storetest.Fixture, error) {
		fx := storetest.New(t)
		fx.DSN = storetest.Schema(t)
		conn := connect(t, fx)
		_, err := conn.Exec(ctx, `CREATE TABLE operations (
			seq BIGSERIAL PRIMARY KEY, did TEXT NOT NULL, cid TEXT NOT NULL, operation JSONB NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(did, cid));
			CREATE INDEX idx_operations_did ON operations(did);
			CREATE INDEX idx_operations_seq ON operations(seq)`)
		require.NoError(t, err)
		for i := range rows {
			_, err = conn.Exec(ctx, `INSERT INTO operations (did, cid, operation) VALUES ('did:dimo:a', $1, '{"type":"plc_operation"}')`, fmt.Sprint(i))
			require.NoError(t, err)
		}
		st, err := store.NewPostgresStore(ctx, fx.DSN, fx.Options(), zerolog.Nop())
		if err == nil {
			t.Cleanup(func() { _ = st.Close() })
			apply(t, st, fx.First)
			write(t, st, genesis(1))
			fx.Verify(t, wholeLog(t, st))
		}
		return conn, fx, err
	}

	t.Run("with a record", func(t *testing.T) {
		conn, _, err := open(t, 1)
		require.Error(t, err)
		for _, word := range []string{"format", "receipts", "Reset", "entry 1"} {
			assert.Contains(t, err.Error(), word)
		}
		var rows, columns int
		require.NoError(t, conn.QueryRow(ctx, `SELECT count(*) FROM operations WHERE cid = '0'`).Scan(&rows))
		assert.Equal(t, 1, rows)
		require.NoError(t, conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
			WHERE table_name = 'operations' AND table_schema = current_schema()`).Scan(&columns))
		assert.Equal(t, 5, columns, "the table is as it was")
	})
	t.Run("empty", func(t *testing.T) {
		conn, fx, err := open(t, 0)
		require.NoError(t, err)
		// It is now the table that an empty database gets.
		var upgraded, fresh string
		const shape = `SELECT string_agg(concat_ws(' ', column_name, data_type, is_nullable, column_default), ', ' ORDER BY column_name)
			FROM information_schema.columns WHERE table_name = 'operations' AND table_schema = current_schema()`
		require.NoError(t, conn.QueryRow(ctx, shape).Scan(&upgraded))
		other := storetest.New(t)
		other.Postgres(t)
		require.NoError(t, connect(t, other).QueryRow(ctx, shape).Scan(&fresh))
		assert.Equal(t, fresh, upgraded)
		assert.NotContains(t, strings.ToLower(upgraded), "now()", "createdAt is never the database's to fill in")
		fx.Reopen(t, nil, fx.Options()) // opens again
	})
}

// Processes that start at once on an empty database all open.
func TestConcurrentFirstStart(t *testing.T) {
	fx := storetest.New(t)
	fx.DSN = storetest.Schema(t)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			st, err := store.NewPostgresStore(context.Background(), fx.DSN, fx.Options(), zerolog.Nop())
			if assert.NoError(t, err) {
				_ = st.Close()
			}
		})
	}
	wg.Wait()
}
