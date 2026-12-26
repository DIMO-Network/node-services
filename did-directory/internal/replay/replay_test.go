package replay_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/replay"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	ctx   = context.Background()
	start = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
)

// receiver applies lines to a store of its own, on a clock that the test sets.
type receiver struct {
	t  *testing.T
	fx *storetest.Fixture
	st store.Store
	*replay.Applier
	now time.Time
}

func newReceiver(t *testing.T, fx *storetest.Fixture, wrap func(store.Store) store.Store) *receiver {
	t.Helper()
	mem, err := store.NewMemoryStore(fx.MirrorOptions())
	require.NoError(t, err)
	r := &receiver{t: t, fx: fx, st: mem, now: start.Add(time.Hour)}
	st := r.st
	if wrap != nil {
		st = wrap(st)
	}
	r.Applier = replay.New(st, did.NetworkProd, 0, func() time.Time { return r.now })
	return r
}

// next applies l to the store as it is.
func (r *receiver) next(l did.Line) error {
	r.t.Helper()
	return r.Apply(ctx, r.head(), l)
}

func (r *receiver) apply(lines ...did.Line) {
	r.t.Helper()
	for _, l := range lines {
		require.NoError(r.t, r.next(l), "seq %d", l.Seq())
	}
}

func (r *receiver) head() int64 {
	r.t.Helper()
	seq, err := r.st.HeadSeq(ctx)
	require.NoError(r.t, err)
	return seq
}

// refuses checks that l is refused for good, by the rule want, and not stored.
func (r *receiver) refuses(l did.Line, want error, msg ...any) {
	r.t.Helper()
	before := r.head()
	err := r.next(l)
	var refusal *replay.Refusal
	require.ErrorAs(r.t, err, &refusal, msg...)
	assert.ErrorIs(r.t, err, want, msg...)
	assert.Equal(r.t, l.Seq(), refusal.Seq, msg...)
	assert.Contains(r.t, refusal.Err.Error(), want.Error(), msg...)
	if l.Op != nil {
		assert.Equal(r.t, l.Op.DID, refusal.DID, msg...)
		assert.Equal(r.t, l.Op.CID, refusal.CID, msg...)
	}
	assert.Equal(r.t, before, r.head(), msg...)
}

// edited is l with a change, and the receipt it had.
func edited(l did.Line, edit func(*did.OpLine)) did.Line {
	op := *l.Op
	edit(&op)
	return did.Line{Op: &op}
}

// A line that is wrong in every way is refused for its createdAt first, then for
// its place, then for its receipt, and only one that a receipt key vouches for is
// held to the rules. One from the future waits before anything looks at who
// vouches for it.
func TestChecksInOrder(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, start)
	locked, dk := optest.NewPQSigner(t)
	classical, classicalDK := optest.NewSigner(t)
	head := log.Person(locked, dk, nil)
	log.Person(classical, classicalDK, &head) // no classical key changes a locked DID
	r := newReceiver(t, fx, nil)
	r.apply(log.Lines[:2]...)

	bad := log.Lines[2]
	at := func(when time.Time) did.Line {
		return edited(bad, func(l *did.OpLine) { l.CreatedAt = did.FormatCreatedAt(when) })
	}
	r.refuses(edited(bad, func(l *did.OpLine) { l.CreatedAt = "2020-01-01T00:00:00Z" }), did.ErrCreatedAtFormat)
	last, err := did.ParseCreatedAt(head.CreatedAt)
	require.NoError(t, err)
	r.refuses(at(last), did.ErrCreatedAtOrder)
	r.refuses(at(last.Add(-time.Hour)), did.ErrCreatedAtOrder)
	err = r.next(at(r.now.Add(time.Hour)))
	assert.ErrorIs(t, err, did.ErrCreatedAtFuture)
	r.refuses(at(last.Add(time.Minute)), did.ErrReceipt)
	r.refuses(bad, did.ErrClassicalOnLocked)
}

// A record up to five minutes ahead of this process's clock is taken. One that is
// further ahead waits, whichever kind it is, and nothing of it is stored.
func TestFutureRecordWaits(t *testing.T) {
	fx := storetest.New(t)
	key, dk := optest.NewSigner(t)
	log := fx.Log(t, start)
	log.Person(key, dk, nil)
	log.Entry(fx.Sign(did.KindSunset, storetest.Ptr("2030-01-01T00:00:00Z"), nil, nil))
	r := newReceiver(t, fx, nil)
	for i, l := range log.Lines {
		at, err := did.ParseCreatedAt(l.CreatedAt())
		require.NoError(t, err)
		r.now = at.Add(-5*time.Minute - time.Microsecond)
		for range 2 {
			err = r.next(l)
			require.ErrorIs(t, err, did.ErrCreatedAtFuture)
			var refusal *replay.Refusal
			assert.NotErrorAs(t, err, &refusal, "a pause is no refusal")
			assert.Equal(t, int64(i), r.head())
		}
		r.now = at.Add(-5 * time.Minute)
		r.apply(l)
	}
}

// A receipt key vouches for the CID on the line. That it is the operation's is
// checked apart: readers compare a CID with a prev, and the DID's next operation
// would hang on the wrong one.
func TestTheCIDIsTheOperations(t *testing.T) {
	fx := storetest.New(t)
	key, dk := optest.NewSigner(t)
	log := fx.Log(t, start)
	one := log.Person(key, dk, nil)
	two := log.Person(key, dk, &one)
	r := newReceiver(t, fx, nil)
	r.apply(log.Lines[:2]...)
	r.refuses(storetest.Seal(t, fx.Receipt, edited(log.Lines[2], func(l *did.OpLine) { l.CID = one.CID })), did.ErrReceipt)
	r.apply(log.Lines[2])
	latest, err := r.st.GetLatest(ctx, one.DID)
	require.NoError(t, err)
	assert.Equal(t, two.CID, latest.CID)
}

// faulty is a store whose reads can fail, or let another process write first.
type faulty struct {
	store.Store
	on map[string]func() error // by the method's name, called once
}

func (f *faulty) hit(method string) error {
	do := f.on[method]
	if do == nil {
		return nil
	}
	delete(f.on, method)
	return do()
}

func (f *faulty) HeadSeq(ctx context.Context) (int64, error) {
	if err := f.hit("HeadSeq"); err != nil {
		return 0, err
	}
	return f.Store.HeadSeq(ctx)
}

func (f *faulty) Export(ctx context.Context, after int64, limit int) ([]did.Line, error) {
	if err := f.hit("Export"); err != nil {
		return nil, err
	}
	return f.Store.Export(ctx, after, limit)
}

func (f *faulty) Registry(ctx context.Context) (*did.RegistryState, error) {
	if err := f.hit("Registry"); err != nil {
		return nil, err
	}
	return f.Store.Registry(ctx)
}

func (f *faulty) Exists(ctx context.Context, d string) (bool, error) {
	if err := f.hit("Exists"); err != nil {
		return false, err
	}
	return f.Store.Exists(ctx, d)
}

func (f *faulty) GetLatest(ctx context.Context, d string) (*store.OperationRecord, error) {
	if err := f.hit("GetLatest"); err != nil {
		return nil, err
	}
	return f.Store.GetLatest(ctx, d)
}

func (f *faulty) GetLog(ctx context.Context, d string) ([]store.OperationRecord, error) {
	if err := f.hit("GetLog"); err != nil {
		return nil, err
	}
	return f.Store.GetLog(ctx, d)
}

func (f *faulty) LogSize(ctx context.Context, d string) (int, int64, error) {
	if err := f.hit("LogSize"); err != nil {
		return 0, 0, err
	}
	return f.Store.LogSize(ctx, d)
}

func (f *faulty) Head(ctx context.Context, d string) (*did.Operation, string, bool, error) {
	if err := f.hit("Head"); err != nil {
		return nil, "", false, err
	}
	return f.Store.Head(ctx, d)
}

func (f *faulty) Replicate(ctx context.Context, line did.OpLine, req store.AppendRequest, after, n int64) error {
	if err := f.hit("Replicate"); err != nil {
		return err
	}
	return f.Store.Replicate(ctx, line, req, after, n)
}

func (f *faulty) ReplicateEntry(ctx context.Context, line did.EntryLine, after int64) error {
	if err := f.hit("ReplicateEntry"); err != nil {
		return err
	}
	return f.Store.ReplicateEntry(ctx, line, after)
}

// faultyReceiver is a receiver whose Applier meets the faults that the test puts
// in the map.
func faultyReceiver(t *testing.T, fx *storetest.Fixture) (*receiver, map[string]func() error) {
	on := map[string]func() error{}
	return newReceiver(t, fx, func(st store.Store) store.Store { return &faulty{st, on} }), on
}

// noVerdict checks that err says nothing about a record.
func noVerdict(t *testing.T, err error, msg ...any) {
	t.Helper()
	var refusal *replay.Refusal
	assert.Error(t, err, msg...)
	assert.NotErrorAs(t, err, &refusal, msg...)
	_, rejected := handlers.IsRejection(err)
	assert.False(t, rejected, msg...)
	for _, rule := range []error{did.ErrReceipt, did.ErrReceiptRevoked, did.ErrCreatedAtOrder, did.ErrCreatedAtFormat, did.ErrCreatedAtFuture,
		did.ErrRegistryEntry, did.ErrSunsetChange, did.ErrStaleControllerHead, did.ErrClassicalOnLocked} {
		assert.NotErrorIs(t, err, rule, msg...)
	}
}

// A store that cannot be read says nothing about the record: not even the
// controller's head, whose keys are the ones that signed. The same record is
// good at the next try.
func TestAFailedReadIsNoVerdict(t *testing.T) {
	down := errors.New("connection refused")
	fx := storetest.New(t)
	log := fx.Log(t, start)
	log.RevealedCar()
	r, on := faultyReceiver(t, fx)
	for i, l := range log.Lines {
		methods := []string{"HeadSeq", "ReplicateEntry"}
		if l.Op != nil {
			methods = []string{"HeadSeq", "Registry", "Exists", "Replicate"}
		}
		if i == len(log.Lines)-1 {
			methods = append(methods, "GetLatest", "Head", "LogSize", "GetLog")
		}
		for _, method := range methods {
			on[method] = func() error { return down }
			err := r.next(l)
			assert.ErrorIs(t, err, down, "seq %d, %s", l.Seq(), method)
			assert.NotErrorIs(t, err, replay.ErrOvertaken)
			noVerdict(t, err, method)
			assert.Empty(t, on, method)
		}
		r.apply(l)
	}

	// An Applier that starts on a store that holds records.
	again := replay.New(&faulty{r.st, on}, did.NetworkProd, 0, nil)
	on["Export"] = func() error { return down }
	_, _, err := again.End(ctx)
	assert.ErrorIs(t, err, down)
	seq, at, err := again.End(ctx)
	require.NoError(t, err)
	assert.Equal(t, r.head(), seq)
	assert.Equal(t, log.At(), at)
}

// A refusal stands only once the store was read again. While that fails nobody
// knows whether the record or a race was at fault.
func TestARefusalNeedsTheSecondRead(t *testing.T) {
	down := errors.New("connection refused")
	fx := storetest.New(t)
	key, dk := optest.NewSigner(t)
	log := fx.Log(t, start)
	log.Person(key, dk, nil)
	r, on := faultyReceiver(t, fx)
	r.apply(log.Lines[0])
	bad := edited(log.Lines[1], func(l *did.OpLine) { l.Receipt = "" })
	on["Registry"] = func() error { // after the first read of the head
		on["HeadSeq"] = func() error { return down }
		return nil
	}
	err := r.next(bad)
	assert.ErrorIs(t, err, down)
	noVerdict(t, err)
	r.refuses(bad, did.ErrReceipt)
}

// The stored entries do not fit this process's root keys. That is no fault of the
// record that comes next, of either kind.
func TestUnfitEntriesAreNoVerdict(t *testing.T) {
	fx := storetest.New(t)
	key, dk := optest.NewSigner(t)
	log := fx.Log(t, start)
	log.Person(key, dk, nil)
	entry := log.Entry(fx.Sign(did.KindSunset, storetest.Ptr("2030-01-01T00:00:00Z"), nil, nil))
	entry.Seq = 2
	r, on := faultyReceiver(t, fx)
	r.apply(log.Lines[0])
	unfit := func() error { return store.ErrEntriesUnfit }
	on["Registry"], on["ReplicateEntry"] = unfit, unfit
	for _, l := range []did.Line{log.Lines[1], storetest.Seal(t, fx.Receipt, did.Line{Entry: &entry})} {
		err := r.next(l)
		assert.ErrorIs(t, err, store.ErrEntriesUnfit)
		noVerdict(t, err)
	}
	assert.Empty(t, on)
	r.apply(log.Lines[1])
}

// Another replica stores the record and the ones after it, between any two reads
// of this one. What this one read is then of two states, and a good record can
// look like a bad one. It is never refused, and the replica goes on from the
// store.
func TestARaceIsNoVerdict(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, start)
	log.RevealedCar()
	key, dk := optest.NewPQSigner(t)
	log.Entry(fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt2.DIDKey()), nil))
	log.Key = fx.Receipt2
	lastByOld := int64(len(log.Lines))
	log.Entry(fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt.DIDKey()), &lastByOld))
	own := log.Person(key, dk, nil)
	log.Person(key, dk, &own)

	race := func(t *testing.T, i, until int, method string) {
		r, on := faultyReceiver(t, fx)
		other := replay.New(r.st, did.NetworkProd, 0, func() time.Time { return r.now })
		write := func(lines []did.Line) {
			for _, l := range lines {
				require.NoError(t, other.Apply(ctx, l.Seq()-1, l))
			}
		}
		write(log.Lines[:i])
		on[method] = func() error { write(log.Lines[i:until]); return nil }
		err := r.next(log.Lines[i])
		require.Empty(t, on, "%s is not called", method)
		require.ErrorIs(t, err, replay.ErrOvertaken, "%s, up to %d", method, until)
		noVerdict(t, err)
		if method == "Registry" {
			r.apply(log.Lines[until:]...)
			assert.Equal(t, int64(len(log.Lines)), r.head())
		}
	}
	ofEntry := []string{"HeadSeq", "ReplicateEntry"}
	ofGenesis := []string{"HeadSeq", "Registry", "Exists", "Replicate"}
	ofUpdate := append(ofGenesis[:4:4], "GetLatest", "LogSize", "GetLog")
	for i, methods := range map[int][]string{3: ofEntry, 4: append(ofUpdate, "Head"), 6: ofEntry, 7: ofGenesis, 8: ofUpdate} {
		t.Run(fmt.Sprintf("seq %d", i+1), func(t *testing.T) {
			t.Parallel()
			for _, method := range methods {
				race(t, i, i+1, method)
				race(t, i, len(log.Lines), method)
			}
		})
	}

	// Here the other one stores an entry that this one was not sent, and not the
	// record.
	r, on := faultyReceiver(t, fx)
	r.apply(log.Lines[:5]...)
	on["Replicate"] = func() error { return r.st.ReplicateEntry(ctx, *log.Lines[5].Entry, 5) }
	l := storetest.Seal(t, fx.Receipt, log.Lines[7])
	err := r.next(l)
	assert.ErrorIs(t, err, replay.ErrOvertaken)
	noVerdict(t, err)
	r.apply(l)
}

// The caller goes on from where it knows the store to end. If the store ends
// earlier, records are missing, and the next one must not hide that. If it ends
// later, somebody else wrote to it.
func TestApplyGoesOnFromTheRecordBefore(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, start)
	log.RevealedCar()
	key, dk := optest.NewPQSigner(t)
	log.Person(key, dk, nil)
	for i, l := range log.Lines {
		r := newReceiver(t, fx, nil)
		r.apply(log.Lines[:i]...)
		for _, after := range []int64{int64(i) - 1, int64(i) + 1, int64(i) + 5} {
			err := r.Apply(ctx, after, l)
			require.ErrorIs(t, err, replay.ErrOvertaken, "seq %d after %d", l.Seq(), after)
			noVerdict(t, err)
			assert.Equal(t, int64(i), r.head())
		}
		require.NoError(t, r.Apply(ctx, int64(i), l))
	}
}

// A receiptRecovery retires every receipt key at its lastSeq. What the old key
// signed up to there verifies for good, and nothing after it does.
func TestOldReceiptKeyAroundARecovery(t *testing.T) {
	fx := storetest.New(t)
	key, dk := optest.NewSigner(t)
	log := fx.Log(t, start)
	one := log.Person(key, dk, nil)
	end := int64(len(log.Lines))
	signedAt := log.At().Format("2006-01-02T15:04:05Z")
	log.Key = fx.Receipt2
	log.Entry(fx.Sign(did.KindReceiptRecovery, &signedAt, storetest.Ptr(fx.Receipt2.DIDKey()), &end))
	log.Person(key, dk, &one)

	r := newReceiver(t, fx, nil)
	r.apply(log.Lines[:3]...)
	r.refuses(storetest.Seal(t, fx.Receipt, log.Lines[3]), did.ErrReceiptRevoked)
	r.apply(log.Lines[3])

	// A record that the old key signed after that end voids the entry, for
	// whoever holds the record.
	r = newReceiver(t, fx, nil)
	r.apply(log.Lines[:2]...)
	late := edited(log.Lines[3], func(l *did.OpLine) { l.Seq = 3 })
	r.apply(storetest.Seal(t, fx.Receipt, late))
	entry := *log.Lines[2].Entry
	entry.Seq = 4
	entry.CreatedAt = did.FormatCreatedAt(log.At().Add(time.Second))
	r.refuses(storetest.Seal(t, fx.Receipt2, did.Line{Entry: &entry}), did.ErrRegistryEntry)
}

func copyOf(fx *storetest.Fixture, entries []did.EntryLine, logs ...[]did.OpLine) (*store.MemoryStore, error) {
	return replay.VerifiedCopy(ctx, fx.MirrorOptions(), 0, func() time.Time { return start.Add(time.Hour) }, entries, logs...)
}

// A copy of two DIDs' logs goes together by seq, whichever log comes first, and
// holds the very lines it was given and no other DID's.
func TestVerifiedCopyMergesTheLogs(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, start)
	key, dk := optest.NewSigner(t)
	log.Person(key, dk, nil) // no part of the copy
	car, controller := log.RevealedCar()

	for _, logs := range [][][]did.OpLine{{log.Of(car.DID), log.Of(controller)}, {log.Of(controller), log.Of(car.DID)}} {
		st, err := copyOf(fx, log.Entries(), logs...)
		require.NoError(t, err)
		got, err := st.Export(ctx, 0, 100)
		require.NoError(t, err)
		want, err := json.Marshal(append(log.Lines[:1:1], log.Lines[2:]...))
		require.NoError(t, err)
		text, err := json.Marshal(got)
		require.NoError(t, err)
		assert.Equal(t, string(want), string(text))
	}

	for name, logs := range map[string][][]did.OpLine{
		"without the controller's log": {log.Of(car.DID)},
		"with a log twice":             {log.Of(car.DID), log.Of(controller), log.Of(controller)},
		"without the genesis":          {log.Of(car.DID)[1:], log.Of(controller)},
	} {
		st, err := copyOf(fx, log.Entries(), logs...)
		assert.Error(t, err, name)
		assert.NotErrorIs(t, err, replay.ErrOvertaken, name)
		assert.Nil(t, st, name)
	}
	_, err := copyOf(fx, log.Entries()[:1], log.Of(car.DID), log.Of(controller))
	assert.ErrorIs(t, err, did.ErrReceipt, "without the sunset that the receipts name")
}

// An operation that a retired key signed after its last honest record looks good
// where it stands. The entry that retires the key comes later in the log, and is
// applied all the same.
func TestVerifiedCopyAppliesTheEntriesAfterTheLog(t *testing.T) {
	fx := storetest.New(t)
	key, dk := optest.NewSigner(t)
	log := fx.Log(t, start)
	log.Entry(fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt2.DIDKey()), nil))
	op := log.Person(key, dk, nil)
	log.Key = fx.Receipt2
	honest := *fx
	log.Entry(honest.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt.DIDKey()), storetest.Ptr(op.Seq)))
	_, err := copyOf(fx, log.Entries(), log.Of(op.DID))
	require.NoError(t, err)

	log.Lines = log.Lines[:3]
	log.Entry(fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt.DIDKey()), storetest.Ptr(op.Seq-1)))
	_, err = copyOf(fx, log.Entries(), log.Of(op.DID))
	assert.ErrorIs(t, err, did.ErrRegistryEntry)
}

// The checks are those of a mirror: the clock and the order among them. A copy
// that would hold part of what it was given is none.
func TestVerifiedCopyIsWholeOrNothing(t *testing.T) {
	fx := storetest.New(t)
	key, dk := optest.NewSigner(t)
	log := fx.Log(t, start)
	one := log.Person(key, dk, nil)
	log.Person(key, dk, &one)
	mirror := fx.MirrorOptions()
	copyAt := func(ctx context.Context, now time.Time, log []did.OpLine, entries []did.EntryLine) error {
		st, err := replay.VerifiedCopy(ctx, mirror, 0, func() time.Time { return now }, entries, log)
		if err != nil {
			assert.Nil(t, st)
		}
		return err
	}
	ops, now := log.Of(one.DID), log.At()
	require.NoError(t, copyAt(ctx, now, ops, log.Entries()))
	assert.ErrorIs(t, copyAt(ctx, now.Add(-5*time.Minute-time.Microsecond), ops, log.Entries()), did.ErrCreatedAtFuture)
	early := storetest.Seal(t, fx.Receipt, edited(log.Lines[2], func(l *did.OpLine) { l.CreatedAt = one.CreatedAt })).Op
	assert.ErrorIs(t, copyAt(ctx, now, []did.OpLine{ops[0], *early}, log.Entries()), did.ErrCreatedAtOrder)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	assert.ErrorIs(t, copyAt(ended, now, ops, log.Entries()), context.Canceled)
	mirror.RootPins = nil
	assert.Error(t, copyAt(ctx, now, ops, log.Entries()))
}

// manyEntries is a log of n entries.
func manyEntries(tb testing.TB, n int) (*storetest.Fixture, []did.EntryLine) {
	tb.Helper()
	fx := storetest.New(tb)
	log := fx.Log(tb, start)
	for i := 1; i < n; i++ {
		value := start.AddDate(1, 0, i).Format("2006-01-02T15:04:05Z")
		log.Entry(fx.Sign(did.KindSunset, &value, nil, nil))
	}
	return fx, log.Entries()
}

// A mirror makes such a copy for each read of a DID that it does not hold, with every
// entry there has ever been. What that costs grows with their number and no faster. The
// allocations tell, and unlike the time they are nearly the same in each run.
func TestVerifiedCopyJudgesNoEntryOverAndOver(t *testing.T) {
	cost := func(n int) float64 {
		fx, entries := manyEntries(t, n)
		return testing.AllocsPerRun(1, func() {
			_, err := copyOf(fx, entries)
			require.NoError(t, err)
		})
	}
	ten, forty := cost(10), cost(40)
	assert.Less(t, forty, 5*ten, "four times as many entries: %.0f and %.0f allocations", ten, forty)
}

func BenchmarkVerifiedCopyOfEntries(b *testing.B) {
	for _, n := range []int{40, 160} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			fx, entries := manyEntries(b, n)
			for b.Loop() {
				_, err := copyOf(fx, entries)
				require.NoError(b, err)
			}
		})
	}
}
