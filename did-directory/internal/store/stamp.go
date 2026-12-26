package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// What a write decides, whichever store it is for. A store takes its locks and
// reads a moment. For an operation it then calls admit, takes the next seq, and
// calls seal; for an entry stamp, the next seq, next, and sealEntry. It stores
// what they return in the same transaction, so nothing they were told can have
// changed.
//
// A mirror stops for good at a record that should not have been let through. So
// nothing here rests on what a caller read before it held the locks.

// maxClockGap is how far the store's clock and this process's may be apart.
// Past it one of them is wrong, and a time it stamped would stay in the log.
const maxClockGap = time.Second

// moment is the end of the log as a write finds it. It is read after the
// seq-order lock is taken, and nothing else writes until that is released.
type moment struct {
	clock time.Time // the store's clock
	pod   time.Time // this process's, read as soon as clock was there
	head  int64     // the highest seq of any record, 0 if there is none
	last  time.Time // the latest createdAt of any record, zero if there is none

	frozen bool // whether a Freeze is set
	*folded
}

// stamp returns the createdAt of the next record: the store's clock, or the
// first microsecond after the last record if the clock is not past that.
func (m *moment) stamp() (time.Time, error) {
	at := m.clock.UTC().Truncate(time.Microsecond)
	if gap := at.Sub(m.pod).Abs(); gap > maxClockGap {
		return time.Time{}, fmt.Errorf("%w: by %s", ErrClockSkew, gap)
	}
	if next := m.last.UTC().Add(time.Microsecond); !m.last.IsZero() && at.Before(next) {
		at = next
	}
	return at, nil
}

// after reads the createdAt of a replicated record, which must be later than
// that of every record the store holds.
func (m *moment) after(createdAt string) (time.Time, error) {
	at, err := did.ParseCreatedAt(createdAt)
	if err != nil {
		return time.Time{}, err
	}
	if !m.last.IsZero() && !at.After(m.last) {
		return time.Time{}, fmt.Errorf("%w: %s, after %s", did.ErrCreatedAtOrder, createdAt, did.FormatCreatedAt(m.last))
	}
	return at, nil
}

// follows checks that the record at seq, which was checked after the one at seq
// after, is the next one at m.
func (m *moment) follows(seq, after int64) error {
	if seq <= m.head || after != m.head {
		return fmt.Errorf("%w: seq %d was checked after %d, the store is at %d", ErrSeqOrder, seq, after, m.head)
	}
	return nil
}

// replicated checks line, an operation of the central registry, as the next
// record at m, and returns it and the number of the entry that authorized its
// receipt key.
//
// What another process sharing the store can cause, or a failover of the store,
// comes first. A record that another process has just stored here is also behind in
// time, and one that was checked under the entry before last may have the wrong
// sunset, but neither is a fault of the record, and a mirror stops for good at one
// that is.
func (m *moment) replicated(line *did.OpLine, req *AppendRequest, after, entryN int64, controllerHead string) (*OperationRecord, int64, error) {
	if err := m.follows(line.Seq, after); err != nil {
		return nil, 0, err
	}
	if n := m.state.N(); n != entryN {
		return nil, 0, fmt.Errorf("%w: checked under entry %d, the store is at %d", ErrEntryMoved, entryN, n)
	}
	at, err := m.after(line.CreatedAt)
	if err != nil {
		return nil, 0, err
	}
	keyN, err := m.state.VerifyOperationReceipt(line)
	if err != nil {
		return nil, 0, err
	}
	if err := req.recheck(at, m.state.Sunset(), controllerHead); err != nil {
		return nil, 0, err
	}
	return &OperationRecord{DID: line.DID, CID: line.CID, Operation: line.Operation, CreatedAt: at,
		Seq: line.Seq, PQSunset: line.PQSunset, Receipt: line.Receipt}, keyN, nil
}

// replicatedEntry is replicated for a registry entry.
func (m *moment) replicatedEntry(ctx context.Context, r records, line *did.EntryLine, checkedAfter int64) (*EntryRecord, int64, error) {
	if err := m.follows(line.Seq, checkedAfter); err != nil {
		return nil, 0, err
	}
	at, err := m.after(line.CreatedAt)
	if err != nil {
		return nil, 0, err
	}
	rec := &EntryRecord{Seq: line.Seq, Entry: did.SignedEntry{Entry: line.Entry, Sigs: line.Sigs}, CreatedAt: at, Receipt: line.Receipt}
	after, err := next(ctx, r, m.state, &rec.Entry, line.Seq, at)
	if err != nil {
		return nil, 0, err
	}
	keyN, err := did.VerifyEntryReceipt(m.state, after, line)
	if err != nil {
		return nil, 0, err
	}
	return rec, keyN, nil
}

// check refuses a request that contradicts its operation. The store acts on
// what the request says, so a slip here would switch off a rule. It is the
// caller's mistake and says nothing about the operation.
func (r *AppendRequest) check() error {
	if r.Op == nil || r.DID == "" || r.CID == "" {
		return errors.New("append: no operation, DID or CID")
	}
	if err := r.Class.CheckAlg(r.Op.Alg); err != nil {
		return fmt.Errorf("append: %w", err)
	}
	var controller, head string
	if c := r.Op.ControlReveal; c != nil {
		controller, head = c.Controller, c.ControllerHead
	}
	if r.Controller != controller || r.ControllerHead != head {
		return errors.New("append: the controller is not the one the operation names")
	}
	return nil
}

// recheck runs the checks that depend on the time or on another DID again, for
// an operation that is stored with createdAt at. controllerHead is the head of
// req.Controller, "" if the store does not hold it.
func (r *AppendRequest) recheck(at time.Time, sunset *time.Time, controllerHead string) error {
	if err := did.CheckAtTime(r.Op, r.Class, r.HeadControlled, at, sunset); err != nil {
		return &Refused{err}
	}
	if r.Controller != "" && r.ControllerHead != controllerHead {
		return &Refused{did.ErrStaleControllerHead}
	}
	return nil
}

// admit decides whether the store takes req's operation at m, and returns the
// createdAt it was judged at.
func (m *moment) admit(req *AppendRequest, controllerHead string) (time.Time, error) {
	if m.gate != nil {
		return time.Time{}, m.gate
	}
	if m.frozen && req.Class == did.SignerClassical {
		return time.Time{}, ErrClassicalFrozen
	}
	at, err := m.stamp()
	if err != nil {
		return time.Time{}, err
	}
	return at, req.recheck(at, m.state.Sunset(), controllerHead)
}

// errNoReceiptKey is what a store without a key answers. A mirror has none, and
// nothing that runs there writes.
var errNoReceiptKey = fmt.Errorf("%w: this process has none", ErrReceiptKeyNotInForce)

// seal makes the record of req's operation at seq and signs its receipt. keyN
// is the number of the entry that authorized the receipt key.
//
// It then verifies the receipt as a mirror will. A signer that returned another
// key's signature, or a corrupt one, would otherwise stop every mirror at this
// record.
func (o *Options) seal(ctx context.Context, req *AppendRequest, state *did.RegistryState, seq int64, at time.Time) (rec *OperationRecord, keyN int64, err error) {
	if _, ok := state.ReceiptKeyN(o.ReceiptKey.DIDKey(), seq); !ok {
		return nil, 0, fmt.Errorf("%w: seq %d", ErrReceiptKeyNotInForce, seq)
	}
	rec = &OperationRecord{DID: req.DID, CID: req.CID, Operation: *req.Op, CreatedAt: at, Seq: seq, PQSunset: state.SunsetValue()}
	line := rec.Line()
	msg, err := did.OperationReceiptMessage(line.Seq, line.DID, line.CID, line.Operation.Sig, line.CreatedAt, line.PQSunset)
	if err != nil {
		return nil, 0, err
	}
	if line.Receipt, err = o.ReceiptKey.SignDomain(ctx, didkey.DomainReceipt, msg); err != nil {
		return nil, 0, fmt.Errorf("sign the receipt: %w", err)
	}
	if keyN, err = state.VerifyOperationReceipt(&line); err != nil {
		return nil, 0, fmt.Errorf("the receipt just signed does not verify: %w", err)
	}
	rec.Receipt = line.Receipt
	return rec, keyN, nil
}

// sealEntry is seal for a registry entry, where Next made after from before and
// e. The entry's receipt is by a key in force before and after it, or by the
// very key it authorizes if no other can sign (RegistryEntry.SelfReceipted).
func (o *Options) sealEntry(ctx context.Context, e did.SignedEntry, before, after *did.RegistryState, seq int64, at time.Time) (rec *EntryRecord, keyN int64, err error) {
	key := o.ReceiptKey.DIDKey()
	// after knows no key as valid at seq that e adds or retires, so one it does
	// know was in force before e too.
	_, ok := after.ReceiptKeyN(key, seq)
	if e.Entry.SelfReceipted() {
		ok = key == *e.Entry.Key
	}
	if !ok {
		return nil, 0, fmt.Errorf("%w: entry %d at seq %d", ErrReceiptKeyNotInForce, e.Entry.N, seq)
	}
	rec = &EntryRecord{Seq: seq, Entry: e, CreatedAt: at}
	line := rec.Line()
	msg, err := did.EntryReceiptMessage(&line)
	if err != nil {
		return nil, 0, err
	}
	if line.Receipt, err = o.ReceiptKey.SignDomain(ctx, didkey.DomainReceipt, msg); err != nil {
		return nil, 0, fmt.Errorf("sign the receipt of entry %d: %w", e.Entry.N, err)
	}
	if keyN, err = did.VerifyEntryReceipt(before, after, &line); err != nil {
		return nil, 0, fmt.Errorf("the receipt just signed for entry %d does not verify: %w", e.Entry.N, err)
	}
	rec.Receipt = line.Receipt
	return rec, keyN, nil
}

// records answers what an entry's rules ask about the records before it,
// operations and entries alike.
type records interface {
	// headBelow is the highest seq below seq, 0 if there is none.
	headBelow(ctx context.Context, seq int64) (int64, error)
	// signedBelow is the highest one whose receipt is by the key that entry
	// keyN authorized.
	signedBelow(ctx context.Context, seq, keyN int64) (int64, error)
}

// heldBefore is what e's rules ask about the records below seq, where state is
// the one before e.
func heldBefore(ctx context.Context, r records, state *did.RegistryState, e *did.RegistryEntry, seq int64) (did.Held, error) {
	var held did.Held
	var err error
	if held.Head, err = r.headBelow(ctx, seq); err != nil {
		return did.Held{}, err
	}
	if e.Kind == did.KindReceiptKey && e.Key != nil && e.LastSeq != nil {
		// A key that is not in force is refused whatever it signed.
		if keyN, ok := state.ReceiptKeyN(*e.Key, seq); ok {
			if held.SignedByKey, err = r.signedBelow(ctx, seq, keyN); err != nil {
				return did.Held{}, err
			}
		}
	}
	return held, nil
}

// next is the state after e, stored at seq with createdAt at.
func next(ctx context.Context, r records, state *did.RegistryState, e *did.SignedEntry, seq int64, at time.Time) (*did.RegistryState, error) {
	held, err := heldBefore(ctx, r, state, &e.Entry, seq)
	if err != nil {
		return nil, err
	}
	return state.Next(e, seq, at, held)
}

// fold rebuilds the state from the entries a store holds, all of them in order.
// It judges each as it was judged when it was stored, root signatures included.
//
// from is a state that o folded from the first of these very entries, and is gone on
// from, or nil to judge them all. Only a store that never loses an entry can say that:
// a database can be restored, or written to by somebody else.
//
// An entry that fails now passed then, for a process with other root keys or
// another network, or somebody wrote to the database. Either way it is no verdict
// on the record that a caller is about to store, so the error is ErrEntriesUnfit
// and has the reason's text but not its sentinel: a mirror stops for good at a
// record that has one.
func (o *Options) fold(ctx context.Context, r records, from *folded, entries []EntryRecord) (*folded, error) {
	var state *did.RegistryState
	var err error
	if from != nil {
		state = from.state
	} else if state, err = did.NewRegistryState(o.Network, o.RootPins); err != nil {
		return nil, err
	}
	for i := int(state.N()); i < len(entries); i++ {
		e := &entries[i]
		held, err := heldBefore(ctx, r, state, &e.Entry.Entry, e.Seq)
		if err != nil {
			return nil, err
		}
		if state, err = state.Next(&e.Entry, e.Seq, e.CreatedAt, held); err != nil {
			return nil, fmt.Errorf("%w: stored registry entry %d, at seq %d (%v): either the root keys or the network are wrong here, or the store is",
				ErrEntriesUnfit, e.Entry.Entry.N, e.Seq, err)
		}
	}
	return &folded{receipt: lastReceipt(entries), state: state, gate: o.checkGate(state)}, nil
}

// folded is a state, and the receipt of the last entry it was folded from, "" if
// there was none.
//
// The receipt says whether the state is still that of a store: it covers the
// entry, its seq and its time, and no two signatures are the same. An entry that
// was stored again after a restore, at another seq, has the same hash but not
// the same receipt. The entries before a given one never change.
type folded struct {
	receipt string
	state   *did.RegistryState
	gate    error // ErrWriteGate while the write gate is closed, or nil
}

// checkGate returns ErrWriteGate unless state has every entry that o requires,
// the very one, and has come to the end of every pinned window. An empty list
// opens nothing: no log takes a record before entry 1, so a process without it was
// set up wrong, and would not notice that the store lost an entry.
func (o *Options) checkGate(state *did.RegistryState) error {
	if len(o.Required) == 0 {
		return fmt.Errorf("%w: this process lists none (REGISTRY_ENTRIES_FILE)", ErrWriteGate)
	}
	for i := range o.Required {
		e := &o.Required[i].Entry
		switch h, ok := state.HashAt(e.N); {
		case !ok:
			return fmt.Errorf("%w: entry %d is not stored, the last one is %d", ErrWriteGate, e.N, state.N())
		case h != e.Hash():
			return fmt.Errorf("%w: another entry %d is stored than the one listed", ErrWriteGate, e.N)
		}
	}
	if !state.PinsReached() {
		return fmt.Errorf("%w: a root key is pinned up to an entry after %d, the last one stored", ErrWriteGate, state.N())
	}
	return nil
}

// writeReady is Store.WriteReady for a store at f.
func (o *Options) writeReady(f *folded) error {
	if o.ReceiptKey == nil {
		return errNoReceiptKey
	}
	if f.gate != nil {
		return f.gate
	}
	// A key is valid at every seq that is still to come, or at none: an entry
	// retires it at a seq below its own.
	if _, ok := f.state.ReceiptKeyN(o.ReceiptKey.DIDKey(), math.MaxInt64); !ok {
		return ErrReceiptKeyNotInForce
	}
	return nil
}

func lastReceipt(entries []EntryRecord) string {
	if len(entries) == 0 {
		return ""
	}
	return entries[len(entries)-1].Receipt
}

// headOf is Store.Head in terms of GetLatest.
func headOf(rec *OperationRecord, err error) (*did.Operation, string, bool, error) {
	if IsNotFound(err) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	return &rec.Operation, rec.CID, true, nil
}

// entrySeq is where an entry goes when free is the next seq. After a restore that
// is past the entry's lastSeq (Store.ApplyEntry).
func entrySeq(e *did.RegistryEntry, free int64, afterRestore bool) int64 {
	if !afterRestore || e.LastSeq == nil {
		return free
	}
	// The highest lastSeq there is has no seq after it. The sum is then below
	// free, and the entry is refused.
	return max(free, *e.LastSeq+1)
}
