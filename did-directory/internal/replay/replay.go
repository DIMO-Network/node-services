// Package replay takes a registry's log and lets into a store only the records
// that the registry's own rules allow.
//
// A mirror does so with the central registry's export, record by record, and with
// the log of one DID that it was asked about and does not hold. Whoever
// sent the lines is not trusted: what makes a record good is its receipt, by a
// key that the root-signed entries before it put in force, and the rules, judged
// at the time and under the sunset that the receipt vouches for.
package replay

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
)

// maxAhead is how far a record's createdAt may be ahead of this process's clock.
// The registry's clock is allowed to differ. Past this either clock is wrong, or
// somebody with a receipt key gives records any date.
const maxAhead = 5 * time.Minute

// Refusal is a record that breaks a rule. It is the record's own fault and stays
// so: a mirror applies nothing after it. Err is the rule, one of the did
// package's errors unless the rule has none.
type Refusal struct {
	Seq      int64
	DID, CID string // empty for a registry entry
	Err      error
}

func (r *Refusal) Error() string { return fmt.Sprintf("seq %d: %v", r.Seq, r.Err) }
func (r *Refusal) Unwrap() error { return r.Err }

// ErrOvertaken is returned by Apply when the store does not end at the record that
// the caller goes on from, or no longer does once the line is checked. Another
// process that shares the store wrote to it, or it lost records, as one does that
// fails over to an asynchronous standby. What Apply found then says nothing about
// the line: go on from what the store holds now. No rule's error is in its chain.
var ErrOvertaken = errors.New("the store does not end where the caller goes on")

// Applier checks records and stores them, in the order of the log. It is the only
// caller of store.Store's Replicate and ReplicateEntry, which leave the check
// against this process's clock to it.
type Applier struct {
	st    store.Store
	check *handlers.Validator
	now   func() time.Time
	end   atomic.Pointer[position] // the last one read or stored
}

// position is a record's place in the log.
type position struct {
	seq int64
	at  time.Time // its createdAt
}

// New returns an Applier into st for a registry of the given network. maxOps is
// the registry's MAX_OPERATIONS_PER_DID, and now is this process's clock, nil
// for time.Now.
func New(st store.Store, network string, maxOps int, now func() time.Time) *Applier {
	if now == nil {
		now = time.Now
	}
	return &Applier{st: st, check: handlers.NewValidator(st, network, maxOps), now: now}
}

// End returns the seq and the createdAt of the last record of the store, zero if
// it holds none.
func (a *Applier) End(ctx context.Context) (seq int64, at time.Time, err error) {
	end, err := a.position(ctx)
	return end.seq, end.at, err
}

// position is End. A record never changes, so its createdAt is read only once.
func (a *Applier) position(ctx context.Context) (position, error) {
	seq, err := a.st.HeadSeq(ctx)
	if err != nil || seq == 0 {
		return position{}, err
	}
	if end := a.end.Load(); end != nil && end.seq == seq {
		return *end, nil
	}
	lines, err := a.st.Export(ctx, seq-1, 1)
	if err != nil {
		return position{}, err
	}
	if len(lines) != 1 || lines[0].Seq() != seq {
		return position{}, fmt.Errorf("the store does not return its record at seq %d", seq)
	}
	at, err := did.ParseCreatedAt(lines[0].CreatedAt())
	if err != nil {
		return position{}, fmt.Errorf("the store's record at seq %d: %v", seq, err)
	}
	end := position{seq: seq, at: at}
	a.end.Store(&end)
	return end, nil
}

// Apply checks line, which was decoded by did.DecodeLine, as the next record of
// the store, and stores it. after is the seq of the store's last record as far as
// the caller knows, 0 for none, so the one that the line comes after: a line stored
// after an earlier one would hide for good that the records between are missing.
//
// It checks, in this order, the form of its createdAt,
// that its seq and createdAt come after the record before, that it is not from
// the future, its receipt, and then every rule at its createdAt and under the
// sunset in force there. An entry's receipt comes after its rules, which say what
// keys can sign it.
//
// A *Refusal is permanent. did.ErrCreatedAtFuture is a pause: the record is taken
// once the clock has come closer. After any other error a later try can succeed,
// after ErrOvertaken at once.
func (a *Applier) Apply(ctx context.Context, after int64, line did.Line) error {
	before, err := a.position(ctx)
	if err != nil {
		return err
	}
	if before.seq != after {
		return fmt.Errorf("%w: seq %d comes after %d, and the store ends at %d", ErrOvertaken, line.Seq(), after, before.seq)
	}
	at, err := a.apply(ctx, line, before)
	switch {
	case err == nil:
		a.end.Store(&position{seq: line.Seq(), at: at})
		return nil
	case errors.Is(err, store.ErrSeqOrder), errors.Is(err, store.ErrEntryMoved), store.IsHeadChanged(err):
		return fmt.Errorf("%w: seq %d: %v", ErrOvertaken, line.Seq(), err)
	case !isVerdict(err):
		return fmt.Errorf("apply seq %d: %w", line.Seq(), err)
	}
	// The checks read the store more than once. If another process stored this
	// record in between, or the ones after it as well, then the record was held
	// against a later state than the one it belongs to, and against an earlier one
	// if the store lost records. Either moves the head seq, so if that is where it
	// was, all the reads were of one state.
	head, rerr := a.st.HeadSeq(ctx)
	if rerr != nil {
		return fmt.Errorf("apply seq %d: read the head seq again: %w", line.Seq(), rerr)
	}
	if head != before.seq {
		return fmt.Errorf("%w: seq %d: %v", ErrOvertaken, line.Seq(), err)
	}
	r := &Refusal{Seq: line.Seq(), Err: err}
	if line.Op != nil {
		r.DID, r.CID = line.Op.DID, line.Op.CID
	}
	return r
}

func (a *Applier) apply(ctx context.Context, line did.Line, before position) (time.Time, error) {
	at, err := did.ParseCreatedAt(line.CreatedAt())
	if err != nil {
		return at, err
	}
	if line.Seq() <= before.seq {
		return at, store.ErrSeqOrder
	}
	if before.seq != 0 && !at.After(before.at) {
		return at, fmt.Errorf("%w: %s, after %s", did.ErrCreatedAtOrder, line.CreatedAt(), did.FormatCreatedAt(before.at))
	}
	if now := a.now(); at.After(now.Add(maxAhead)) {
		return at, fmt.Errorf("%w: %s, and this process's clock says %s", did.ErrCreatedAtFuture, line.CreatedAt(), did.FormatCreatedAt(now))
	}
	if line.Entry != nil {
		return at, a.st.ReplicateEntry(ctx, *line.Entry, before.seq)
	}
	return at, a.applyOperation(ctx, line.Op, at, before.seq)
}

func (a *Applier) applyOperation(ctx context.Context, line *did.OpLine, at time.Time, after int64) error {
	registry, err := a.st.Registry(ctx)
	if err != nil {
		return err
	}
	if _, err := registry.VerifyOperationReceipt(line); err != nil {
		return err
	}
	// The rules for new operations (the app profile) are not among these: an
	// operation that was accepted before such a rule existed must not stop a
	// mirror.
	acc, err := a.check.CheckReplay(ctx, line.DID, &line.Operation, at, registry.Sunset())
	if err != nil {
		return err
	}
	if acc.CID != line.CID {
		return fmt.Errorf("%w: it is for the CID %s, and the operation's is %s", did.ErrReceipt, line.CID, acc.CID)
	}
	return a.st.Replicate(ctx, *line, acc.Request(line.DID, &line.Operation), after, registry.N())
}

// isVerdict reports whether err says that the record breaks a rule. Anything else
// went wrong here: a read that failed, a controller's head that could not be read
// (did.HeadError), stored entries that do not fit this process's root keys
// (store.ErrEntriesUnfit).
func isVerdict(err error) bool {
	if _, ok := handlers.IsRejection(err); ok {
		return true
	}
	var refused *store.Refused
	if errors.As(err, &refused) {
		return true
	}
	for _, rule := range []error{did.ErrReceipt, did.ErrReceiptRevoked, did.ErrCreatedAtOrder, did.ErrCreatedAtFormat,
		did.ErrRegistryEntry, did.ErrSunsetChange} {
		if errors.Is(err, rule) {
			return true
		}
	}
	return false
}

// VerifiedCopy replays the registry entries and the logs of some DIDs, each whole,
// into a new memory store, and returns it only if every record is good. opts are
// a mirror's: its network and root keys.
//
// The records go in by their seqs, and the entries after the last operation too.
// One of those can retire the receipt key of an operation before it, and shows
// then that the operation was forged.
//
// The copy lacks every other DID's records. So it cannot notice that one of them
// came between a receiptRecovery and the end of the log that entry was signed
// for (did.Held), nor that the lines given are not all there are.
func VerifiedCopy(ctx context.Context, opts store.Options, maxOps int, now func() time.Time, entries []did.EntryLine, logs ...[]did.OpLine) (*store.MemoryStore, error) {
	st, err := store.NewMemoryStore(opts)
	if err != nil {
		return nil, err
	}
	var lines []did.Line
	for i := range entries {
		lines = append(lines, did.Line{Entry: &entries[i]})
	}
	for _, log := range logs {
		for i := range log {
			lines = append(lines, did.Line{Op: &log[i]})
		}
	}
	slices.SortStableFunc(lines, func(a, b did.Line) int { return cmp.Compare(a.Seq(), b.Seq()) })
	a := New(st, opts.Network, maxOps, now)
	after := int64(0)
	for i, l := range lines {
		if i > 0 && l.Seq() == after {
			return nil, fmt.Errorf("there are two records at seq %d", l.Seq())
		}
		if err := a.Apply(ctx, after, l); err != nil {
			return nil, err
		}
		after = l.Seq()
	}
	return st, nil
}
