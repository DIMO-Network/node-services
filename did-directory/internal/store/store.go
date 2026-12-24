package store

import (
	"context"
	"errors"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// ErrHeadChanged is returned by AppendAfter when another writer moved the DID's
// log head between the caller reading it and the append.
var ErrHeadChanged = errors.New("operation log head changed")

// IsHeadChanged reports whether err is a lost append race.
func IsHeadChanged(err error) bool {
	return errors.Is(err, ErrHeadChanged)
}

var errNotFound = errors.New("not found")

// IsNotFound checks if an error is a not-found error.
func IsNotFound(err error) bool {
	return errors.Is(err, errNotFound)
}

// ErrSeqOrder is returned by Replicate and ReplicateEntry for a record that is
// not the next one: the store does not end at the record it was checked after, or
// the record's seq is not above that one's.
var ErrSeqOrder = errors.New("the replicated record does not follow the store's last one")

// Why a store writes nothing now although the record may be fine. Nothing is
// stored, and a later try can succeed.
var (
	ErrClockSkew            = did.ErrClockSkew
	ErrWriteGate            = did.ErrWriteGate
	ErrReceiptKeyNotInForce = did.ErrReceiptKeyNotInForce
	ErrClassicalFrozen      = did.ErrClassicalFrozen
)

var (
	// ErrEntryHeld is returned by ApplyEntry for an entry the store holds.
	ErrEntryHeld = errors.New("the store already holds this registry entry")
	// ErrEntryMoved is returned by Replicate when the store's last registry
	// entry is not the one the caller checked the record against.
	ErrEntryMoved = errors.New("another registry entry was stored since the record was checked")
	// ErrEntriesUnfit is what every method that needs the registry's state
	// returns when an entry the store holds breaks a rule under this process's
	// root keys and network. Either those are wrong or the store is. It says
	// nothing about a record that the caller brings.
	ErrEntriesUnfit = errors.New("the stored registry entries do not fit this process's settings")
)

// Refused means that an operation, valid when its caller checked it, breaks a
// rule at the time it would have been stored with, or that the controller it
// names has moved on. It is the operation's fault, not the store's. Err is the
// did package's error.
type Refused struct{ Err error }

func (r *Refused) Error() string { return r.Err.Error() }
func (r *Refused) Unwrap() error { return r.Err }

// Options is what a store needs to judge and to sign what it stores.
type Options struct {
	// Network and RootPins are what the registry entries are held to
	// (did.NewRegistryState).
	Network  string
	RootPins []did.RootPin
	// ReceiptKey signs the receipt of each record this process stores. It is nil
	// on a mirror, whose AppendAfter and ApplyEntry then fail.
	ReceiptKey didkey.Signer
	// Required is the write gate: the entries this process's configuration
	// lists. Until the store holds each of them, AppendAfter takes nothing, and
	// it never does if there are none. After a restore that lost the sunset, this
	// keeps classical signatures out until the sunset is applied again. A mirror
	// needs none.
	Required []did.SignedEntry
	// Now is this process's clock, which the store's own is compared with. nil
	// is time.Now.
	Now func() time.Time
}

func (o *Options) now() time.Time {
	if o.Now == nil {
		return time.Now()
	}
	return o.Now()
}

// Freeze is the on-call stop for classical signatures. It is a flag in the
// store, for every process on it, and no part of the log: mirrors do not see it,
// and it takes nothing away for good.
type Freeze struct {
	At     time.Time
	Reason string
}

// OperationRecord is a stored operation with what the registry said of it.
type OperationRecord struct {
	DID, CID  string
	Operation did.Operation
	CreatedAt time.Time // the time it was judged at: whole microseconds, UTC
	Seq       int64
	PQSunset  *string // the sunset in force at Seq, nil for none
	Receipt   string
}

// Line is the record as the registry serves it.
func (r *OperationRecord) Line() did.OpLine {
	return did.OpLine{Seq: r.Seq, DID: r.DID, CID: r.CID, Operation: r.Operation,
		CreatedAt: did.FormatCreatedAt(r.CreatedAt), PQSunset: r.PQSunset, Receipt: r.Receipt}
}

// EntryRecord is a stored registry entry.
type EntryRecord struct {
	Seq       int64
	Entry     did.SignedEntry
	CreatedAt time.Time // as an OperationRecord's
	Receipt   string
}

// Line is the record as the registry serves it.
func (r *EntryRecord) Line() did.EntryLine {
	return did.EntryLine{Seq: r.Seq, Entry: r.Entry.Entry, Sigs: r.Entry.Sigs,
		CreatedAt: did.FormatCreatedAt(r.CreatedAt), Receipt: r.Receipt}
}

// AppendRequest is an operation that passed every check, with what the store
// needs to repeat those that can change until it is stored.
type AppendRequest struct {
	DID string
	// ExpectedHead is the CID of the head the operation was checked against, ""
	// for a genesis.
	ExpectedHead string
	CID          string
	Op           *did.Operation
	// Class is who signed Op.
	Class did.SignerClass
	// Controller and ControllerHead are those of Op's controlReveal, empty
	// without one.
	Controller, ControllerHead string
	// HeadControlled is whether the head has a control commitment.
	HeadControlled bool
}

// Store holds the registry's log: the operations of every DID and the registry
// entries, in one order. Any number of processes may share one.
//
// Each record has a seq and a createdAt that is later than that of every record
// before it, and was judged at that time under the entries before it. Seqs
// become visible in the order they were assigned: once a reader sees seq n,
// every record with a lower seq is visible too, so a reader that pages Export
// never passes one that commits late. Seqs may skip.
type Store interface {
	// AppendAfter adds an operation to a DID's log, but only while the log's
	// head is still req.ExpectedHead (ErrHeadChanged). Validation reads the
	// head, checks the transition and then writes, so the check and the write
	// have to be one step. Without it two concurrent dimo_transfer posts both
	// pass `prev == head`, both append distinct CIDs, and the DID resolves to
	// two rival eras.
	//
	// In the same step it stamps the operation's createdAt, runs the checks
	// that depend on it again (a *Refused), and signs its receipt. A record it
	// returns is stored. ErrWriteGate, ErrClockSkew and ErrReceiptKeyNotInForce
	// mean that this process cannot write now, and ErrClassicalFrozen that no
	// process takes a classical signature.
	AppendAfter(ctx context.Context, req AppendRequest) (*OperationRecord, error)

	// ApplyEntry adds a registry entry, judged at the time it is stamped with.
	// It is ErrEntryHeld for one that the store holds, whichever roots signed
	// it, and did.ErrRegistryEntry or did.ErrSunsetChange for one that breaks a
	// rule. Otherwise it fails as AppendAfter does, but for the write gate and
	// the freeze: entries are what opens the one and makes the other
	// unnecessary.
	//
	// After a restore, the lastSeq of an entry the store lost can lie past the
	// end of what is left. afterRestore then stores the entry at the seq after
	// its lastSeq. Without it such an entry is refused, as is one with a
	// mistyped lastSeq.
	ApplyEntry(ctx context.Context, e did.SignedEntry, afterRestore bool) (*EntryRecord, error)

	// Replicate stores a record exactly as the central registry did, at its seq
	// and createdAt and with its receipt, so that a mirror serves the same
	// lines. The caller has checked the operation. req is what it found, and of
	// it only what the line does not say is read. after is the seq of the store's
	// last record when the line was checked, 0 for none, and entryN the last
	// registry entry then.
	//
	// ErrHeadChanged, ErrSeqOrder and ErrEntryMoved mean that another process
	// wrote to this store since, or that the store lost records, as one does that
	// fails over to an asynchronous standby. A record stored then would hide for
	// good that they are missing. Other than that the store repeats AppendAfter's
	// checks at the line's createdAt (a *Refused), and checks the line's place:
	// its receipt, against the entries the store holds, and that it is later
	// than the record before (did.ErrCreatedAtOrder). It does not check whether
	// the createdAt has come yet. Package replay does, and is the only caller.
	Replicate(ctx context.Context, line did.OpLine, req AppendRequest, after, entryN int64) error

	// ReplicateEntry is Replicate for a registry entry, which the store judges
	// as ApplyEntry does.
	ReplicateEntry(ctx context.Context, line did.EntryLine, after int64) error

	// Registry returns what the entries of the store put in force.
	Registry(ctx context.Context) (*did.RegistryState, error)

	// Entries returns every registry entry, in order.
	Entries(ctx context.Context) ([]EntryRecord, error)

	// WriteReady returns why AppendAfter takes nothing in this process, as far as
	// that shows before a write: ErrWriteGate or ErrReceiptKeyNotInForce. It is
	// nil if nothing stands in the way, a freeze included, since that stops
	// classical signatures alone.
	WriteReady(ctx context.Context) error

	// SetFreeze freezes the store, or lifts the freeze if f is nil. Once it has
	// returned, no write is under way that did not see it.
	SetFreeze(ctx context.Context, f *Freeze) error

	// Freeze returns the freeze in force, nil if there is none.
	Freeze(ctx context.Context) (*Freeze, error)

	// HeadSeq returns the highest sequence number the store holds, or 0 when
	// it holds nothing.
	HeadSeq(ctx context.Context) (int64, error)

	// Now is the store's clock, which createdAt is stamped from.
	Now(ctx context.Context) (time.Time, error)

	// Head is did.HeadReader: the latest operation of a DID.
	Head(ctx context.Context, did string) (op *did.Operation, cid string, ok bool, err error)

	// GetLatest retrieves the most recent operation for a DID.
	GetLatest(ctx context.Context, did string) (*OperationRecord, error)

	// GetLog retrieves the full operation log for a DID, ordered by sequence.
	GetLog(ctx context.Context, did string) ([]OperationRecord, error)

	// LogSize returns how many operations a DID's log holds and the bytes of
	// their stored encodings, without reading them: 0 for a DID the store does
	// not hold.
	LogSize(ctx context.Context, did string) (ops int, bytes int64, err error)

	// Exists checks if a DID exists in the store.
	Exists(ctx context.Context, did string) (bool, error)

	// Export returns the records after the given sequence number, operations
	// and entries, in seq order and up to limit. They are of one moment: none
	// is missing between two that are returned.
	Export(ctx context.Context, afterSeq int64, limit int) ([]did.Line, error)

	// Ping reports whether the store is reachable.
	Ping(ctx context.Context) error

	// Close closes the store.
	Close() error
}

var (
	_ did.HeadReader = Store(nil)
	_ Store          = (*PostgresStore)(nil)
	_ Store          = (*MemoryStore)(nil)
)
