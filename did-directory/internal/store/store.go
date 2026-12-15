package store

import (
	"context"
	"errors"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
)

// ErrHeadChanged is returned by AppendAfter when another writer moved the DID's
// log head between the caller reading it and the append.
var ErrHeadChanged = errors.New("operation log head changed")

// IsHeadChanged reports whether err is a lost append race.
func IsHeadChanged(err error) bool {
	return errors.Is(err, ErrHeadChanged)
}

// ErrSeqOrder is returned by Replicate for a record whose seq is not above
// every seq the store already holds.
var ErrSeqOrder = errors.New("replicated seq is not above the store's head seq")

// OperationRecord is a stored operation with metadata.
type OperationRecord struct {
	DID       string        `json:"did"`
	CID       string        `json:"cid"`
	Operation did.Operation `json:"operation"`
	CreatedAt time.Time     `json:"createdAt"`
	Seq       int64         `json:"seq"`
}

// ExportRecord is an operation record formatted for export: one line of
// GET /export. Seq is the record's place in the registry's total order, the
// cursor a reader passes back as ?after= to resume. CreatedAt is the time the
// registry accepted the operation, in UTC at full precision, so that a mirror
// stores and serves exactly the central registry's value.
type ExportRecord struct {
	Seq       int64         `json:"seq"`
	DID       string        `json:"did"`
	CID       string        `json:"cid"`
	Operation did.Operation `json:"operation"`
	CreatedAt string        `json:"createdAt"`
}

// Store defines the interface for persisting DID operations.
type Store interface {
	// AppendAfter atomically adds an operation to a DID's log, but only if the
	// log's head is still expectedHead. expectedHead is "" for a genesis
	// operation, which requires the log to be empty. It returns ErrHeadChanged if
	// another writer got there first.
	//
	// Validation reads the head, checks the transition and then writes, so the
	// check and the write have to be one step. Without it two concurrent
	// dimo_transfer posts both pass `prev == head`, both append distinct CIDs,
	// and the DID resolves to two rival eras.
	//
	// It returns the sequence number the operation was stored at. Sequence
	// numbers become visible in the order they were assigned: once a reader
	// sees seq n, every operation with a lower seq is visible too, so a mirror
	// that pages GET /export by seq never passes one that commits late.
	AppendAfter(ctx context.Context, did string, expectedHead string, cid string, op *did.Operation) (int64, error)

	// HeadSeq returns the highest sequence number the store holds, or 0 when
	// it holds nothing.
	HeadSeq(ctx context.Context) (int64, error)

	// Replicate stores a record exactly as the central registry stored it, at
	// its seq and createdAt, so that a mirror serves the same reads and the
	// same export. Like AppendAfter it lands only while the DID's head is
	// expectedHead (ErrHeadChanged otherwise), and only when rec.Seq is above
	// every seq the store holds (ErrSeqOrder otherwise). Seqs may skip: the
	// central registry's sequence has gaps. Only a mirror calls it.
	Replicate(ctx context.Context, rec OperationRecord, expectedHead string) error

	// GetLatest retrieves the most recent operation for a DID.
	GetLatest(ctx context.Context, did string) (*OperationRecord, error)

	// GetLog retrieves the full operation log for a DID, ordered by sequence.
	GetLog(ctx context.Context, did string) ([]OperationRecord, error)

	// Count returns how many operations a DID's log holds without reading
	// them: 0 for a DID the store does not hold.
	Count(ctx context.Context, did string) (int, error)

	// Exists checks if a DID exists in the store.
	Exists(ctx context.Context, did string) (bool, error)

	// Export returns operations after the given sequence number, up to limit.
	Export(ctx context.Context, afterSeq int64, limit int) ([]OperationRecord, error)

	// Ping reports whether the store is reachable.
	Ping(ctx context.Context) error

	// Close closes the store.
	Close() error
}
