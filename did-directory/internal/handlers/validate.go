package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
)

// Validator decides whether the directory accepts an operation, without the
// HTTP. It has two entry points, and every caller picks one:
//
//   - CheckSubmission is what POST /:did runs before it appends a new
//     operation: every rule, the app profile (package app) and the car delete
//     marker (control.DeleteServiceID) included.
//   - CheckReplay is what a mirror runs on every operation it replicates from
//     the central registry's export: every rule stored history is held to,
//     which is all of them except the rules for new operations. An operation
//     the registry accepted before such a rule existed must replay, or every
//     new mirror would halt on it for good; readers check the app profile when
//     they read it, and resolution reads a marker only where the rules allow
//     it. The exact form of a tombstone's marker is not such a rule: it is
//     part of the operation format, and a mirror refuses what breaks it.
type Validator struct {
	store   store.Store
	network string
	maxOps  int
}

// NewValidator checks operations against st. network is the registry's own
// (REGISTRY_NETWORK), which every genesis is held to; without one no genesis is
// accepted. maxOps is the most operations one DID's log may hold
// (MAX_OPERATIONS_PER_DID); zero or less means
// config.DefaultMaxOperationsPerDID.
func NewValidator(st store.Store, network string, maxOps int) *Validator {
	if maxOps <= 0 {
		maxOps = config.DefaultMaxOperationsPerDID
	}
	return &Validator{store: st, network: network, maxOps: maxOps}
}

// Accepted is an operation that passed every check. Append it after
// ExpectedHead ("" for a genesis), the head it was checked against.
type Accepted struct {
	Genesis      bool
	ExpectedHead string
	CID          string
}

// Rejection is an operation the directory refuses, with the status and body
// POST /:did answers it with. Every rejection follows from the operation and
// the DID's stored log alone, so it is the same each time it is checked.
type Rejection struct {
	Status int
	Body   fiber.Map
}

func (r *Rejection) Error() string {
	return fmt.Sprintf("%d: %v", r.Status, r.Body["error"])
}

// IsRejection reports whether err is a Rejection, and returns it.
func IsRejection(err error) (*Rejection, bool) {
	var r *Rejection
	ok := errors.As(err, &r)
	return r, ok
}

func reject(status int, msg string, extra ...any) *Rejection {
	body := fiber.Map{"error": msg}
	for i := 0; i+1 < len(extra); i += 2 {
		body[extra[i].(string)] = extra[i+1]
	}
	return &Rejection{Status: status, Body: body}
}

// invalid rejects an operation that failed validation: 413 when it is over the
// size cap, 400 otherwise.
func invalid(kind string, err error) *Rejection {
	status := fiber.StatusBadRequest
	if errors.Is(err, did.ErrOperationTooLarge) {
		status = fiber.StatusRequestEntityTooLarge
	}
	return reject(status, fmt.Sprintf("invalid %s operation: %v", kind, err))
}

// CheckSubmission runs every check on a new operation op for didStr against
// the stored log, as POST /:did does. now is the directory's clock, which
// time-bound fields (effectiveAt) are held to. It returns a *Rejection for an
// operation the directory refuses, and any other error for a store failure.
func (v *Validator) CheckSubmission(ctx context.Context, didStr string, op *did.Operation, now time.Time) (*Accepted, error) {
	return v.check(ctx, didStr, op, now, true)
}

// CheckReplay runs the checks stored history is held to on op, an operation
// the central registry accepted at acceptedAt, which is the clock time-bound
// fields are held to. It is CheckSubmission without the rules that apply only
// to a new operation (did.ValidateAppProfile, did.ValidateDeleteMarker,
// did.ValidateTransferMarker).
func (v *Validator) CheckReplay(ctx context.Context, didStr string, op *did.Operation, acceptedAt time.Time) (*Accepted, error) {
	return v.check(ctx, didStr, op, acceptedAt, false)
}

// check runs the checks; submission adds the rules for new operations.
func (v *Validator) check(ctx context.Context, didStr string, op *did.Operation, now time.Time, submission bool) (*Accepted, error) {
	exists, err := v.store.Exists(ctx, didStr)
	if err != nil {
		return nil, fmt.Errorf("check DID existence: %w", err)
	}
	if !exists {
		return v.checkCreate(didStr, op, submission)
	}
	return v.checkUpdate(ctx, didStr, op, now, submission)
}

func (v *Validator) checkCreate(didStr string, op *did.Operation, submission bool) (*Accepted, error) {
	if err := did.ValidateCreate(op, v.network); err != nil {
		return nil, invalid("create", err)
	}
	if submission {
		if err := did.ValidateAppProfile(op); err != nil {
			return nil, invalid("create", err)
		}
		if err := did.ValidateDeleteMarker(op, nil); err != nil {
			return nil, invalid("create", err)
		}
		if err := did.ValidateTransferMarker(op, nil); err != nil {
			return nil, invalid("create", err)
		}
	}

	// Derive the DID from the genesis operation and verify it matches the URL.
	derivedDID, err := did.DeriveFromGenesis(op)
	if err != nil {
		return nil, reject(fiber.StatusBadRequest, fmt.Sprintf("failed to derive DID: %v", err))
	}
	if derivedDID != didStr {
		return nil, reject(fiber.StatusBadRequest, "DID mismatch: derived DID does not match URL",
			"derived", derivedDID, "provided", didStr)
	}

	// Verify the signature against the rotation keys declared in this operation.
	if _, err := did.VerifyOperationSignature(op, op.RotationKeys); err != nil {
		return nil, reject(fiber.StatusBadRequest, err.Error())
	}

	cid, err := did.ComputeCID(op)
	if err != nil {
		return nil, reject(fiber.StatusInternalServerError, "failed to compute CID")
	}
	return &Accepted{Genesis: true, CID: cid}, nil
}

func (v *Validator) checkUpdate(ctx context.Context, didStr string, op *did.Operation, now time.Time, submission bool) (*Accepted, error) {
	if err := did.ValidateUpdate(op); err != nil {
		return nil, invalid("update", err)
	}
	if submission {
		if err := did.ValidateAppProfile(op); err != nil {
			return nil, invalid("update", err)
		}
	}

	// The head alone decides every check an unauthenticated caller can reach:
	// deactivation, prev and the signature. The whole log is read only for an
	// operation the DID's current rotation key signed.
	head, err := v.store.GetLatest(ctx, didStr)
	if err != nil {
		return nil, fmt.Errorf("get the operation log head: %w", err)
	}

	if head.Operation.IsTombstone() {
		return nil, reject(fiber.StatusBadRequest, "invalid transition: DID has been deactivated")
	}

	// The delete marker is a car's alone, and whether this is a car is the
	// head's to say: a tombstone carries no commitment of its own.
	if submission {
		if err := did.ValidateDeleteMarker(op, &head.Operation); err != nil {
			return nil, invalid("update", err)
		}
		if err := did.ValidateTransferMarker(op, &head.Operation); err != nil {
			return nil, invalid("update", err)
		}
	}

	// The prev field must reference the CID of the current latest operation.
	if op.Prev == nil || *op.Prev != head.CID {
		return nil, reject(fiber.StatusConflict, "prev CID does not match current head", "expected", head.CID)
	}

	// Verify signature against the current rotation keys.
	if _, err := did.VerifyOperationSignature(op, head.Operation.RotationKeys); err != nil {
		return nil, reject(fiber.StatusBadRequest, err.Error())
	}

	// MAX_OPERATIONS_PER_DID, on a count, so a full log is refused without
	// being read. A tombstone is still accepted on a full log, so a DID can
	// always be deactivated: it is terminal, so the log ends at most one past
	// the cap. The count is exact for the append that follows, which lands
	// only while head is still the head; an operation that joined since head
	// was read only raises it, and that append fails anyway.
	if !op.IsTombstone() {
		n, err := v.store.Count(ctx, didStr)
		if err != nil {
			return nil, fmt.Errorf("count operations: %w", err)
		}
		if n >= v.maxOps {
			return nil, reject(fiber.StatusUnprocessableEntity,
				fmt.Sprintf("operation log is full: a DID holds at most %d operations", v.maxOps))
		}
	}

	// The full log resolves the control eras.
	records, err := v.store.GetLog(ctx, didStr)
	if err != nil {
		return nil, fmt.Errorf("get operation log: %w", err)
	}
	if len(records) == 0 {
		return nil, errors.New("operation log is empty after its head was read")
	}

	current := records[len(records)-1]
	if current.CID != head.CID {
		// Another writer appended between the two reads. The signature was
		// checked against head's rotation keys, which may no longer be the
		// DID's: the op must not land after the new head.
		return nil, reject(fiber.StatusConflict, "prev CID does not match current head", "expected", current.CID)
	}

	// Validate the operation against the current state and control eras.
	ops := make([]did.Operation, len(records))
	for i, r := range records {
		ops[i] = r.Operation
	}
	// The log's byte budget, on a new operation alone: a mirror follows what
	// the registry stored. As with the count, a tombstone is still accepted.
	if submission && !op.IsTombstone() {
		size, err := encodedSize(append(ops, *op))
		if err != nil {
			return nil, err
		}
		if size > did.MaxLogBytes {
			return nil, reject(fiber.StatusUnprocessableEntity,
				fmt.Sprintf("operation log is full: a DID's operations hold at most %d bytes", did.MaxLogBytes))
		}
	}

	state := did.ResolveControlState(didStr, ops)

	if err := did.ValidateTransition(&current.Operation, state, op, now); err != nil {
		return nil, reject(fiber.StatusBadRequest, fmt.Sprintf("invalid transition: %v", err))
	}
	// A move's commitment is held to the whole log, not only the era's.
	if err := did.ValidateMoveCommitment(ops, op); err != nil {
		return nil, reject(fiber.StatusBadRequest, fmt.Sprintf("invalid transition: %v", err))
	}

	cid, err := did.ComputeCID(op)
	if err != nil {
		return nil, reject(fiber.StatusInternalServerError, "failed to compute CID")
	}
	return &Accepted{ExpectedHead: head.CID, CID: cid}, nil
}

// encodedSize sums the stored encodings of ops.
func encodedSize(ops []did.Operation) (int, error) {
	n := 0
	for i := range ops {
		data, err := json.Marshal(&ops[i])
		if err != nil {
			return 0, fmt.Errorf("encode operation: %w", err)
		}
		n += len(data)
	}
	return n, nil
}
