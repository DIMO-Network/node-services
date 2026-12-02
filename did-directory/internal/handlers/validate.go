package handlers

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/DIMO-Network/did-directory/internal/config"
	"github.com/DIMO-Network/did-directory/internal/did"
	"github.com/DIMO-Network/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
)

// Validator decides whether the directory accepts an operation: every check
// POST /:did runs before it appends, without the HTTP. A mirror runs the same
// checks on every operation it replicates, so it accepts exactly what the
// central registry accepts.
type Validator struct {
	store  store.Store
	maxOps int
}

// NewValidator checks operations against st. maxOps is the most operations
// one DID's log may hold (MAX_OPERATIONS_PER_DID); zero or less means
// config.DefaultMaxOperationsPerDID.
func NewValidator(st store.Store, maxOps int) *Validator {
	if maxOps <= 0 {
		maxOps = config.DefaultMaxOperationsPerDID
	}
	return &Validator{store: st, maxOps: maxOps}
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

// Check runs every check on op for didStr against the stored log. now is the
// clock that time-bound fields (effectiveAt) are held to: the directory's
// clock for a submit, and the time the central registry accepted the
// operation for a mirror replaying it. It returns a *Rejection for an
// operation the directory refuses, and any other error for a store failure.
func (v *Validator) Check(ctx context.Context, didStr string, op *did.Operation, now time.Time) (*Accepted, error) {
	exists, err := v.store.Exists(ctx, didStr)
	if err != nil {
		return nil, fmt.Errorf("check DID existence: %w", err)
	}
	if !exists {
		return v.checkCreate(didStr, op)
	}
	return v.checkUpdate(ctx, didStr, op, now)
}

func (v *Validator) checkCreate(didStr string, op *did.Operation) (*Accepted, error) {
	if err := did.ValidateCreate(op); err != nil {
		return nil, invalid("create", err)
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
	if err := did.VerifyOperationSignature(op, op.RotationKeys); err != nil {
		return nil, reject(fiber.StatusBadRequest, fmt.Sprintf("invalid signature: %v", err))
	}

	cid, err := did.ComputeCID(op)
	if err != nil {
		return nil, reject(fiber.StatusInternalServerError, "failed to compute CID")
	}
	return &Accepted{Genesis: true, CID: cid}, nil
}

func (v *Validator) checkUpdate(ctx context.Context, didStr string, op *did.Operation, now time.Time) (*Accepted, error) {
	if err := did.ValidateUpdate(op); err != nil {
		return nil, invalid("update", err)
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

	// The prev field must reference the CID of the current latest operation.
	if op.Prev == nil || *op.Prev != head.CID {
		return nil, reject(fiber.StatusConflict, "prev CID does not match current head", "expected", head.CID)
	}

	// Verify signature against the current rotation keys.
	if err := did.VerifyOperationSignature(op, head.Operation.RotationKeys); err != nil {
		return nil, reject(fiber.StatusBadRequest, fmt.Sprintf("invalid signature: %v", err))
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
	state := did.ResolveControlState(didStr, ops)

	if err := did.ValidateTransition(&current.Operation, state, op, now); err != nil {
		return nil, reject(fiber.StatusBadRequest, fmt.Sprintf("invalid transition: %v", err))
	}

	cid, err := did.ComputeCID(op)
	if err != nil {
		return nil, reject(fiber.StatusInternalServerError, "failed to compute CID")
	}
	return &Accepted{ExpectedHead: head.CID, CID: cid}, nil
}
