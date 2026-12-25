package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/gofiber/fiber/v2"
)

// Validator decides whether the directory accepts an operation, without the
// HTTP. A process that stores operations picks one of two entry points:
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
//
// The rest is what the checks that depend on the time or on another DID need to
// run again when the operation is stored (did.CheckAtTime).
type Accepted struct {
	Genesis      bool
	ExpectedHead string
	CID          string
	// Class is who signed it.
	Class did.SignerClass
	// Controller and ControllerHead are the controlReveal's: the controller,
	// and the head of its log whose keys signed. Both are empty without one.
	Controller, ControllerHead string
	// HeadControlled is true when the operation changes a DID with a control
	// commitment, a car. A tombstone does not say so itself.
	HeadControlled bool
}

// Request is what the store needs to append op, the accepted operation, to the
// log of didStr.
func (a *Accepted) Request(didStr string, op *did.Operation) store.AppendRequest {
	return store.AppendRequest{DID: didStr, ExpectedHead: a.ExpectedHead, CID: a.CID, Op: op, Class: a.Class,
		Controller: a.Controller, ControllerHead: a.ControllerHead, HeadControlled: a.HeadControlled}
}

// Rejection is an operation the directory refuses, with the status and body
// POST /:did answers it with. Every rejection follows from the operation, the
// time and sunset it is judged at, and the stored logs of its DID and of the
// controller it names, so it is the same each time it is checked against them.
type Rejection struct {
	Status int
	Body   fiber.Map
	// Err is the rule the operation breaks, for errors.Is, or nil for one that
	// has no error of its own.
	Err error
}

func (r *Rejection) Error() string {
	return fmt.Sprintf("%d: %v", r.Status, r.Body["error"])
}

func (r *Rejection) Unwrap() error { return r.Err }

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

// refuse is a 400 for an operation that breaks err's rule. prefix says what
// kind of rule it is, unless the error's own text is enough.
func refuse(prefix string, err error) *Rejection {
	r := reject(fiber.StatusBadRequest, prefix+err.Error())
	r.Err = err
	return r
}

// invalid rejects an operation that failed validation: 413 when it is over the
// size cap, 400 otherwise.
func invalid(kind string, err error) *Rejection {
	r := refuse("invalid "+kind+" operation: ", err)
	if errors.Is(err, did.ErrOperationTooLarge) {
		r.Status = fiber.StatusRequestEntityTooLarge
	}
	return r
}

// CheckSubmission runs every check on a new operation op for didStr against
// the stored log, as POST /:did does. at is the directory's clock, which
// time-bound fields (effectiveAt) and the sunset are held to. sunset is the one
// in force, nil for none: from then on classical keys no longer sign, and
// commitments open (did.CheckPQ). It returns a *Rejection for an operation the
// directory refuses, and any other error for a store failure.
func (v *Validator) CheckSubmission(ctx context.Context, didStr string, op *did.Operation, at time.Time, sunset *time.Time) (*Accepted, error) {
	return v.check(ctx, didStr, op, at, sunset, true, did.Authorize)
}

// Preview says whether CheckSubmission would accept op once signer, a did:key, has
// signed it: the same checks in the same order, all but the one of the signature
// itself. A tool runs it before it signs. It returns only why not, and no Accepted:
// nothing can be stored on the word of a preview.
func (v *Validator) Preview(ctx context.Context, didStr string, op *did.UnsignedOperation, signer string, at time.Time, sunset *time.Time) error {
	key, err := didkey.Decode(signer)
	if err != nil {
		return fmt.Errorf("the signer's key: %w", err)
	}
	size, err := didkey.SignatureSize(key.Algorithm())
	if err != nil {
		return err
	}
	// As long as the signature will be, and well formed. It verifies for no key.
	blank := base64.RawURLEncoding.EncodeToString(make([]byte, size))
	_, err = v.check(ctx, didStr, op.Signed(key.Algorithm(), blank), at, sunset, true,
		func(ctx context.Context, heads did.HeadReader, head, op *did.Operation) (*did.Authorization, error) {
			return did.AuthorizeSigner(ctx, heads, head, op, signer)
		})
	return err
}

// CheckReplay runs the checks stored history is held to on op, an operation
// the central registry accepted at the time at, with sunset in force. It is
// CheckSubmission without the rules that apply only to a new operation
// (did.ValidateAppProfile, did.ValidateDeleteMarker,
// did.ValidateTransferMarker). Every post-quantum rule is in both.
func (v *Validator) CheckReplay(ctx context.Context, didStr string, op *did.Operation, at time.Time, sunset *time.Time) (*Accepted, error) {
	return v.check(ctx, didStr, op, at, sunset, false, did.Authorize)
}

// authorizer finds out who signed an operation, and whether they may: did.Authorize,
// but for a Preview.
type authorizer func(ctx context.Context, heads did.HeadReader, head, op *did.Operation) (*did.Authorization, error)

// check runs the checks; submission adds the rules for new operations.
func (v *Validator) check(ctx context.Context, didStr string, op *did.Operation, at time.Time, sunset *time.Time, submission bool, signed authorizer) (*Accepted, error) {
	exists, err := v.store.Exists(ctx, didStr)
	if err != nil {
		return nil, fmt.Errorf("check DID existence: %w", err)
	}
	if !exists {
		return v.checkCreate(ctx, didStr, op, at, sunset, submission, signed)
	}
	return v.checkUpdate(ctx, didStr, op, at, sunset, submission, signed)
}

// authorize checks that op's signer may make this change to head (nil for a
// genesis) at the time at. It reads at most one row, the head of the controller
// a controlReveal names.
func (v *Validator) authorize(ctx context.Context, head, op *did.Operation, at time.Time, sunset *time.Time, signed authorizer) (did.SignerClass, error) {
	auth, err := signed(ctx, v.store, head, op)
	var unread *did.HeadError
	if errors.As(err, &unread) {
		return "", err
	}
	if err != nil {
		return "", refuse("", err)
	}
	if err := did.CheckPQ(op, auth.Class, at, sunset); err != nil {
		return "", refuse("", err)
	}
	return auth.Class, nil
}

func (v *Validator) checkCreate(ctx context.Context, didStr string, op *did.Operation, at time.Time, sunset *time.Time, submission bool, signed authorizer) (*Accepted, error) {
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

	class, err := v.authorize(ctx, nil, op, at, sunset, signed)
	if err != nil {
		return nil, err
	}

	cid, err := did.ComputeCID(op)
	if err != nil {
		return nil, reject(fiber.StatusInternalServerError, "failed to compute CID")
	}
	return &Accepted{Genesis: true, CID: cid, Class: class}, nil
}

func (v *Validator) checkUpdate(ctx context.Context, didStr string, op *did.Operation, at time.Time, sunset *time.Time, submission bool, signed authorizer) (*Accepted, error) {
	if err := did.ValidateUpdate(op); err != nil {
		return nil, invalid("update", err)
	}
	if submission {
		if err := did.ValidateAppProfile(op); err != nil {
			return nil, invalid("update", err)
		}
	}

	// The heads of the DID and of the controller an operation names decide every
	// check an unauthenticated caller can reach: deactivation, prev, the
	// signature and the post-quantum rules. The whole log is read only for an
	// operation that somebody who may change the DID now has signed.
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

	class, err := v.authorize(ctx, &head.Operation, op, at, sunset, signed)
	if err != nil {
		return nil, err
	}

	// MAX_OPERATIONS_PER_DID and the byte budget, on sums the store keeps, so a
	// full log is refused without being read. A tombstone is still accepted on a
	// full log, so a DID can always be deactivated: it is terminal, so the log
	// ends at most one past the cap. The sums are exact for the append that
	// follows, which lands only while head is still the head; an operation that
	// joined since head was read only raises them, and that append fails anyway.
	if !op.IsTombstone() {
		n, size, err := v.store.LogSize(ctx, didStr)
		if err != nil {
			return nil, fmt.Errorf("size the operation log: %w", err)
		}
		if n >= v.maxOps {
			return nil, reject(fiber.StatusUnprocessableEntity,
				fmt.Sprintf("operation log is full: a DID holds at most %d operations", v.maxOps))
		}
		// The byte budget is for new operations alone: a mirror follows what the
		// registry stored.
		if submission {
			encoded, err := json.Marshal(op)
			if err != nil {
				return nil, fmt.Errorf("encode operation: %w", err)
			}
			if size+int64(len(encoded)) > did.MaxLogBytes {
				return nil, reject(fiber.StatusUnprocessableEntity,
					fmt.Sprintf("operation log is full: a DID's operations hold at most %d bytes", did.MaxLogBytes))
			}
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
		// checked against head's keys and commitments, which may no longer be
		// the DID's: the op must not land after the new head.
		return nil, reject(fiber.StatusConflict, "prev CID does not match current head", "expected", current.CID)
	}

	// Validate the operation against the current state and control eras.
	ops := make([]did.Operation, len(records))
	for i, r := range records {
		ops[i] = r.Operation
	}
	state := did.ResolveControlState(didStr, ops)

	if err := did.ValidateTransition(&current.Operation, state, op, at); err != nil {
		return nil, refuse("invalid transition: ", err)
	}
	// A move's commitment is held to the whole log, not only the era's.
	if err := did.ValidateMoveCommitment(ops, op); err != nil {
		return nil, refuse("invalid transition: ", err)
	}

	cid, err := did.ComputeCID(op)
	if err != nil {
		return nil, reject(fiber.StatusInternalServerError, "failed to compute CID")
	}
	acc := &Accepted{ExpectedHead: head.CID, CID: cid, Class: class, HeadControlled: head.Operation.IsControlled()}
	if r := op.ControlReveal; r != nil {
		acc.Controller, acc.ControllerHead = r.Controller, r.ControllerHead
	}
	return acc, nil
}
