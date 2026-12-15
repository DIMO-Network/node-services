package did

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/pkg/app"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// Operation types.
const (
	OpTypeCreate    = "plc_operation"
	OpTypeTombstone = "plc_tombstone"

	// OpTypeTransfer changes the controller of record of a controlled DID and
	// starts a new control era at EffectiveAt.
	OpTypeTransfer = "dimo_transfer"

	// OpTypeRevokeSince records a compromise window [RevokeSince, EffectiveAt] and
	// closes the current era: every delegation rooted in this era's control and
	// committed inside the window is invalid, and any proof bound to the closed
	// era's commitment stops verifying.
	//
	// It ends the era so that the compromise cannot be argued about: a window
	// filters on commit time, and ending the era invalidates the old opening
	// itself, so nothing that opened the old commitment can be replayed.
	// Delegations carry a witnessed CommittedAt and keep their pre-window history
	// through the era intervals they already resolve.
	//
	// The operation re-commits control for the next era under the same controller
	// and may rotate the custody keys at the same time; nothing else about the DID
	// state may change.
	OpTypeRevokeSince = "dimo_revoke_since"

	// OpTypeMove hands the current era of a controlled DID to another
	// controller of record without starting a new one: moving a car between
	// two accounts of the same person keeps its whole history readable from
	// the new account. Only the era's commitment changes; its number, start,
	// end and revocation windows stay, and so does what opened it, so a later
	// hard delete walks back exactly as it would have before the move.
	//
	// The head's custody key signs it, and it may rotate the custody keys to
	// the new account's; nothing else about the DID state may change. The
	// directory cannot tell that both accounts are the same person, as the
	// commitment hides the controller: the new account's custody proof is the
	// client's check. An opening of the replaced commitment stops verifying
	// as soon as a reader has this operation, and never verifies again: no
	// later move may commit to a commitment the log has held
	// (ValidateMoveCommitment). Readers that cache control state, such as the
	// org host (30 s), see it on their next read.
	OpTypeMove = "dimo_move"
)

// MaxClockSkew bounds how far signed timestamps (effectiveAt, revokeSince) may
// differ from the directory's clock. It prevents backdating a transfer to strip
// grantees of history they were entitled to.
const MaxClockSkew = 5 * time.Minute

// Limits on a submitted operation. The directory takes operations from anyone,
// and ValidateCreate and ValidateUpdate check these before any key is decoded
// or any signature tried, so an anonymous request cannot buy CPU with a long
// key list or a long key.
const (
	// MaxRotationKeys bounds rotationKeys.
	MaxRotationKeys = 5
	// MaxVerificationMethods bounds verificationMethods.
	MaxVerificationMethods = 32
	// MaxDIDKeyBytes bounds each did:key string, rotation key or verification
	// method. A classical did:key (P-256, secp256k1) is 57 bytes; ML-DSA-87
	// is the longest at about 3.5 KB.
	MaxDIDKeyBytes = didkey.MaxLength
	// ClassicalDIDKeyBytes is the length above which a did:key counts as
	// post-quantum when the keys are counted, before any is decoded.
	ClassicalDIDKeyBytes = 128
	// MaxPQVerificationMethods bounds the post-quantum verification methods
	// of one operation, so a long key list cannot buy CPU before signatures.
	MaxPQVerificationMethods = 4
	// MaxOperationBytes bounds an operation's stored (JSON) encoding, so no
	// log row is large and a whole log is at most MAX_OPERATIONS_PER_DID times
	// this.
	MaxOperationBytes = 64 << 10
	// MaxSubmittedOperationBytes is the cap on an operation's stored encoding
	// when it is submitted to the registry (ValidateSubmissionSize). It is
	// below MaxOperationBytes, which replay and the mirror keep, because
	// MaxOperationBytes times MAX_OPERATIONS_PER_DID would let one DID's log
	// reach 62.5 MiB, served anonymously by GET /:did/log/audit, and PQ keys
	// that need the room are refused before M3 anyway. M3 raises this
	// together with a per-DID log byte budget or a paginated audit log.
	MaxSubmittedOperationBytes = 16 << 10
)

// ErrOperationTooLarge is wrapped by ValidateCreate's and ValidateUpdate's
// error for an operation whose encoding exceeds MaxOperationBytes.
var ErrOperationTooLarge = errors.New("operation too large")

// ErrTooManyPQKeys is wrapped by ValidateCreate's and ValidateUpdate's error
// for an operation with more than MaxPQVerificationMethods post-quantum
// verification methods.
var ErrTooManyPQKeys = errors.New("too many post-quantum verification methods")

// ErrPQNotYetAccepted is wrapped by the error for an operation that carries a
// post-quantum rotation key or verification method. The key types decode, but
// no DID may hold one until the state machine rules for them exist.
var ErrPQNotYetAccepted = errors.New("post-quantum keys are not accepted yet")

// Service represents a DID service endpoint.
type Service struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
}

// Operation represents a signed DID operation in the operation log.
type Operation struct {
	Type                string             `json:"type"`
	RotationKeys        []string           `json:"rotationKeys"`
	VerificationMethods map[string]string  `json:"verificationMethods"`
	AlsoKnownAs         []string           `json:"alsoKnownAs"`
	Services            map[string]Service `json:"services"`
	ControlCommitment   *string            `json:"controlCommitment,omitempty"`
	EffectiveAt         *string            `json:"effectiveAt,omitempty"`
	RevokeSince         *string            `json:"revokeSince,omitempty"`
	Prev                *string            `json:"prev"`
	Sig                 string             `json:"sig"`
}

// UnsignedOperation is an operation without a signature, used for signing.
type UnsignedOperation struct {
	Type                string             `json:"type"`
	RotationKeys        []string           `json:"rotationKeys"`
	VerificationMethods map[string]string  `json:"verificationMethods"`
	AlsoKnownAs         []string           `json:"alsoKnownAs"`
	Services            map[string]Service `json:"services"`
	ControlCommitment   *string            `json:"controlCommitment,omitempty"`
	EffectiveAt         *string            `json:"effectiveAt,omitempty"`
	RevokeSince         *string            `json:"revokeSince,omitempty"`
	Prev                *string            `json:"prev"`
}

// ToUnsigned strips the signature from an operation for verification.
func (o *Operation) ToUnsigned() *UnsignedOperation {
	return &UnsignedOperation{
		Type:                o.Type,
		RotationKeys:        o.RotationKeys,
		VerificationMethods: o.VerificationMethods,
		AlsoKnownAs:         o.AlsoKnownAs,
		Services:            o.Services,
		ControlCommitment:   o.ControlCommitment,
		EffectiveAt:         o.EffectiveAt,
		RevokeSince:         o.RevokeSince,
		Prev:                o.Prev,
	}
}

// IsGenesis returns true if this operation is a genesis (create) operation.
func (o *Operation) IsGenesis() bool {
	return o.Prev == nil && o.Type == OpTypeCreate
}

// IsTombstone returns true if this is a deactivation operation.
func (o *Operation) IsTombstone() bool {
	return o.Type == OpTypeTombstone
}

// IsControlled returns true if the DID state produced by this operation is a
// controlled asset (carries a control commitment).
func (o *Operation) IsControlled() bool {
	return o.ControlCommitment != nil
}

// ValidateCreate checks that a genesis operation has all required fields.
func ValidateCreate(op *Operation) error {
	if err := validateLimits(op); err != nil {
		return err
	}
	if op.Type != OpTypeCreate {
		return errors.New("genesis operation must have type plc_operation")
	}
	if op.Prev != nil {
		return errors.New("genesis operation must have nil prev")
	}
	if len(op.RotationKeys) == 0 {
		return errors.New("genesis operation must have at least one rotation key")
	}
	if op.Sig == "" {
		return errors.New("operation must be signed")
	}
	if op.EffectiveAt != nil || op.RevokeSince != nil {
		return errors.New("genesis operation must not set effectiveAt or revokeSince")
	}
	return validateState(op)
}

// validateState checks an operation that carries DID state: its shape, then
// that every rotation key and verification method decodes. A key that does
// not decode would freeze the DID (no later op could verify) or make it
// unresolvable, so it is refused on every type that sets state, not only on
// the genesis.
func validateState(op *Operation) error {
	if err := validateStateShape(op); err != nil {
		return err
	}
	for i, rk := range op.RotationKeys {
		k, err := dimocrypto.DecodeDIDKey(rk)
		if err != nil {
			return fmt.Errorf("invalid rotation key [%d]: %w", i, err)
		}
		if k.IsPostQuantum() {
			return fmt.Errorf("rotation key [%d]: %w", i, ErrPQNotYetAccepted)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(op.VerificationMethods)) {
		k, err := dimocrypto.DecodeDIDKey(op.VerificationMethods[id])
		if err != nil {
			return fmt.Errorf("invalid verification method %q: %w", id, err)
		}
		if k.IsPostQuantum() {
			return fmt.Errorf("verification method %q: %w", id, ErrPQNotYetAccepted)
		}
	}
	return nil
}

// validateLimits checks the key counts (including the post-quantum budget,
// by length), the length of every did:key and the operation's encoded size. It decodes nothing, so it runs first.
func validateLimits(op *Operation) error {
	if n := len(op.RotationKeys); n > MaxRotationKeys {
		return fmt.Errorf("at most %d rotation keys, got %d", MaxRotationKeys, n)
	}
	if n := len(op.VerificationMethods); n > MaxVerificationMethods {
		return fmt.Errorf("at most %d verification methods, got %d", MaxVerificationMethods, n)
	}
	for i, rk := range op.RotationKeys {
		if len(rk) > MaxDIDKeyBytes {
			return fmt.Errorf("rotation key [%d] is longer than %d bytes", i, MaxDIDKeyBytes)
		}
	}
	pq := 0
	for _, id := range slices.Sorted(maps.Keys(op.VerificationMethods)) {
		n := len(op.VerificationMethods[id])
		if n > MaxDIDKeyBytes {
			return fmt.Errorf("verification method %q is longer than %d bytes", id, MaxDIDKeyBytes)
		}
		if n > ClassicalDIDKeyBytes {
			pq++
		}
	}
	if pq > MaxPQVerificationMethods {
		return fmt.Errorf("%w: at most %d, got %d", ErrTooManyPQKeys, MaxPQVerificationMethods, pq)
	}
	// The encoding the store keeps.
	encoded, err := json.Marshal(op)
	if err != nil {
		return fmt.Errorf("encode operation: %w", err)
	}
	if len(encoded) > MaxOperationBytes {
		return fmt.Errorf("%w: %d bytes encoded, at most %d", ErrOperationTooLarge, len(encoded), MaxOperationBytes)
	}
	return nil
}

// ValidateSubmissionSize refuses an operation whose stored encoding exceeds
// MaxSubmittedOperationBytes. It applies to registry submissions only; replay
// of accepted history is held to MaxOperationBytes (in ValidateCreate and
// ValidateUpdate).
func ValidateSubmissionSize(op *Operation) error {
	encoded, err := json.Marshal(op)
	if err != nil {
		return fmt.Errorf("encode operation: %w", err)
	}
	if len(encoded) > MaxSubmittedOperationBytes {
		return fmt.Errorf("%w: %d bytes encoded, at most %d bytes (16 KiB) on submission", ErrOperationTooLarge, len(encoded), MaxSubmittedOperationBytes)
	}
	return nil
}

// validateStateShape enforces the controlled/uncontrolled invariants on a
// state-carrying operation.
func validateStateShape(op *Operation) error {
	if op.ControlCommitment == nil {
		if len(op.VerificationMethods) == 0 {
			return errors.New("operation must have at least one verification method")
		}
		return nil
	}
	if err := control.ValidateFormat(*op.ControlCommitment); err != nil {
		return fmt.Errorf("invalid controlCommitment: %w", err)
	}
	// A controlled asset never signs grants or data; its controller acts for it.
	if len(op.VerificationMethods) != 0 {
		return errors.New("controlled DIDs must not have verification methods")
	}
	return nil
}

// ValidateAppProfile checks the app profile services of op (package app), the
// directory's first service rules: the same on a create, a plc update, a
// transfer, a revoke_since and a move, and a controlled DID may carry none. A
// tombstone carries no state and passes.
//
// It applies only when the directory accepts a new operation, never to stored
// history: ValidateCreate, ValidateUpdate and ValidateTransition do not run it,
// so a mirror replaying an operation the registry accepted before these rules
// existed does not halt on it. Readers check a profile when they read it.
func ValidateAppProfile(op *Operation) error {
	if op.IsTombstone() {
		return nil
	}
	services := make([]app.Service, 0, len(op.Services))
	for _, id := range slices.Sorted(maps.Keys(op.Services)) {
		s := op.Services[id]
		services = append(services, app.Service{ID: id, Type: s.Type, Endpoint: s.Endpoint})
	}
	return app.ValidateServices(services, op.IsControlled())
}

// ValidateDeleteMarker checks the delete marker (control.DeleteServiceID) on
// op, whose predecessor is head (nil for a genesis). The marker is allowed only
// on the tombstone of a DID with a control commitment (a car), alone, with
// endpoint soft or hard; no other operation may use its id or its type.
//
// Like ValidateAppProfile it applies only when the directory accepts a new
// operation, never to stored history a mirror replays. Resolution reads hard
// only from a marker this accepts, so a replayed marker it would refuse is a
// plain tombstone.
func ValidateDeleteMarker(op, head *Operation) error {
	marked := false
	for id, s := range op.Services {
		if id == control.DeleteServiceID || s.Type == control.DeleteServiceType {
			marked = true
			break
		}
	}
	if !marked {
		return nil
	}
	if !op.IsTombstone() {
		return fmt.Errorf("service %q (type %q) marks a car's deletion: it is allowed only on a tombstone",
			control.DeleteServiceID, control.DeleteServiceType)
	}
	if head == nil || !head.IsControlled() {
		return fmt.Errorf("service %q is allowed only on the tombstone of a DID with a control commitment", control.DeleteServiceID)
	}
	if len(op.Services) != 1 {
		return fmt.Errorf("a tombstone with service %q carries no other service", control.DeleteServiceID)
	}
	s, ok := op.Services[control.DeleteServiceID]
	if !ok || s.Type != control.DeleteServiceType {
		return fmt.Errorf("the delete marker is service %q of type %q", control.DeleteServiceID, control.DeleteServiceType)
	}
	if s.Endpoint != control.DeleteModeSoft && s.Endpoint != control.DeleteModeHard {
		return fmt.Errorf("service %q endpoint must be %q or %q", control.DeleteServiceID, control.DeleteModeSoft, control.DeleteModeHard)
	}
	return nil
}

// ValidateTransferMarker checks the prior-era marker (control.PriorEraServiceID)
// on op. The marker is allowed only on a dimo_transfer, and only as its only
// service, with endpoint protected or erasable; no other operation may use its
// id or its type, and nothing may use the type under another id.
//
// Like ValidateDeleteMarker it applies only when the directory accepts a new
// operation, never to stored history a mirror replays: resolution reads a
// marker in any other shape as protected.
//
// head is not read: a transfer already needs a controlled head
// (ValidateTransition), so the marker needs nothing of its own from it. The
// parameter keeps ValidateDeleteMarker's signature, so callers run the two
// marker rules the same way, nil for a genesis.
func ValidateTransferMarker(op, head *Operation) error {
	marked := false
	for id, s := range op.Services {
		if id == control.PriorEraServiceID || s.Type == control.PriorEraServiceType {
			marked = true
			break
		}
	}
	if !marked {
		return nil
	}
	if op.Type != OpTypeTransfer {
		return fmt.Errorf("service %q (type %q) records the seller's prior-era choice: it is allowed only on a %s",
			control.PriorEraServiceID, control.PriorEraServiceType, OpTypeTransfer)
	}
	if len(op.Services) != 1 {
		return fmt.Errorf("a %s with service %q carries no other service", OpTypeTransfer, control.PriorEraServiceID)
	}
	s, ok := op.Services[control.PriorEraServiceID]
	if !ok || s.Type != control.PriorEraServiceType {
		return fmt.Errorf("the prior-era marker is service %q of type %q", control.PriorEraServiceID, control.PriorEraServiceType)
	}
	if s.Endpoint != control.PriorEraProtected && s.Endpoint != control.PriorEraErasable {
		return fmt.Errorf("service %q endpoint must be %q or %q", control.PriorEraServiceID, control.PriorEraProtected, control.PriorEraErasable)
	}
	return nil
}

// hardDeleteMarker reports whether op carries the hard delete marker exactly as
// ValidateDeleteMarker accepts it: the only service, its id, type and endpoint
// equal byte for byte. Whether the DID is controlled is the caller's to check.
func (o *Operation) hardDeleteMarker() bool {
	if !o.IsTombstone() || len(o.Services) != 1 {
		return false
	}
	s, ok := o.Services[control.DeleteServiceID]
	return ok && s.Type == control.DeleteServiceType && s.Endpoint == control.DeleteModeHard
}

// priorEraErasable reports whether op is a transfer carrying the prior-era
// marker with endpoint erasable, read strictly: the marker is the only
// service, its id, type and endpoint equal byte for byte. A transfer with no
// marker, the protected marker, or a marker in any other shape replayed from
// older history is protected.
func (o *Operation) priorEraErasable() bool {
	if o.Type != OpTypeTransfer || len(o.Services) != 1 {
		return false
	}
	s, ok := o.Services[control.PriorEraServiceID]
	return ok && s.Type == control.PriorEraServiceType && s.Endpoint == control.PriorEraErasable
}

// eraOpening is what opened a control era. A hard delete walks back through
// the eras a revoke_since or an erasable transfer opened, and stops at the
// genesis era or one a protected transfer opened.
type eraOpening int

const (
	openedByGenesis eraOpening = iota
	openedByRevokeSince
	openedByProtectedTransfer
	openedByErasableTransfer
)

// joinsHardDelete reports whether a hard delete that covers an era opened this
// way also covers the era before it: the same controller held that one too
// (revoke_since), or its controller consented at the sale (erasable transfer).
func (o eraOpening) joinsHardDelete() bool {
	return o == openedByRevokeSince || o == openedByErasableTransfer
}

// ValidateUpdate checks that an update operation is well-formed on its own,
// including, for every type that carries state, that its keys decode. Use
// ValidateTransition to check it against the current state.
func ValidateUpdate(op *Operation) error {
	if err := validateLimits(op); err != nil {
		return err
	}
	if op.Prev == nil {
		return errors.New("update operation must reference a previous CID")
	}
	if op.Sig == "" {
		return errors.New("operation must be signed")
	}

	switch op.Type {
	case OpTypeCreate:
		if op.EffectiveAt != nil || op.RevokeSince != nil {
			return errors.New("plc_operation must not set effectiveAt or revokeSince")
		}
		if len(op.RotationKeys) == 0 {
			return errors.New("update operation must have at least one rotation key")
		}
		return validateState(op)
	case OpTypeTransfer:
		if len(op.RotationKeys) == 0 {
			return errors.New("transfer must set the new controller's rotation keys")
		}
		if op.ControlCommitment == nil {
			return errors.New("transfer must set a new controlCommitment")
		}
		if op.RevokeSince != nil {
			return errors.New("transfer must not set revokeSince")
		}
		if _, err := parseTimestamp(op.EffectiveAt, "effectiveAt"); err != nil {
			return err
		}
		return validateState(op)
	case OpTypeRevokeSince:
		if len(op.RotationKeys) == 0 {
			return errors.New("revoke_since must keep at least one rotation key")
		}
		if op.ControlCommitment == nil {
			return errors.New("revoke_since must set a new controlCommitment: it starts a new era")
		}
		since, err := parseTimestamp(op.RevokeSince, "revokeSince")
		if err != nil {
			return err
		}
		issued, err := parseTimestamp(op.EffectiveAt, "effectiveAt")
		if err != nil {
			return err
		}
		if !since.Before(issued) {
			return errors.New("revokeSince must be before effectiveAt")
		}
		return validateState(op)
	case OpTypeMove:
		if len(op.RotationKeys) == 0 {
			return errors.New("dimo_move must set the new controller's rotation keys")
		}
		if op.ControlCommitment == nil {
			return errors.New("dimo_move must set the new controlCommitment")
		}
		if op.RevokeSince != nil {
			return errors.New("dimo_move must not set revokeSince")
		}
		if _, err := parseTimestamp(op.EffectiveAt, "effectiveAt"); err != nil {
			return err
		}
		return validateState(op)
	case OpTypeTombstone:
		if op.RevokeSince != nil {
			return errors.New("tombstone must not set revokeSince")
		}
		if op.EffectiveAt != nil {
			if _, err := parseTimestamp(op.EffectiveAt, "effectiveAt"); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown operation type %q", op.Type)
	}
}

// ValidateTransition checks that op is a legal successor of head given the
// resolved control state. now is the directory's clock.
func ValidateTransition(head *Operation, state *control.State, op *Operation, now time.Time) error {
	if head.IsTombstone() {
		return errors.New("DID has been deactivated")
	}

	switch op.Type {
	case OpTypeCreate:
		if !equalCommitment(head.ControlCommitment, op.ControlCommitment) {
			return errors.New("controlCommitment can only change through dimo_transfer, dimo_revoke_since or dimo_move")
		}
		return nil

	case OpTypeTransfer:
		cur := state.Current()
		if cur == nil || !head.IsControlled() {
			return errors.New("transfer requires a controlled DID")
		}
		if *op.ControlCommitment == *head.ControlCommitment {
			return errors.New("transfer must set a different controlCommitment")
		}
		at, _ := parseTimestamp(op.EffectiveAt, "effectiveAt")
		if err := withinSkew(at, now, "effectiveAt"); err != nil {
			return err
		}
		if cur.Start != nil && !at.After(*cur.Start) {
			return fmt.Errorf("effectiveAt must be after the current era start %s", cur.Start.Format(time.RFC3339))
		}
		return nil

	case OpTypeRevokeSince:
		cur := state.Current()
		if cur == nil || !head.IsControlled() {
			return errors.New("revoke_since requires a controlled DID")
		}
		if !sameStateExceptCustody(head, op) {
			return errors.New("revoke_since may only rotate rotationKeys and re-commit control")
		}
		if *op.ControlCommitment == *head.ControlCommitment {
			return errors.New("revoke_since must set a different controlCommitment: it starts a new era")
		}
		issued, _ := parseTimestamp(op.EffectiveAt, "effectiveAt")
		if err := withinSkew(issued, now, "effectiveAt"); err != nil {
			return err
		}
		since, _ := parseTimestamp(op.RevokeSince, "revokeSince")
		if cur.Start != nil && since.Before(*cur.Start) {
			return fmt.Errorf("revokeSince must be within the current era (starts %s)", cur.Start.Format(time.RFC3339))
		}
		return nil

	case OpTypeMove:
		cur := state.Current()
		if cur == nil || !head.IsControlled() {
			return errors.New("dimo_move requires a controlled DID with a current era")
		}
		// Before the commitment is read: this also refuses a move that drops it.
		if !sameStateExceptCustody(head, op) {
			return errors.New("dimo_move may only rotate rotationKeys and re-commit control")
		}
		// The era's commitment is the one resolution replaces; the head's is the
		// same one unless the store holds a row resolution skipped.
		if *op.ControlCommitment == cur.Commitment || *op.ControlCommitment == *head.ControlCommitment {
			return errors.New("dimo_move must set a different controlCommitment")
		}
		at, _ := parseTimestamp(op.EffectiveAt, "effectiveAt")
		if err := withinSkew(at, now, "effectiveAt"); err != nil {
			return err
		}
		if cur.Start != nil && !at.After(*cur.Start) {
			return fmt.Errorf("effectiveAt must be after the current era start %s", cur.Start.Format(time.RFC3339))
		}
		return nil

	case OpTypeTombstone:
		// A controlled DID must timestamp its deactivation, so that resolution can
		// close the final era. Without an end the era reads as live forever, and
		// grants over a scrapped or stolen asset keep verifying.
		if head.IsControlled() {
			at, err := parseTimestamp(op.EffectiveAt, "effectiveAt")
			if err != nil {
				return fmt.Errorf("deactivating a controlled DID requires effectiveAt: %w", err)
			}
			if err := withinSkew(at, now, "effectiveAt"); err != nil {
				return err
			}
			cur := state.Current()
			if cur != nil && cur.Start != nil && at.Before(*cur.Start) {
				return fmt.Errorf("effectiveAt must be within the current era (starts %s)", cur.Start.Format(time.RFC3339))
			}
		}
		return nil

	default:
		return fmt.Errorf("unknown operation type %q", op.Type)
	}
}

// ValidateMoveCommitment checks a dimo_move against log, the DID's whole
// operation log oldest first: its controlCommitment must be one no operation
// in the log has carried. ValidateTransition sees only the current era and the
// head, and a move may replace an era's commitment more than once, so without
// this a move back to an era's earlier commitment would make an opening its
// old holder still keeps verify again, with no acceptance signed for it, and
// revive the grants rooted in that opening. Another era's commitment is
// refused too: the log never needs it again. Other operation types, and a
// move without a commitment (ValidateUpdate's to refuse), pass.
//
// Submission and replay both run it: the rule shipped with dimo_move, so
// no stored history breaks it.
func ValidateMoveCommitment(log []Operation, op *Operation) error {
	if op.Type != OpTypeMove || op.ControlCommitment == nil {
		return nil
	}
	for i := range log {
		if c := log[i].ControlCommitment; c != nil && *c == *op.ControlCommitment {
			return errors.New("dimo_move must set a controlCommitment the DID has never held: this one was already held, and an opening of it would verify again")
		}
	}
	return nil
}

// ResolveControlState derives the control era history from an operation log.
// Operations are assumed to have been validated on submission.
func ResolveControlState(didStr string, ops []Operation) *control.State {
	state := &control.State{DID: didStr, Eras: []control.Era{}}
	// opened[k] is what opened state.Eras[k]; the two grow together.
	var opened []eraOpening
	for i := range ops {
		op := &ops[i]
		switch op.Type {
		case OpTypeCreate:
			if op.IsGenesis() && op.ControlCommitment != nil {
				state.Eras = append(state.Eras, control.Era{Number: 0, Commitment: *op.ControlCommitment})
				opened = append(opened, openedByGenesis)
			}
		case OpTypeTransfer:
			cur := state.Current()
			at, err := parseTimestamp(op.EffectiveAt, "effectiveAt")
			// Submission validation requires a commitment, but resolution runs over
			// whatever the store holds: a hand-inserted row or a restore must not
			// panic every read of this DID.
			if cur == nil || err != nil || op.ControlCommitment == nil {
				continue
			}
			cur.End = &at
			state.Eras = append(state.Eras, control.Era{
				Number:     cur.Number + 1,
				Start:      &at,
				Commitment: *op.ControlCommitment,
			})
			if op.priorEraErasable() {
				opened = append(opened, openedByErasableTransfer)
			} else {
				opened = append(opened, openedByProtectedTransfer)
			}
		case OpTypeRevokeSince:
			cur := state.Current()
			since, err1 := parseTimestamp(op.RevokeSince, "revokeSince")
			issued, err2 := parseTimestamp(op.EffectiveAt, "effectiveAt")
			if cur == nil || err1 != nil || err2 != nil || op.ControlCommitment == nil {
				continue
			}
			cur.Revocations = append(cur.Revocations, control.Revocation{From: since, To: issued})
			cur.End = &issued
			// The window travels into the new era as well. It filters on commit
			// time, not on which era a record names, so a delegation committed
			// inside the window must stay void even though the controller has
			// published an opening for the era that follows it.
			state.Eras = append(state.Eras, control.Era{
				Number:      cur.Number + 1,
				Start:       &issued,
				Commitment:  *op.ControlCommitment,
				Revocations: slices.Clone(cur.Revocations),
			})
			opened = append(opened, openedByRevokeSince)
		case OpTypeMove:
			// The current era passes to another controller of record: its
			// commitment is replaced and nothing else is. It opens no era, so
			// what opened this one, which a hard delete walks by, stays. The
			// time is not used, but a row whose effectiveAt does not parse is
			// skipped, as a transfer's or a revoke_since's is.
			cur := state.Current()
			if _, err := parseTimestamp(op.EffectiveAt, "effectiveAt"); cur == nil || err != nil || op.ControlCommitment == nil {
				continue
			}
			cur.Commitment = *op.ControlCommitment
		case OpTypeTombstone:
			// Deactivation is terminal: close the final era so nothing reads as
			// live, and mark the state so State.Current reports no controller.
			if cur := state.Current(); cur != nil {
				if cur.End == nil {
					if at, err := parseTimestamp(op.EffectiveAt, "effectiveAt"); err == nil {
						cur.End = &at
					}
				}
				// A hard delete (control.DeleteModeHard) covers the era this
				// tombstone closes and walks back from it: across a revoke_since,
				// which keeps the controller, and across an erasable transfer,
				// whose seller consented. It stops at the latest era a protected
				// transfer opened, or at the genesis era, and the deleted history
				// starts where that era does. The genesis era has no Start, so
				// reaching it deletes the whole history: HardDeletedFrom stays nil.
				if op.hardDeleteMarker() {
					state.HardDeleted = true
					k := len(state.Eras) - 1
					for k > 0 && opened[k].joinsHardDelete() {
						k--
					}
					if start := state.Eras[k].Start; start != nil {
						from := *start
						state.HardDeletedFrom = &from
					}
				}
			}
			state.Deactivated = true
		default:
			// Unknown types never reach the store: ValidateCreate and ValidateUpdate
			// reject them on submission. Ignoring one here keeps resolution total.
		}
	}
	return state
}

// VerifyOperationSignature verifies that the operation's signature is valid
// against one of the provided authorized keys (rotation keys from the current state).
func VerifyOperationSignature(op *Operation, authorizedKeys []string) error {
	unsigned := op.ToUnsigned()

	data, err := json.Marshal(unsigned)
	if err != nil {
		return fmt.Errorf("marshal unsigned operation: %w", err)
	}

	// Try each authorized key until one verifies.
	var lastErr error
	for _, key := range authorizedKeys {
		if err := dimocrypto.VerifyWithDIDKey(key, data, op.Sig); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}

	if lastErr != nil {
		return fmt.Errorf("no authorized key verified the signature: %w", lastErr)
	}
	return errors.New("no authorized keys provided")
}

func parseTimestamp(s *string, field string) (time.Time, error) {
	if s == nil {
		return time.Time{}, fmt.Errorf("%s is required", field)
	}
	t, err := time.Parse(time.RFC3339, *s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid %s: %w", field, err)
	}
	return t.UTC(), nil
}

func withinSkew(t, now time.Time, field string) error {
	if d := t.Sub(now); d > MaxClockSkew || d < -MaxClockSkew {
		return fmt.Errorf("%s must be within %s of the directory clock", field, MaxClockSkew)
	}
	return nil
}

func equalCommitment(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// sameStateExceptCustody reports whether two operations describe the same DID
// state apart from the custody material — the rotation keys and the control
// commitment — which dimo_revoke_since and dimo_move are allowed to replace.
func sameStateExceptCustody(a, b *Operation) bool {
	return maps.Equal(a.VerificationMethods, b.VerificationMethods) &&
		slices.Equal(a.AlsoKnownAs, b.AlsoKnownAs) &&
		maps.Equal(withoutPriorEra(a.Services), withoutPriorEra(b.Services)) &&
		(a.ControlCommitment == nil) == (b.ControlCommitment == nil)
}

// withoutPriorEra returns services without the prior-era marker: a transfer
// carries it, the operation after it must not, and neither is a change of
// state. The input is not modified.
func withoutPriorEra(services map[string]Service) map[string]Service {
	if _, ok := services[control.PriorEraServiceID]; !ok {
		return services
	}
	out := maps.Clone(services)
	delete(out, control.PriorEraServiceID)
	return out
}
