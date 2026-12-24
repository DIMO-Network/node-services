package did

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/b64url"
	"github.com/DIMO-Network/node-services/did-directory/internal/strictjson"
	"github.com/DIMO-Network/node-services/did-directory/pkg/app"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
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

// NetworkProd is the production registry's network. A genesis there leaves its
// network field out; on every other network it carries the name.
const NetworkProd = "prod"

// Limits on an operation. The directory takes operations from anyone, and
// ValidateCreate and ValidateUpdate check these before any key is decoded or
// any signature tried, so an anonymous request cannot buy CPU with a long key
// list or a long key. base58 decoding is quadratic.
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
	// MaxOperationBytes bounds an operation's stored (JSON) encoding.
	MaxOperationBytes = 64 << 10
	// MaxLogBytes bounds the stored encodings of one DID's operations, summed.
	// The registry applies it to a new operation, never to a tombstone and
	// never to history a mirror replays. MAX_OPERATIONS_PER_DID operations of
	// MaxOperationBytes would be 62.5 MiB, which anyone may fetch with
	// GET /:did/log/audit.
	MaxLogBytes = 16 << 20

	// maxAlgBytes bounds alg before an error quotes it. The longest known one
	// is 9 bytes.
	maxAlgBytes = 16
	// maxNetworkBytes bounds network, as networkPattern does.
	maxNetworkBytes = 32
	// maxRevealRefBytes bounds the two identifiers of a controlReveal. A DID is
	// 33 bytes and a CID 46.
	maxRevealRefBytes = 64
	// saltChars is a 32-byte salt in base64url without padding.
	saltChars = 43
)

var (
	networkPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	// idPattern keeps the order of a JSON object's keys the same in Go, which
	// sorts by UTF-8 bytes, and in JavaScript, which sorts by UTF-16 units.
	idPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// didPattern is every string DeriveFromGenesis can return. IsValidDID takes
	// more, and a reveal's controller is looked up in the store.
	didPattern = regexp.MustCompile(`^did:dimo:[a-z2-7]{24}$`)
)

// Service represents a DID service endpoint.
type Service struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
}

// Operation represents a signed DID operation in the operation log.
//
// The order of the fields is part of the format: SigningBytes is the JSON of
// every field but Sig, in this order. A new field goes into UnsignedOperation,
// ToUnsigned and Signed as well.
type Operation struct {
	Type string `json:"type"`
	// Network is on a genesis alone, and names the registry's network unless
	// that is NetworkProd.
	Network             string             `json:"network,omitempty"`
	RotationKeys        []string           `json:"rotationKeys"`
	VerificationMethods map[string]string  `json:"verificationMethods"`
	AlsoKnownAs         []string           `json:"alsoKnownAs"`
	Services            map[string]Service `json:"services"`
	ControlCommitment   *string            `json:"controlCommitment,omitempty"`
	// PQCommits are commitments to ML-DSA keys that may take the DID over after
	// the sunset (package pqcommit). They are state: an update that leaves
	// them out removes them.
	PQCommits []string `json:"pqCommits,omitempty"`
	// PQReveal and ControlReveal each authorize the one operation that carries
	// them, and are not state.
	PQReveal      *PQReveal      `json:"pqReveal,omitempty"`
	ControlReveal *ControlReveal `json:"controlReveal,omitempty"`
	EffectiveAt   *string        `json:"effectiveAt,omitempty"`
	RevokeSince   *string        `json:"revokeSince,omitempty"`
	Prev          *string        `json:"prev"`
	// Alg is the algorithm of Sig, one of the didkey.Alg constants. It is
	// inside the signed bytes, the CID and the DID.
	Alg string `json:"alg"`
	Sig string `json:"sig"`
}

// UnsignedOperation is an operation without its signature: what is signed, and
// what the CID and the DID hash.
type UnsignedOperation struct {
	Type                string             `json:"type"`
	Network             string             `json:"network,omitempty"`
	RotationKeys        []string           `json:"rotationKeys"`
	VerificationMethods map[string]string  `json:"verificationMethods"`
	AlsoKnownAs         []string           `json:"alsoKnownAs"`
	Services            map[string]Service `json:"services"`
	ControlCommitment   *string            `json:"controlCommitment,omitempty"`
	PQCommits           []string           `json:"pqCommits,omitempty"`
	PQReveal            *PQReveal          `json:"pqReveal,omitempty"`
	ControlReveal       *ControlReveal     `json:"controlReveal,omitempty"`
	EffectiveAt         *string            `json:"effectiveAt,omitempty"`
	RevokeSince         *string            `json:"revokeSince,omitempty"`
	Prev                *string            `json:"prev"`
	Alg                 string             `json:"alg"`
}

// PQReveal opens one of an uncontrolled DID's pqCommits.
type PQReveal struct {
	Key  string `json:"key"`  // did:key of the committed ML-DSA-65 or ML-DSA-87 key
	Salt string `json:"salt"` // its salt, 32 bytes in canonical base64url
}

// ControlReveal opens a controlled DID's controlCommitment, for its
// controller's post-quantum rotation keys to sign.
type ControlReveal struct {
	Controller     string `json:"controller"`     // the DID the commitment opens to
	ControllerHead string `json:"controllerHead"` // CID of the controller operation whose rotation keys sign
	Era            uint64 `json:"era"`            // the era number in the opening
	Salt           string `json:"salt"`           // the opening's salt, 32 bytes in canonical base64url
}

// ToUnsigned strips the signature from an operation.
func (o *Operation) ToUnsigned() *UnsignedOperation {
	return &UnsignedOperation{
		Type:                o.Type,
		Network:             o.Network,
		RotationKeys:        o.RotationKeys,
		VerificationMethods: o.VerificationMethods,
		AlsoKnownAs:         o.AlsoKnownAs,
		Services:            o.Services,
		ControlCommitment:   o.ControlCommitment,
		PQCommits:           o.PQCommits,
		PQReveal:            o.PQReveal,
		ControlReveal:       o.ControlReveal,
		EffectiveAt:         o.EffectiveAt,
		RevokeSince:         o.RevokeSince,
		Prev:                o.Prev,
		Alg:                 o.Alg,
	}
}

// Signed is u with alg and sig set. The two share u's maps and slices.
func (u *UnsignedOperation) Signed(alg, sig string) *Operation {
	return &Operation{
		Type:                u.Type,
		Network:             u.Network,
		RotationKeys:        u.RotationKeys,
		VerificationMethods: u.VerificationMethods,
		AlsoKnownAs:         u.AlsoKnownAs,
		Services:            u.Services,
		ControlCommitment:   u.ControlCommitment,
		PQCommits:           u.PQCommits,
		PQReveal:            u.PQReveal,
		ControlReveal:       u.ControlReveal,
		EffectiveAt:         u.EffectiveAt,
		RevokeSince:         u.RevokeSince,
		Prev:                u.Prev,
		Alg:                 alg,
		Sig:                 sig,
	}
}

// SigningBytes is the message an operation's signature covers, under
// didkey.DomainOp: the JSON of the operation without sig, exactly as
// encoding/json writes it (fields in order, map keys sorted, HTML-safe escapes,
// no white space).
func (o *Operation) SigningBytes() ([]byte, error) {
	data, err := json.Marshal(o.ToUnsigned())
	if err != nil {
		return nil, fmt.Errorf("marshal unsigned operation: %w", err)
	}
	return data, nil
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

// ValidateNetwork checks a registry's own network name (REGISTRY_NETWORK).
func ValidateNetwork(network string) error {
	if !networkPattern.MatchString(network) {
		return fmt.Errorf("network must be %q or match %s, got %q", NetworkProd, networkPattern, network)
	}
	return nil
}

// ValidateCreate checks that a genesis operation is well-formed on its own, for
// a registry of the given network. An operation that breaks several rules
// reports the first of: limits, alg, sig, network, type, reveal, then
// validateState's.
func ValidateCreate(op *Operation, network string) error {
	if err := validateLimits(op); err != nil {
		return err
	}
	if _, err := didkey.CheckSignature(op.Alg, op.Sig); err != nil {
		return err
	}
	if err := validateGenesisNetwork(op, network); err != nil {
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
	if op.EffectiveAt != nil || op.RevokeSince != nil {
		return errors.New("genesis operation must not set effectiveAt or revokeSince")
	}
	if op.PQReveal != nil || op.ControlReveal != nil {
		return ErrRevealOnGenesis
	}
	return validateState(op)
}

// validateGenesisNetwork checks that a genesis was made for this registry's
// network. The DID derives from the genesis, so the same keys have another DID
// on every network and one network's log cannot be replayed onto another. A
// prod genesis leaves the field out, and has no second form that spells it.
func validateGenesisNetwork(op *Operation, network string) error {
	if err := ValidateNetwork(network); err != nil {
		return fmt.Errorf("%w: this registry's own is not set: %v", ErrNetwork, err)
	}
	if network == NetworkProd {
		if op.Network != "" {
			return fmt.Errorf("%w: a genesis on prod carries no network, this one names %q", ErrNetwork, op.Network)
		}
		return nil
	}
	if op.Network != network {
		return fmt.Errorf("%w: the genesis names %q, this registry is %q", ErrNetwork, op.Network, network)
	}
	return nil
}

// validateState checks an operation that carries DID state, in this order: the
// form of its commitments and reveals, its ids, its shape as a controlled or
// uncontrolled DID, then its keys. It runs on every type that sets state, not
// only on the genesis.
func validateState(op *Operation) error {
	if err := pqcommit.Validate(op.PQCommits); err != nil {
		return err
	}
	if err := validateReveals(op); err != nil {
		return err
	}
	if err := validateIDs(op); err != nil {
		return err
	}
	if err := validateStateShape(op); err != nil {
		return err
	}
	return validateKeys(op)
}

// validateReveals checks the form of a reveal, not what it opens. An operation
// carries at most one. validateLimits has checked the salts' length, and a
// canonical string of that length is 32 bytes. One that is not canonical is
// both ErrBadPQReveal and ErrNonCanonical.
func validateReveals(op *Operation) error {
	if op.PQReveal != nil && op.ControlReveal != nil {
		return fmt.Errorf("%w: pqReveal and controlReveal exclude each other", ErrBadPQReveal)
	}
	if r := op.PQReveal; r != nil {
		k, err := didkey.Decode(r.Key)
		if err != nil {
			return fmt.Errorf("%w: pqReveal.key: %v", ErrBadPQReveal, err)
		}
		if !k.IsPostQuantum() {
			return fmt.Errorf("%w: pqReveal.key is an %s key, not an ML-DSA one", ErrBadPQReveal, k.Algorithm())
		}
		if _, err := b64url.Decode(r.Salt); err != nil {
			return fmt.Errorf("%w: pqReveal.salt: %w", ErrBadPQReveal, err)
		}
	}
	if r := op.ControlReveal; r != nil {
		if !didPattern.MatchString(r.Controller) {
			return fmt.Errorf("%w: controlReveal.controller %q does not match %s", ErrBadPQReveal, r.Controller, didPattern)
		}
		if !isCID(r.ControllerHead) {
			return fmt.Errorf("%w: controlReveal.controllerHead %q is not an operation's CID", ErrBadPQReveal, r.ControllerHead)
		}
		if _, err := b64url.Decode(r.Salt); err != nil {
			return fmt.Errorf("%w: controlReveal.salt: %w", ErrBadPQReveal, err)
		}
	}
	return nil
}

// validateIDs checks the id of every verification method and service.
func validateIDs(op *Operation) error {
	for _, id := range slices.Sorted(maps.Keys(op.VerificationMethods)) {
		if !idPattern.MatchString(id) {
			return fmt.Errorf("%w: verification method %s must match %s", ErrBadID, strictjson.Quote(id), idPattern)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(op.Services)) {
		if !idPattern.MatchString(id) {
			return fmt.Errorf("%w: service %s must match %s", ErrBadID, strictjson.Quote(id), idPattern)
		}
	}
	return nil
}

// validateKeys checks that every rotation key and verification method decodes,
// that the rotation keys are of one class, and that only classical ones stand
// beside commitments. A key that does not decode would freeze the DID (no later
// operation could verify) or make it unresolvable.
func validateKeys(op *Operation) error {
	pqRotation := 0
	for i, rk := range op.RotationKeys {
		k, err := didkey.Decode(rk)
		if err != nil {
			return fmt.Errorf("%w: rotation key [%d]: %v", ErrInvalidKey, i, err)
		}
		if k.IsPostQuantum() {
			pqRotation++
		}
	}
	pqMethod := ""
	for _, id := range slices.Sorted(maps.Keys(op.VerificationMethods)) {
		k, err := didkey.Decode(op.VerificationMethods[id])
		if err != nil {
			return fmt.Errorf("%w: verification method %q: %v", ErrInvalidKey, id, err)
		}
		if k.IsPostQuantum() {
			pqMethod = id
		}
	}
	if pqRotation != 0 && pqRotation != len(op.RotationKeys) {
		return fmt.Errorf("%w: %d of %d are post-quantum", ErrMixedRotationKeys, pqRotation, len(op.RotationKeys))
	}
	if pqRotation != 0 && len(op.PQCommits) != 0 {
		return ErrCommitOnLockedDID
	}
	if pqRotation != 0 {
		return fmt.Errorf("rotation keys: %w", ErrPQNotYetAccepted)
	}
	if pqMethod != "" {
		return fmt.Errorf("verification method %q: %w", pqMethod, ErrPQNotYetAccepted)
	}
	return nil
}

// validateLimits checks every count and length and the operation's encoded
// size. It decodes no key, so it runs first. A field whose length alone makes
// it malformed gets the error its own rule would give.
func validateLimits(op *Operation) error {
	if n := len(op.Alg); n > maxAlgBytes {
		return fmt.Errorf("%w: %d bytes long", ErrUnknownAlg, n)
	}
	if n := len(op.Network); n > maxNetworkBytes {
		return fmt.Errorf("%w: network is %d bytes, at most %d", ErrNetwork, n, maxNetworkBytes)
	}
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
			return fmt.Errorf("verification method %s is longer than %d bytes", strictjson.Quote(id), MaxDIDKeyBytes)
		}
		if n > ClassicalDIDKeyBytes {
			pq++
		}
	}
	if pq > MaxPQVerificationMethods {
		return fmt.Errorf("%w: at most %d, got %d", ErrTooManyPQKeys, MaxPQVerificationMethods, pq)
	}
	if c := op.ControlCommitment; c != nil && len(*c) != control.CommitmentLen {
		return fmt.Errorf("%w: controlCommitment is %d characters, not %d", ErrNonCanonical, len(*c), control.CommitmentLen)
	}
	if n := len(op.PQCommits); n > pqcommit.Max {
		return fmt.Errorf("%w: %d commitments, at most %d", ErrBadPQCommit, n, pqcommit.Max)
	}
	for i, c := range op.PQCommits {
		if len(c) != pqcommit.Len {
			return fmt.Errorf("%w: entry %d is %d characters, not %d", ErrBadPQCommit, i, len(c), pqcommit.Len)
		}
	}
	if err := validateRevealLimits(op); err != nil {
		return err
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

func validateRevealLimits(op *Operation) error {
	if r := op.PQReveal; r != nil {
		if len(r.Key) > MaxDIDKeyBytes {
			return fmt.Errorf("%w: pqReveal.key is longer than %d bytes", ErrBadPQReveal, MaxDIDKeyBytes)
		}
		if err := checkSaltLength("pqReveal.salt", r.Salt); err != nil {
			return err
		}
	}
	if r := op.ControlReveal; r != nil {
		if len(r.Controller) > maxRevealRefBytes || len(r.ControllerHead) > maxRevealRefBytes {
			return fmt.Errorf("%w: controlReveal.controller and controllerHead are at most %d bytes", ErrBadPQReveal, maxRevealRefBytes)
		}
		if err := checkSaltLength("controlReveal.salt", r.Salt); err != nil {
			return err
		}
	}
	return nil
}

// checkSaltLength checks that a salt is as long as 32 bytes in base64url. One of
// another length is refused whatever it holds, and decoding it, which costs no
// more than reading it did, only tells whether it is also not canonical, as
// padding makes it.
func checkSaltLength(field, salt string) error {
	if len(salt) == saltChars {
		return nil
	}
	err := fmt.Errorf("%w: %s is %d characters, not %d", ErrBadPQReveal, field, len(salt), saltChars)
	if _, notCanonical := b64url.Decode(salt); notCanonical != nil {
		return fmt.Errorf("%w: %w", err, notCanonical)
	}
	return err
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
	// After the sunset its controller's keys take it over, through
	// controlCommitment.
	if len(op.PQCommits) != 0 {
		return ErrPQCommitOnControlled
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
// operation, never to stored history a mirror replays, except that
// ValidateUpdate holds every tombstone's marker to its exact form. Resolution
// reads hard only from a marker this accepts, so a marker it would refuse, on
// another operation or on a person's tombstone, deletes nothing.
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
	return checkDeleteMarker(op.Services)
}

// checkDeleteMarker checks that a tombstone's services are exactly the delete
// marker: one service, with its id, its type and endpoint soft or hard.
func checkDeleteMarker(services map[string]Service) error {
	if len(services) != 1 {
		return fmt.Errorf("the delete marker, service %q, stands alone", control.DeleteServiceID)
	}
	s, ok := services[control.DeleteServiceID]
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
// including, for every type that carries state, that its keys decode. An
// operation that breaks several rules reports the first of: limits, alg, sig,
// network, type, then validateState's, or for a tombstone its fields and its
// reveal. Use ValidateTransition to check it against the current state.
func ValidateUpdate(op *Operation) error {
	if err := validateLimits(op); err != nil {
		return err
	}
	if _, err := didkey.CheckSignature(op.Alg, op.Sig); err != nil {
		return err
	}
	if op.Network != "" {
		return fmt.Errorf("%w: an operation on an existing DID carries no network", ErrNetwork)
	}
	if err := validateUpdateType(op); err != nil {
		return err
	}
	if op.IsTombstone() {
		if err := validateTombstone(op); err != nil {
			return err
		}
		if err := validateReveals(op); err != nil {
			return err
		}
	} else if err := validateState(op); err != nil {
		return err
	}
	// No rule says yet what a reveal authorizes, so none enters a log.
	if op.PQReveal != nil || op.ControlReveal != nil {
		return fmt.Errorf("reveal: %w", ErrPQNotYetAccepted)
	}
	return nil
}

// validateTombstone checks that a tombstone sets no state: whatever it carried
// would never be read, and its signer may believe otherwise. Its services are
// empty or exactly the delete marker. That only a car's tombstone carries one
// is ValidateDeleteMarker's to check, which knows the head.
func validateTombstone(op *Operation) error {
	field := ""
	switch {
	case len(op.RotationKeys) != 0:
		field = "rotationKeys"
	case len(op.VerificationMethods) != 0:
		field = "verificationMethods"
	case len(op.AlsoKnownAs) != 0:
		field = "alsoKnownAs"
	case op.ControlCommitment != nil:
		field = "controlCommitment"
	case len(op.PQCommits) != 0:
		field = "pqCommits"
	}
	if field != "" {
		return fmt.Errorf("%w: it sets %s", ErrTombstoneState, field)
	}
	if len(op.Services) != 0 {
		if err := checkDeleteMarker(op.Services); err != nil {
			return fmt.Errorf("%w: %v", ErrTombstoneState, err)
		}
	}
	return nil
}

// validateUpdateType checks the fields each operation type needs and those it
// must not set.
func validateUpdateType(op *Operation) error {
	if op.Prev == nil {
		return errors.New("update operation must reference a previous CID")
	}

	switch op.Type {
	case OpTypeCreate:
		if op.EffectiveAt != nil || op.RevokeSince != nil {
			return errors.New("plc_operation must not set effectiveAt or revokeSince")
		}
		if len(op.RotationKeys) == 0 {
			return errors.New("update operation must have at least one rotation key")
		}
		return nil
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
		return nil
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
		return nil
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
		return nil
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

// VerifyOperationSignature checks op's signature against the keys that may sign
// it and returns the one that verified. Only keys of op's alg are tried, so a
// signature always counts in the class alg names. With none it is
// ErrNoKeyForAlg; when none of them verifies, ErrBadSignature.
func VerifyOperationSignature(op *Operation, keys []string) (*didkey.PublicKey, error) {
	m, err := op.SigningBytes()
	if err != nil {
		return nil, err
	}
	var refused error
	for _, key := range keys {
		k, err := didkey.Decode(key)
		if err != nil {
			return nil, fmt.Errorf("%w: authorized key: %v", ErrInvalidKey, err)
		}
		if k.Algorithm() != op.Alg {
			continue
		}
		if refused = k.VerifyDomain(didkey.DomainOp, m, op.Sig); refused == nil {
			return k, nil
		}
	}
	if refused == nil {
		return nil, fmt.Errorf("%w: %s", ErrNoKeyForAlg, op.Alg)
	}
	return nil, fmt.Errorf("no authorized %s key verifies the operation: %w", op.Alg, refused)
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
