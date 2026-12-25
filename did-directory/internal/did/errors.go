package did

import (
	"errors"

	"github.com/DIMO-Network/node-services/did-directory/internal/strictjson"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
)

// The reasons the registry refuses an operation or a mirror stops at a record.
// Match them with errors.Is. A rejection's body holds the text, and an
// operation that breaks two rules reports the one checked first (ValidateCreate
// and ValidateUpdate give the order). Those another package defines are the
// same values here.

// What an operation says on its own.
var (
	ErrUnknownField = strictjson.ErrUnknownField // a key that is unknown, in the wrong case, or repeated
	ErrUnknownAlg   = didkey.ErrUnknownAlg       // alg is missing or none of the four
	ErrNonCanonical = didkey.ErrNonCanonical     // a second spelling of a value that has one
	ErrBadSignature = didkey.ErrBadSignature     // sig has the wrong length for alg, or no key verifies it

	// ErrOperationTooLarge means the encoding exceeds MaxOperationBytes. The
	// registry answers it with 413.
	ErrOperationTooLarge = errors.New("operation too large")
	// ErrTooManyPQKeys means more than MaxPQVerificationMethods verification
	// methods are long enough to be post-quantum.
	ErrTooManyPQKeys = errors.New("too many post-quantum verification methods")
	// ErrNetwork means a genesis is for another network than the registry's,
	// or an operation after the genesis names one.
	ErrNetwork = errors.New("wrong network")
	// ErrTombstoneState means a tombstone carries state.
	ErrTombstoneState = errors.New("a tombstone carries no state")
	// ErrBadID means a verification method or service id is outside the grammar.
	ErrBadID = errors.New("malformed id")
	// ErrInvalidKey means a rotation key or verification method does not decode.
	ErrInvalidKey = errors.New("invalid key")
	// ErrMixedRotationKeys means classical and post-quantum rotation keys stand
	// together.
	ErrMixedRotationKeys = errors.New("rotation keys must be all classical or all post-quantum")
)

// Commitments and reveals.
var (
	ErrBadPQCommit = pqcommit.ErrBadPQCommit // pqCommits is malformed, too long, unsorted or repeats

	// ErrCommitOnLockedDID means pqCommits stand beside post-quantum rotation keys.
	ErrCommitOnLockedDID = errors.New("pqCommits need classical rotation keys")
	// ErrPQCommitOnControlled means pqCommits stand beside a controlCommitment.
	ErrPQCommitOnControlled = errors.New("a controlled DID carries no pqCommits")
	// ErrBadPQReveal means a reveal is malformed, or an operation carries both.
	ErrBadPQReveal = errors.New("malformed reveal")
	// ErrRevealOnGenesis means a genesis carries a reveal.
	ErrRevealOnGenesis = errors.New("a genesis has nothing to reveal")
	// ErrNothingToReveal means the head holds nothing the reveal could open.
	ErrNothingToReveal = errors.New("the DID has no commitment this reveal could open")
	// ErrRevealMismatch means the reveal opens none of the head's commitments.
	ErrRevealMismatch = errors.New("the reveal opens no commitment of the DID")
	// ErrStaleControllerHead means a controlReveal names an operation that is
	// not the controller's current head.
	ErrStaleControllerHead = errors.New("controllerHead is not the controller's current head")
	// ErrControllerNotLocked means the controller's head has no post-quantum
	// rotation keys to sign with.
	ErrControllerNotLocked = errors.New("the controller has no post-quantum rotation keys")
)

// Who signed, when, and what the DID was before.
var (
	// ErrNoKeyForAlg means no authorized key has the operation's alg.
	ErrNoKeyForAlg = errors.New("no authorized key has the operation's alg")
	// ErrClassicalOnLocked means a classical signature on a DID with
	// post-quantum rotation keys.
	ErrClassicalOnLocked = errors.New("a DID with post-quantum rotation keys takes no classical signature")
	// ErrRevealBeforeSunset means a reveal came before the sunset.
	ErrRevealBeforeSunset = errors.New("a commitment opens only after the sunset")
	// ErrClassicalAfterSunset means a classical signature after the sunset.
	ErrClassicalAfterSunset = errors.New("classical signatures ended at the sunset")
	// ErrNoPQPath means an operation after the sunset would leave state C, which
	// no key could ever change. It does not cover a car set back to classical
	// keys whose controller has no post-quantum key or commitment: nothing can
	// change that car either, but its controller is hidden from the registry.
	ErrNoPQPath = errors.New("the DID would have no post-quantum key or commitment after the sunset")
	// ErrTransferKeepsKeys means a transfer leaves the seller a rotation key.
	ErrTransferKeepsKeys = errors.New("a transfer must replace every rotation key")
)

// The registry can't write now. Nothing is stored, and the caller may retry:
// the answer is 503.
var (
	ErrClassicalFrozen      = errors.New("the registry takes no classical signature while it is frozen")
	ErrWriteGate            = errors.New("the registry's entries are not all in place")
	ErrReceiptKeyNotInForce = errors.New("the receipt key is not in force at the next seq")
	ErrClockSkew            = errors.New("the database clock and this process's differ")
	// ErrEntriesUnfit means that an entry the store holds breaks a rule under the
	// root keys and the network of this process. Either those are wrong or the store
	// is. It says nothing about the operation or the record that somebody brings.
	ErrEntriesUnfit = errors.New("the stored registry entries do not fit this process's settings")
)

// Replay. A mirror stops at such a record, except that it waits for its clock
// to reach one from the future.
var (
	ErrReceipt         = errors.New("invalid receipt")
	ErrReceiptRevoked  = errors.New("the receipt's key was retired before this seq")
	ErrCreatedAtOrder  = errors.New("createdAt is not after the previous record's")
	ErrCreatedAtFormat = errors.New("createdAt is not in canonical form")
	ErrCreatedAtFuture = errors.New("createdAt is in the future")
	ErrRegistryEntry   = errors.New("invalid registry entry")
	ErrSunsetChange    = errors.New("a sunset that has passed cannot be loosened")
)
