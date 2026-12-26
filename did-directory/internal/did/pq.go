package did

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/strictjson"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
)

// The post-quantum rules: what state an operation leaves its DID in, whose
// keys may sign the next one, and what changes at the sunset. Submission,
// replay and any offline verifier run the same functions, so they reach the
// same answer.

// State is what can change a DID, read from its latest operation alone.
type State string

const (
	// StateClassical is an uncontrolled DID with classical rotation keys and
	// no commitment. After the sunset nothing can change it.
	StateClassical State = "C"
	// StateCommitted is a DID with classical rotation keys and a commitment
	// that takes over after the sunset: pqCommits, or a car's
	// controlCommitment, which its controller opens. For a car that is only a
	// way out while its controller is live and can sign with a post-quantum
	// key, which the car's own log does not show.
	StateCommitted State = "K"
	// StateLocked is a DID with post-quantum rotation keys. A classical
	// signature never changes it, before or after the sunset.
	//
	// A locked car is still only as strong as its controller DID. After the
	// sunset the controller's post-quantum keys act for it through a
	// controlReveal, which is also how a car whose own post-quantum key is lost
	// is recovered. So whoever takes a C or K controller with its classical key
	// before the sunset, and locks it to a key of its own, has the controller's
	// locked cars after it. Lock the controller first.
	StateLocked State = "L"
	// StateTombstone is a deactivated DID.
	StateTombstone State = "T"
)

// StateOf returns the state op leaves its DID in. op must have passed
// ValidateCreate or ValidateUpdate: its rotation keys are then of one class,
// and a did:key's length tells which.
func StateOf(op *Operation) State {
	switch {
	case op.IsTombstone():
		return StateTombstone
	case len(op.RotationKeys) != 0 && len(op.RotationKeys[0]) > ClassicalDIDKeyBytes:
		return StateLocked
	case len(op.PQCommits) != 0 || op.IsControlled():
		return StateCommitted
	default:
		return StateClassical
	}
}

// SignerClass is what authorized an operation's signature.
type SignerClass string

const (
	SignerClassical SignerClass = "c" // a classical rotation key
	SignerPQ        SignerClass = "p" // a post-quantum rotation key
	SignerReveal    SignerClass = "r" // a post-quantum key a commitment opened to
)

// CheckAlg checks that a signer of class c can have made a signature of alg: a
// classical one for a classical key, a post-quantum one for the other two. The
// class travels to the store apart from the operation, and a wrong one would
// let a classical signature in after the sunset or past a freeze. An error is
// the mistake of whoever set the class, and no verdict on an operation.
func (c SignerClass) CheckAlg(alg string) error {
	ok := false
	switch c {
	case SignerClassical:
		ok = isClassicalAlg(alg)
	case SignerPQ, SignerReveal:
		ok = alg == didkey.AlgMLDSA65 || alg == didkey.AlgMLDSA87
	}
	if !ok {
		return fmt.Errorf("the signer class %q does not go with the alg %s", string(c), strictjson.Quote(alg))
	}
	return nil
}

// HeadReader reads the latest operation of a DID and its CID. ok is false for a
// DID it does not hold, and err is for a read that failed.
type HeadReader interface {
	Head(ctx context.Context, did string) (op *Operation, cid string, ok bool, err error)
}

// HeadError means a HeadReader failed, so nothing is known about the operation:
// it is neither accepted nor refused, and the check is worth repeating.
//
// DID is not in the error's text: it is a car's controller, which is private,
// and the text is logged beside the car.
type HeadError struct {
	DID string
	Err error
}

func (e *HeadError) Error() string { return fmt.Sprintf("read the controller's head: %v", e.Err) }
func (e *HeadError) Unwrap() error { return e.Err }

// AuthorizedKeys returns the keys that may sign op, the successor of head, and
// whether a reveal named them. head is nil for a genesis. op must have passed
// ValidateCreate or ValidateUpdate.
//
// Without a reveal they are the head's rotation keys, or a genesis's own. With
// one they are only what the commitment opens to: the revealed key, or the
// post-quantum rotation keys of the car's controller. Whether a reveal is
// allowed yet is CheckPQ's to say.
func AuthorizedKeys(ctx context.Context, heads HeadReader, head, op *Operation) (keys []string, revealed bool, err error) {
	switch {
	case head == nil:
		if op.PQReveal != nil || op.ControlReveal != nil {
			return nil, false, ErrRevealOnGenesis
		}
		return op.RotationKeys, false, nil
	case op.PQReveal != nil:
		keys, err = pqRevealKeys(head, op.PQReveal)
	case op.ControlReveal != nil:
		keys, err = controlRevealKeys(ctx, heads, head, op.ControlReveal)
	default:
		return head.RotationKeys, false, nil
	}
	return keys, err == nil, err
}

// pqRevealKeys returns the revealed key if r opens one of the head's pqCommits.
func pqRevealKeys(head *Operation, r *PQReveal) ([]string, error) {
	if head.IsControlled() || len(head.PQCommits) == 0 {
		return nil, ErrNothingToReveal
	}
	if !pqcommit.Opens(head.PQCommits, r.Key, r.Salt) {
		return nil, ErrRevealMismatch
	}
	return []string{r.Key}, nil
}

// controlRevealKeys returns the rotation keys of the controller that r opens
// the car's controlCommitment to. The controller must be a live, uncontrolled
// DID with post-quantum rotation keys, and r must name its head: an operation
// signed with keys the controller has since replaced is refused, and a verifier
// can tell from the two logs which keys were meant.
//
// The store is asked only after the opening matches: a request that does not
// know it costs no read.
func controlRevealKeys(ctx context.Context, heads HeadReader, head *Operation, r *ControlReveal) ([]string, error) {
	if !head.IsControlled() {
		return nil, ErrNothingToReveal
	}
	opening := control.Opening{Controller: r.Controller, Era: r.Era, Salt: r.Salt}
	if control.Verify(*head.ControlCommitment, opening) != nil {
		return nil, ErrRevealMismatch
	}
	controller, cid, ok, err := heads.Head(ctx, r.Controller)
	if err != nil {
		return nil, &HeadError{DID: r.Controller, Err: err}
	}
	if !ok || cid != r.ControllerHead {
		return nil, ErrStaleControllerHead
	}
	if StateOf(controller) != StateLocked || controller.IsControlled() {
		return nil, ErrControllerNotLocked
	}
	return controller.RotationKeys, nil
}

// Authorization is who signed an operation.
type Authorization struct {
	Class SignerClass
	Key   *didkey.PublicKey // the key that verified the signature
}

// Authorize checks that a key that may sign op, the successor of head (nil for
// a genesis), signed it. It reports a reveal that opens nothing first, then a
// classical signature on a locked DID (ErrClassicalOnLocked), then a signature
// that no authorized key verifies. An error is the operation's fault, except a
// *HeadError.
//
// It says nothing about time: CheckPQ must accept the class as well.
func Authorize(ctx context.Context, heads HeadReader, head, op *Operation) (*Authorization, error) {
	return authorize(ctx, heads, head, op, func(keys []string) (*didkey.PublicKey, error) {
		return VerifyOperationSignature(op, keys)
	})
}

// AuthorizeSigner is what Authorize will say of op once signer, a did:key, has
// signed it. op.Alg must be the signer's. It is for the tool that signs, which asks
// before it does. That op has the signature is not checked, so nothing may be stored
// on its word.
func AuthorizeSigner(ctx context.Context, heads HeadReader, head, op *Operation, signer string) (*Authorization, error) {
	return authorize(ctx, heads, head, op, func(keys []string) (*didkey.PublicKey, error) {
		if slices.Contains(keys, signer) { // A did:key has one spelling.
			return didkey.Decode(signer)
		}
		for _, key := range keys {
			if k, err := didkey.Decode(key); err == nil && k.Algorithm() == op.Alg {
				return nil, fmt.Errorf("the signer's is none of the authorized %s keys: %w", op.Alg, ErrBadSignature)
			}
		}
		return nil, fmt.Errorf("%w: %s", ErrNoKeyForAlg, op.Alg)
	})
}

// authorize is Authorize, with signed for finding the key that signed op among those
// that may.
func authorize(ctx context.Context, heads HeadReader, head, op *Operation, signed func(keys []string) (*didkey.PublicKey, error)) (*Authorization, error) {
	keys, revealed, err := AuthorizedKeys(ctx, heads, head, op)
	if err != nil {
		return nil, err
	}
	// No key of a locked DID could verify a classical signature. This names
	// the reason: whoever holds the DID's former key learns that it is spent.
	if head != nil && !revealed && StateOf(head) == StateLocked && isClassicalAlg(op.Alg) {
		return nil, ErrClassicalOnLocked
	}
	key, err := signed(keys)
	if err != nil {
		return nil, err
	}
	class := SignerClassical
	switch {
	case revealed:
		class = SignerReveal
	case key.IsPostQuantum():
		class = SignerPQ
	}
	return &Authorization{Class: class, Key: key}, nil
}

func isClassicalAlg(alg string) bool {
	return alg == didkey.AlgES256 || alg == didkey.AlgES256K
}

// CheckPQ holds op, signed by signer, to the sunset at the time at. sunset is
// nil when none is set; an operation at the sunset itself is after it.
//
// Before the sunset a commitment does not open (ErrRevealBeforeSunset), so a
// stolen recovery key reaches nothing, and any authorized signer may set any
// state. After it a classical signature counts for nothing
// (ErrClassicalAfterSunset). The exception is a genesis with a commitment: only
// the commitment's holder can change that DID, so its classical signature gives
// nobody any power, and a car can still be made.
//
// After it no operation may leave state C either (ErrNoPQPath), which no key
// could ever change. That catches every dead end the operation itself shows,
// and no other. A car set back to classical keys is K, and if its controller is
// C, or gone, nothing can change that car again. The registry can't tell: the
// controller is hidden in the commitment. The client must check before it
// signs.
//
// An operation that carries a reveal is held to the reveal's rule whatever
// signer says. A class that is none of the three, or that op's alg rules out, is
// the caller's mistake: an error, and no verdict on op (SignerClass.CheckAlg).
//
// It reads only its arguments, so a verifier can repeat it from the log alone.
func CheckPQ(op *Operation, signer SignerClass, at time.Time, sunset *time.Time) error {
	if err := signer.CheckAlg(op.Alg); err != nil {
		return err
	}
	if sunset == nil || at.Before(*sunset) {
		if signer == SignerReveal || op.PQReveal != nil || op.ControlReveal != nil {
			return ErrRevealBeforeSunset
		}
		return nil
	}
	state := StateOf(op)
	if signer == SignerClassical && !(op.IsGenesis() && state == StateCommitted) {
		return ErrClassicalAfterSunset
	}
	if state == StateClassical {
		return ErrNoPQPath
	}
	return nil
}

// CheckAtTime repeats, at the time at an operation is stored with, the checks
// that depend on it: CheckPQ, then the skew of a signed effectiveAt, which a
// transfer, a revoke_since, a move and a car's tombstone carry. headControlled
// is whether the operation's predecessor has a control commitment.
//
// The other checks ran before, against the same head. What a controlReveal
// names is not repeated here: whoever stores the operation compares it with the
// controller's head.
func CheckAtTime(op *Operation, signer SignerClass, headControlled bool, at time.Time, sunset *time.Time) error {
	if err := CheckPQ(op, signer, at, sunset); err != nil {
		return err
	}
	switch op.Type {
	case OpTypeTransfer, OpTypeRevokeSince, OpTypeMove:
	case OpTypeTombstone:
		if !headControlled {
			return nil
		}
	default:
		return nil
	}
	effectiveAt, err := parseTimestamp(op.EffectiveAt, "effectiveAt")
	if err != nil {
		return err
	}
	return withinSkew(effectiveAt, at, "effectiveAt")
}

// checkTransferKeys refuses a transfer that leaves the car one of the head's
// rotation keys: the seller would keep custody of what it sold. A did:key has
// one spelling, so keys compare as strings.
//
// A seller can still slip in a new key of its own. That is the buyer's to
// check, who knows which keys it gave.
func checkTransferKeys(head, op *Operation) error {
	for _, k := range op.RotationKeys {
		if slices.Contains(head.RotationKeys, k) {
			return ErrTransferKeepsKeys
		}
	}
	return nil
}
