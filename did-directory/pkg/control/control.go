// Package control implements controller-of-record commitments and control eras
// for DIDs that represent controlled assets (vehicles).
//
// A controlled DID never names its controller publicly. Its document carries a
// commitment H(controller ‖ era ‖ salt); the controller keeps the salt privately
// and discloses an Opening only to parties that must verify control.
//
// The commitment does not bind the subject DID: a did:dimo identifier is derived
// from its genesis operation, which already contains the commitment. The salt is
// unique per subject, and an opening is only meaningful against the commitment in
// that subject's own operation log. Copying a commitment into another DID gives
// the copier nothing, because authority flows from the committed controller.
package control

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/b64url"
)

const (
	// CommitmentPrefix prefixes every encoded commitment.
	CommitmentPrefix = "sha256:"

	// CommitmentLen is the length of every encoded commitment: the prefix and
	// the 43 base64url characters of a SHA-256 digest.
	CommitmentLen = len(CommitmentPrefix) + 43

	// SaltLen is the required salt length in bytes.
	SaltLen = 32

	domainSeparator = "dimo-control-commitment-v1"
)

// The delete marker: the service a car's plc_tombstone may carry to say how
// its controller deleted it,
//
//	"dimo_delete": {"type": "DimoDeleteMode", "endpoint": "soft" | "hard"}
//
// A tombstone with no marker is soft. Soft closes the final era and keeps its
// history for the grants that retain history, as a sale does. Hard refuses
// everything inside the final era, the final controller included, and inside
// each earlier era it walks back to: across a dimo_revoke_since, which keeps
// the controller, and across a sale whose seller consented (the prior-era
// marker below). State.HardDeletedFrom is where the deleted history starts. A
// sale without that consent stops the walk, so a buyer's hard delete reaches
// the seller's history only with the seller's consent. The record format is
// unchanged: a tombstone's services are signed and hashed like any
// operation's.
//
// The directory accepts the marker only alone, on the tombstone of a DID with
// a control commitment, with one of the two endpoints, and refuses its id and
// type on every other operation. It checks this only for new operations;
// resolution reads hard only from exactly that shape (State.HardDeleted), so a
// marker the rules would refuse, replayed from older history, is a plain
// tombstone.
const (
	DeleteServiceID   = "dimo_delete"
	DeleteServiceType = "DimoDeleteMode"
	DeleteModeSoft    = "soft"
	DeleteModeHard    = "hard"
)

// The prior-era marker: the service a car's dimo_transfer may carry to record
// the seller's choice about the eras before the sale,
//
//	"dimo_prior_era": {"type": "DimoPriorEraMode", "endpoint": "protected" | "erasable"}
//
// A transfer with no marker is protected. Protected keeps the seller's eras
// out of the buyer's hard delete. Erasable is the seller's consent, signed
// into the sale, that a later hard delete also erases and refuses them: the
// walk that sets State.HardDeletedFrom continues through an era an erasable
// transfer opened, and stops at one a protected transfer or the genesis
// opened.
//
// Resolution reads erasable only from the marker alone on the transfer
// operation itself, its id, type and endpoint equal byte for byte; a marker in
// any other shape, replayed from older history, reads as protected. It is
// never read from a DID's state.
const (
	PriorEraServiceID   = "dimo_prior_era"
	PriorEraServiceType = "DimoPriorEraMode"
	PriorEraProtected   = "protected"
	PriorEraErasable    = "erasable"
)

var b64 = base64.RawURLEncoding

// Opening is the private data that opens a commitment. Controllers store it in
// their org repository (network.dimo.org.vehicleControl) and include it in
// coverage proofs.
type Opening struct {
	Controller string `json:"controller"`
	Era        uint64 `json:"era"`
	Salt       string `json:"salt"` // base64url, no padding
	// Public is the controller's choice to let this opening travel whole on
	// the org commit feed. Without it the feed carries the opening redacted
	// to its place in the log (did-directory spec 2026-12-02, decision 47).
	// The commitment does not bind it.
	Public bool `json:"public,omitempty"`
}

// Era is one control interval of a controlled DID. Start is nil for the genesis
// era (unbounded past); End is nil for the current era.
//
// Commitment is the era's latest commitment. A dimo_move replaces it inside
// the era, handing the whole era to another controller of record without
// changing its number, start, end or revocations; an opening of the replaced
// commitment no longer verifies, and never will again, as the directory
// refuses a move to any commitment the DID's log has held.
type Era struct {
	Number      uint64       `json:"number"`
	Start       *time.Time   `json:"start"`
	End         *time.Time   `json:"end"`
	Commitment  string       `json:"controlCommitment"`
	Revocations []Revocation `json:"revocations,omitempty"`
}

// Revocation is a compromise window within an era: every grant or delegation
// rooted in this era's control and committed in [From, To] is invalid. To is the
// time the revocation was issued; the window is closed so that a grant racing the
// revocation within the same timestamp fails closed. Later grants are valid.
type Revocation struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// Revoked reports whether something committed at t falls in a revocation window.
func (e *Era) Revoked(t time.Time) bool {
	for _, r := range e.Revocations {
		if !t.Before(r.From) && !t.After(r.To) {
			return true
		}
	}
	return false
}

// State is the resolved control history of a DID, oldest era first.
type State struct {
	DID  string `json:"did"`
	Eras []Era  `json:"eras"`
	// Deactivated reports that the DID's operation log ends in a tombstone. A
	// deactivated DID has no current era, so Current returns nil and every
	// consumer of control state fails closed on a scrapped or stolen asset
	// without having to know about tombstones.
	Deactivated bool `json:"deactivated,omitempty"`
	// HardDeleted reports that the tombstone carries the hard delete marker
	// (DeleteServiceID with DeleteModeHard). It applies to the final era, the
	// one the tombstone closes, and to the eras before it back to
	// HardDeletedFrom (EraHardDeleted): coverage inside them is refused for
	// everybody, their controllers included, and the eras before
	// HardDeletedFrom are read as after a sale.
	HardDeleted bool `json:"hardDeleted,omitempty"`
	// HardDeletedFrom is where the deleted history starts when HardDeleted:
	// data at or after it is the deleted car's. Resolution walks back from the
	// final era while the era was opened by a dimo_revoke_since (the same
	// controller held the era before) or by a dimo_transfer with the erasable
	// prior-era marker (the seller consented), and takes the start of the era
	// it stops at: the latest era a protected transfer opened or, when there
	// is none, the genesis era, which is open at the front. Then
	// HardDeletedFrom is nil, as that era's Start is, and the whole history is
	// deleted.
	HardDeletedFrom *time.Time `json:"hardDeletedFrom,omitempty"`
}

// FinalEra returns the last era whether or not the DID is deactivated, or nil
// if it has none. For a deactivated DID it is the era the tombstone closed.
func (s *State) FinalEra() *Era {
	if s == nil || len(s.Eras) == 0 {
		return nil
	}
	return &s.Eras[len(s.Eras)-1]
}

// HardDeletedEra returns the final era when the DID was hard-deleted, or nil
// when it was not. It is the legacy, final-era-only reading: a hard delete
// can reach earlier eras too, so use EraHardDeleted to ask about any era.
func (s *State) HardDeletedEra() *Era {
	if s == nil || !s.HardDeleted {
		return nil
	}
	return s.FinalEra()
}

// EraHardDeleted reports whether the hard delete refuses era n: the DID was
// hard-deleted and either HardDeletedFrom is nil (the whole history) or era n
// has a start that is not before HardDeletedFrom. The genesis era, open at
// the front, is deleted only with the whole history.
//
// On a hard-deleted DID an era the state does not hold is refused too,
// whatever HardDeletedFrom says: nothing can show it lies before the deleted
// history, so the answer fails safe. dq's era checker keeps a copy of this
// rule, branch for branch.
func (s *State) EraHardDeleted(n uint64) bool {
	if s == nil || !s.HardDeleted {
		return false
	}
	if s.HardDeletedFrom == nil {
		return true
	}
	for i := range s.Eras {
		if e := &s.Eras[i]; e.Number == n {
			return e.Start != nil && !e.Start.Before(*s.HardDeletedFrom)
		}
	}
	return true
}

// Current returns the current era, or nil if the DID is not controlled or has
// been deactivated.
func (s *State) Current() *Era {
	if s == nil || s.Deactivated || len(s.Eras) == 0 {
		return nil
	}
	return &s.Eras[len(s.Eras)-1]
}

// EraAt returns the era in effect at t, or nil if none.
func (s *State) EraAt(t time.Time) *Era {
	if s == nil {
		return nil
	}
	for i := range s.Eras {
		e := &s.Eras[i]
		if e.Start != nil && t.Before(*e.Start) {
			continue
		}
		if e.End != nil && !t.Before(*e.End) {
			continue
		}
		return e
	}
	return nil
}

// NewSalt returns a random salt encoded for use in an Opening.
func NewSalt() (string, error) {
	buf := make([]byte, SaltLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random salt: %w", err)
	}
	return b64.EncodeToString(buf), nil
}

// Commit computes the commitment for an opening.
//
// digest = sha256(domain ‖ len32(controller) ‖ controller ‖ u64be(era) ‖ salt)
//
// The salt must be canonical base64url (b64url.ErrNonCanonical otherwise), so
// that one opening has one spelling.
func Commit(o Opening) (string, error) {
	if o.Controller == "" {
		return "", errors.New("controller is required")
	}
	salt, err := b64url.Decode(o.Salt)
	if err != nil {
		return "", fmt.Errorf("decode salt: %w", err)
	}
	if len(salt) != SaltLen {
		return "", fmt.Errorf("salt must be %d bytes, got %d", SaltLen, len(salt))
	}

	h := sha256.New()
	h.Write([]byte(domainSeparator))
	writeLenPrefixed(h, o.Controller)
	var era [8]byte
	binary.BigEndian.PutUint64(era[:], o.Era)
	h.Write(era[:])
	h.Write(salt)

	return CommitmentPrefix + b64.EncodeToString(h.Sum(nil)), nil
}

// Verify reports whether the opening matches the commitment.
func Verify(commitment string, o Opening) error {
	if err := ValidateFormat(commitment); err != nil {
		return err
	}
	expected, err := Commit(o)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(expected), []byte(commitment)) != 1 {
		return errors.New("opening does not match control commitment")
	}
	return nil
}

// ValidateFormat checks that s is a well-formed commitment string: "sha256:"
// and the 43 canonical base64url characters of a digest, 50 in all. One digest
// has one such string, so the directory can compare commitments as strings.
// Every error wraps b64url.ErrNonCanonical, which pkg/didkey exports.
func ValidateFormat(s string) error {
	if len(s) != CommitmentLen {
		return fmt.Errorf("%w: control commitment must be %d characters, got %d", b64url.ErrNonCanonical, CommitmentLen, len(s))
	}
	digest, ok := strings.CutPrefix(s, CommitmentPrefix)
	if !ok {
		return fmt.Errorf("%w: control commitment must start with %q", b64url.ErrNonCanonical, CommitmentPrefix)
	}
	// 43 characters that decode are 32 bytes, so the length needs no check.
	if _, err := b64url.Decode(digest); err != nil {
		return fmt.Errorf("decode control commitment: %w", err)
	}
	return nil
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, s string) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	_, _ = h.Write(n[:])
	_, _ = h.Write([]byte(s))
}
