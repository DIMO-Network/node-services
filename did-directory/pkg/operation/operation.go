// Package operation is the part of a DID's operation log a client outside
// this module needs: the operation types, how one is signed and decoded, and
// how a DID and a CID are derived from one. dimocli has the same logic over the
// internal packages; a service that holds keys for others (a console) uses
// this.
package operation

import (
	"context"
	"crypto/ecdsa"
	"fmt"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/app"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

const (
	TypeCreate      = did.OpTypeCreate
	TypeTransfer    = did.OpTypeTransfer
	TypeRevokeSince = did.OpTypeRevokeSince
	TypeMove        = did.OpTypeMove
	TypeTombstone   = did.OpTypeTombstone
)

// The verification method and service an org publishes for its repository.
const (
	OrgKeyID           = "dimo_org"
	OrgHostServiceID   = "dimo_org_host"
	OrgHostServiceType = "DimoOrgHost"
)

type (
	Operation     = did.Operation
	Unsigned      = did.UnsignedOperation
	Service       = did.Service
	PQReveal      = did.PQReveal
	ControlReveal = did.ControlReveal
	Document      = did.DIDDocument
)

// NetworkProd is the production network. A genesis for it leaves Network empty;
// a genesis for any other names it (client.Network reads the directory's).
const NetworkProd = did.NetworkProd

// The reasons the registry refuses an operation, for errors.Is. Package did
// says when each applies.
var (
	ErrUnknownField         = did.ErrUnknownField
	ErrUnknownAlg           = did.ErrUnknownAlg
	ErrNonCanonical         = did.ErrNonCanonical
	ErrBadSignature         = did.ErrBadSignature
	ErrOperationTooLarge    = did.ErrOperationTooLarge
	ErrTooManyPQKeys        = did.ErrTooManyPQKeys
	ErrNetwork              = did.ErrNetwork
	ErrTombstoneState       = did.ErrTombstoneState
	ErrBadID                = did.ErrBadID
	ErrInvalidKey           = did.ErrInvalidKey
	ErrMixedRotationKeys    = did.ErrMixedRotationKeys
	ErrBadPQCommit          = did.ErrBadPQCommit
	ErrCommitOnLockedDID    = did.ErrCommitOnLockedDID
	ErrPQCommitOnControlled = did.ErrPQCommitOnControlled
	ErrBadPQReveal          = did.ErrBadPQReveal
	ErrRevealOnGenesis      = did.ErrRevealOnGenesis
	ErrNothingToReveal      = did.ErrNothingToReveal
	ErrRevealMismatch       = did.ErrRevealMismatch
	ErrStaleControllerHead  = did.ErrStaleControllerHead
	ErrControllerNotLocked  = did.ErrControllerNotLocked
	ErrNoKeyForAlg          = did.ErrNoKeyForAlg
	ErrClassicalOnLocked    = did.ErrClassicalOnLocked
	ErrRevealBeforeSunset   = did.ErrRevealBeforeSunset
	ErrClassicalAfterSunset = did.ErrClassicalAfterSunset
	ErrNoPQPath             = did.ErrNoPQPath
	ErrTransferKeepsKeys    = did.ErrTransferKeepsKeys
	ErrClassicalFrozen      = did.ErrClassicalFrozen
	ErrWriteGate            = did.ErrWriteGate
	ErrReceiptKeyNotInForce = did.ErrReceiptKeyNotInForce
	ErrClockSkew            = did.ErrClockSkew
	ErrEntriesUnfit         = did.ErrEntriesUnfit
	ErrReceipt              = did.ErrReceipt
	ErrReceiptRevoked       = did.ErrReceiptRevoked
	ErrCreatedAtOrder       = did.ErrCreatedAtOrder
	ErrCreatedAtFormat      = did.ErrCreatedAtFormat
	ErrCreatedAtFuture      = did.ErrCreatedAtFuture
	ErrRegistryEntry        = did.ErrRegistryEntry
	ErrSunsetChange         = did.ErrSunsetChange
)

// Sign signs an operation with a key that may change the DID: one of its
// rotation keys, or when u carries a reveal the key it names, which is the
// PQReveal's own or one of the controller's rotation keys. Alg is set to the
// key's, whatever u says, and is part of what is signed. A nil AlsoKnownAs goes
// out as [], since the SDK's verified reads refuse null. u is not changed.
func Sign(ctx context.Context, s didkey.Signer, u *Unsigned) (*Operation, error) {
	op := u.Signed(s.Algorithm(), "")
	if op.AlsoKnownAs == nil {
		op.AlsoKnownAs = []string{}
	}
	m, err := op.SigningBytes()
	if err != nil {
		return nil, err
	}
	if op.Sig, err = s.SignDomain(ctx, didkey.DomainOp, m); err != nil {
		return nil, fmt.Errorf("sign operation: %w", err)
	}
	return op, nil
}

// Decode decodes an operation strictly, as the registry does: a key that is
// unknown, in the wrong case or repeated is ErrUnknownField. Use it rather than
// encoding/json, which would drop the field.
func Decode(data []byte) (*Operation, error) { return did.DecodeOperation(data) }

// SignBytes signs data as the signing input of an ES256 JWS: ECDSA over its SHA-256,
// base64url r||s, with no domain. It is for that alone, such as a DPoP proof or a client
// assertion. It makes no operation signature: the registry refuses an operation that is
// signed with it. Sign signs an operation and package signin a sign-in challenge, each
// under its own domain.
func SignBytes(key *ecdsa.PrivateKey, data []byte) (string, error) {
	return dimocrypto.SignJWSInput(key, data)
}

// DID derives the DID a genesis operation creates.
func DID(genesis *Operation) (string, error) { return did.DeriveFromGenesis(genesis) }

// CID is the identifier the next operation names as prev.
func CID(op *Operation) (string, error) { return did.ComputeCID(op) }

// ValidDID reports whether s is a did:dimo DID.
func ValidDID(s string) bool { return did.IsValidDID(s) }

// AppProfile reads the app profile of a resolved document: nil when it has no
// #dimo_app service, an error when the profile is present and breaks the
// rules of package app, when a service id is listed twice, or when the
// document is a controlled DID's (it has dimoControl).
func AppProfile(doc *Document) (*app.Profile, error) {
	services := make([]app.Service, len(doc.Service))
	for i, s := range doc.Service {
		services[i] = app.Service{ID: s.ID, Type: s.Type, Endpoint: s.ServiceEndpoint}
	}
	return app.ReadProfile(services, doc.DimoControl != nil)
}
