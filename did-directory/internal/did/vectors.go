package did

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"errors"
	"fmt"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Fixed private keys for the golden vectors. They are test material only.
const (
	vectorWalletKeyHex = "1111111111111111111111111111111111111111111111111111111111111111" // secp256k1
	vectorPhoneKeyHex  = "2222222222222222222222222222222222222222222222222222222222222222" // P-256
	vectorCLIKeyHex    = "3333333333333333333333333333333333333333333333333333333333333333" // secp256k1
	vectorOrgRootHex   = "4444444444444444444444444444444444444444444444444444444444444444" // secp256k1, org root
	vectorOrgKeyHex    = "5555555555555555555555555555555555555555555555555555555555555555" // P-256, #dimo_org
	vectorCustodyHex   = "6666666666666666666666666666666666666666666666666666666666666666" // secp256k1, car custody key
	vectorBuyerHex     = "7777777777777777777777777777777777777777777777777777777777777777" // secp256k1, the buyer's car custody key
	vectorRotatedHex   = "8888888888888888888888888888888888888888888888888888888888888888" // secp256k1, the custody key after revoke_since
	vectorResaleHex    = "9999999999999999999999999999999999999999999999999999999999999999" // secp256k1, the second buyer's car custody key
	vectorMovedHex     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // secp256k1, the car custody key a move hands custody to
)

// VectorCarSalt is the fixed 32-byte salt (bytes 0x00..0x1f, base64url, no
// padding) of the car genesis control commitment.
const VectorCarSalt = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

// VectorCarTransferSalt is the fixed 32-byte salt (bytes 0x20..0x3f) of the
// era 1 commitment in car-transfer, which commits the DID of
// genesis-wallet-r1-signing, the buyer.
const VectorCarTransferSalt = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"

// VectorCarRevokeSinceSalt is the fixed 32-byte salt (bytes 0x40..0x5f) of
// the era 1 commitment in car-revoke-since, which re-commits the car's owner,
// genesis-wallet-only.
const VectorCarRevokeSinceSalt = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8"

// VectorCarResaleSalt is the fixed 32-byte salt (bytes 0x60..0x7f) of the
// commitments of the buyer's resale to genesis-wallet-k1-signing-alias: era
// 2 in car-transfer-resale-erasable and car-transfer-erasable-resale-protected,
// era 3 in car-transfer-erasable-revoke-since-resale-erasable.
const VectorCarResaleSalt = "YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8"

// VectorCarBuyerRevokeSinceSalt is the fixed 32-byte salt (bytes 0x80..0x9f)
// of the era 2 commitment in car-transfer-revoke-since and
// car-transfer-erasable-revoke-since, which re-commit the buyer,
// genesis-wallet-r1-signing.
const VectorCarBuyerRevokeSinceSalt = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8"

// VectorCarMoveSalt is the fixed 32-byte salt (bytes 0xa0..0xbf) of the
// commitments the moves commit to genesis-wallet-k1-signing-alias, the
// controller's other account: era 0 in car-move, era 1 in car-transfer-move
// and car-transfer-erasable-move.
const VectorCarMoveSalt = "oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8"

// The car vectors' timestamps: the sale; the moves, and the refused move
// back; the compromise window a revoke_since records and the rotation that
// ends it; the buyer's resale; and the deletions.
const (
	vectorCarSoldAt      = "2026-06-01T00:00:00Z"
	vectorCarMovedAt     = "2026-07-01T00:00:00Z"
	vectorCarMovedBackAt = "2026-08-01T00:00:00Z"
	vectorCarRevokeSince = "2026-09-01T00:00:00Z"
	vectorCarRotatedAt   = "2026-09-02T00:00:00Z"
	vectorCarResoldAt    = "2026-10-01T00:00:00Z"
	vectorCarDeletedAt   = "2026-12-08T12:00:00Z"
)

// vectorFormat is the version of did-ops.json and control-state.json. Version 2
// is the operation format with alg and framed signatures.
const vectorFormat = 2

// Vector is one golden DID operation with every encoding of it. PayloadHex is
// the message (Operation.SigningBytes), FramedHex that message under
// didkey.DomainOp, whose SHA-256 the ECDSA signature covers.
type Vector struct {
	Name                string            `json:"name"`
	Unsigned            UnsignedOperation `json:"unsigned"`
	PayloadHex          string            `json:"payloadHex"`
	FramedHex           string            `json:"framedHex"`
	CBORHex             string            `json:"cborHex"`
	DID                 string            `json:"did"`
	CID                 string            `json:"cid"`
	SignerDIDKey        string            `json:"signerDidKey"`
	SignerPrivateKeyHex string            `json:"signerPrivateKeyHex"`
	Alg                 string            `json:"alg"`
	Sig                 string            `json:"sig"`
}

// VectorFile is the content of testdata/vectors/did-ops.json.
type VectorFile struct {
	Version int      `json:"version"`
	Cases   []Vector `json:"cases"`
}

// GenerateVectors builds the golden vectors. Everything is deterministic
// including the signatures: every signer is a secp256k1 key, which decred signs
// with per RFC 6979.
func GenerateVectors() (VectorFile, error) {
	walletBytes, err := hex.DecodeString(vectorWalletKeyHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("wallet key: %w", err)
	}
	wallet := secp256k1.PrivKeyFromBytes(walletBytes)
	cliBytes, err := hex.DecodeString(vectorCLIKeyHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("cli key: %w", err)
	}
	cli := secp256k1.PrivKeyFromBytes(cliBytes)
	phoneBytes, err := hex.DecodeString(vectorPhoneKeyHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("phone key: %w", err)
	}
	phone, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), phoneBytes)
	if err != nil {
		return VectorFile{}, fmt.Errorf("phone key: %w", err)
	}

	walletDID := dimocrypto.FromSecp256k1(wallet.PubKey()).DIDKey()
	cliDID := dimocrypto.FromSecp256k1(cli.PubKey()).DIDKey()
	phoneDID, err := dimocrypto.EncodeDIDKey(&phone.PublicKey)
	if err != nil {
		return VectorFile{}, fmt.Errorf("phone did:key: %w", err)
	}

	orgRootBytes, err := hex.DecodeString(vectorOrgRootHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("org root key: %w", err)
	}
	orgRoot := secp256k1.PrivKeyFromBytes(orgRootBytes)
	orgKeyBytes, err := hex.DecodeString(vectorOrgKeyHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("org key: %w", err)
	}
	orgKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), orgKeyBytes)
	if err != nil {
		return VectorFile{}, fmt.Errorf("org key: %w", err)
	}
	orgRootDID := dimocrypto.FromSecp256k1(orgRoot.PubKey()).DIDKey()
	orgKeyDID, err := dimocrypto.EncodeDIDKey(&orgKey.PublicKey)
	if err != nil {
		return VectorFile{}, fmt.Errorf("org key did:key: %w", err)
	}

	custodyBytes, err := hex.DecodeString(vectorCustodyHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("custody key: %w", err)
	}
	custody := secp256k1.PrivKeyFromBytes(custodyBytes)
	custodyDID := dimocrypto.FromSecp256k1(custody.PubKey()).DIDKey()
	buyerBytes, err := hex.DecodeString(vectorBuyerHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("buyer custody key: %w", err)
	}
	buyerCustody := secp256k1.PrivKeyFromBytes(buyerBytes)
	buyerCustodyDID := dimocrypto.FromSecp256k1(buyerCustody.PubKey()).DIDKey()
	rotatedBytes, err := hex.DecodeString(vectorRotatedHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("rotated custody key: %w", err)
	}
	rotatedCustody := secp256k1.PrivKeyFromBytes(rotatedBytes)
	rotatedCustodyDID := dimocrypto.FromSecp256k1(rotatedCustody.PubKey()).DIDKey()
	resaleBytes, err := hex.DecodeString(vectorResaleHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("resale custody key: %w", err)
	}
	resaleCustody := secp256k1.PrivKeyFromBytes(resaleBytes)
	resaleCustodyDID := dimocrypto.FromSecp256k1(resaleCustody.PubKey()).DIDKey()
	movedBytes, err := hex.DecodeString(vectorMovedHex)
	if err != nil {
		return VectorFile{}, fmt.Errorf("moved custody key: %w", err)
	}
	movedCustody := secp256k1.PrivKeyFromBytes(movedBytes)
	movedCustodyDID := dimocrypto.FromSecp256k1(movedCustody.PubKey()).DIDKey()

	// EIP-55 checksummed: the person-DID policy (spec §5) requires checksummed aliases.
	alias := []string{"did:ethr:137:0xAB12cd34Ef56aB12Cd34Ef56ab12Cd34Ef56aB12"}
	noServices := func() map[string]Service { return map[string]Service{} }

	var cases []Vector
	cids := map[string]string{}
	dids := map[string]string{}
	add := func(name string, op *Operation, key *secp256k1.PrivateKey, signerDID, signerHex string) error {
		signer := didkey.NewSecp256k1Signer(key)
		op.Alg = signer.Algorithm()
		unsigned := op.ToUnsigned()
		payload, err := op.SigningBytes()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		cbor, err := MarshalDAGCBOR(unsigned)
		if err != nil {
			return fmt.Errorf("%s: cbor: %w", name, err)
		}
		cid, err := ComputeCID(op)
		if err != nil {
			return fmt.Errorf("%s: cid: %w", name, err)
		}
		var didStr string
		if op.IsGenesis() {
			if didStr, err = DeriveFromGenesis(op); err != nil {
				return fmt.Errorf("%s: did: %w", name, err)
			}
		}
		if didStr != "" {
			dids[name] = didStr
		}
		sig, err := signer.SignDomain(context.Background(), didkey.DomainOp, payload)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		cids[name] = cid
		cases = append(cases, Vector{
			Name:                name,
			Unsigned:            *unsigned,
			PayloadHex:          hex.EncodeToString(payload),
			FramedHex:           hex.EncodeToString(didkey.Frame(didkey.DomainOp, payload)),
			CBORHex:             hex.EncodeToString(cbor),
			DID:                 didStr,
			CID:                 cid,
			SignerDIDKey:        signerDID,
			SignerPrivateKeyHex: signerHex,
			Alg:                 op.Alg,
			Sig:                 sig,
		})
		return nil
	}
	var prevErr error
	prev := func(name string) *string {
		c, ok := cids[name]
		if !ok {
			prevErr = errors.Join(prevErr, fmt.Errorf("vectors: unknown prev case %q", name))
			return nil
		}
		return &c
	}

	steps := []struct {
		name string
		op   func() *Operation
	}{
		{"genesis-wallet-only", func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{walletDID},
				VerificationMethods: map[string]string{"wallet": walletDID}, AlsoKnownAs: []string{}, Services: noServices()}
		}},
		{"genesis-wallet-r1-signing", func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{walletDID},
				VerificationMethods: map[string]string{"wallet": walletDID, "signing": phoneDID}, AlsoKnownAs: []string{}, Services: noServices()}
		}},
		{"genesis-wallet-k1-signing-alias", func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{walletDID},
				VerificationMethods: map[string]string{"wallet": walletDID, "signing": cliDID}, AlsoKnownAs: alias, Services: noServices()}
		}},
		{"update-add-device", func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{walletDID},
				VerificationMethods: map[string]string{"wallet": walletDID, "signing": phoneDID, "device-2": cliDID},
				AlsoKnownAs:         []string{}, Services: noServices(), Prev: prev("genesis-wallet-r1-signing")}
		}},
		{"update-remove-device", func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{walletDID},
				VerificationMethods: map[string]string{"wallet": walletDID, "device-2": cliDID},
				AlsoKnownAs:         []string{}, Services: noServices(), Prev: prev("update-add-device")}
		}},
		{"update-set-alias", func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{walletDID},
				VerificationMethods: map[string]string{"wallet": walletDID}, AlsoKnownAs: alias, Services: noServices(),
				Prev: prev("genesis-wallet-only")}
		}},
		{"genesis-services-escaping", func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{walletDID},
				VerificationMethods: map[string]string{"wallet": walletDID}, AlsoKnownAs: []string{},
				Services: map[string]Service{
					"a":   {Type: "x<y>&z", Endpoint: "https://e.example/p?a=1&b=2"},
					"bbb": {Type: "t", Endpoint: "https://e.example/\u2028\u2029"},
				}}
		}},
		{"tombstone", func() *Operation {
			return &Operation{Type: OpTypeTombstone, RotationKeys: []string{}, VerificationMethods: map[string]string{},
				AlsoKnownAs: []string{}, Services: noServices(), Prev: prev("update-remove-device")}
		}},
	}
	orgSteps := []struct {
		name string
		op   func() *Operation
	}{
		{name: "org-genesis", op: func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{orgRootDID},
				VerificationMethods: map[string]string{"signing": orgRootDID}, AlsoKnownAs: []string{},
				Services: map[string]Service{"dimo_org_host": {Type: "DimoOrgHost", Endpoint: "https://org-host.example.com"}}}
		}},
		{name: "org-update-add-dimo-org", op: func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{orgRootDID},
				VerificationMethods: map[string]string{"signing": orgRootDID, "dimo_org": orgKeyDID}, AlsoKnownAs: []string{},
				Services: map[string]Service{"dimo_org_host": {Type: "DimoOrgHost", Endpoint: "https://org-host.example.com"}},
				Prev:     prev("org-genesis")}
		}},
	}
	orgHost := map[string]Service{"dimo_org_host": {Type: "DimoOrgHost", Endpoint: "https://org-host.example.com"}}
	personSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"person-update-add-org-host", func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{walletDID},
				VerificationMethods: map[string]string{"wallet": walletDID}, AlsoKnownAs: []string{},
				Services: orgHost, Prev: prev("genesis-wallet-only")}
		}},
		{"person-update-add-dimo-org", func() *Operation {
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{walletDID},
				VerificationMethods: map[string]string{"wallet": walletDID, "dimo_org": orgKeyDID}, AlsoKnownAs: []string{},
				Services: orgHost, Prev: prev("person-update-add-org-host")}
		}},
	}
	var carErr error
	carSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-genesis-k1-custody", func() *Operation {
			commitment, err := control.Commit(control.Opening{Controller: dids["genesis-wallet-only"], Era: 0, Salt: VectorCarSalt})
			if err != nil {
				carErr = fmt.Errorf("car commitment: %w", err)
			}
			return &Operation{Type: OpTypeCreate, RotationKeys: []string{custodyDID},
				VerificationMethods: map[string]string{}, AlsoKnownAs: []string{}, Services: noServices(),
				ControlCommitment: &commitment}
		}},
	}
	// A car's tombstone carries effectiveAt, and a soft or hard delete the
	// marker (control.DeleteServiceID) as its only service.
	carTombstone := func(prevName string, services map[string]Service) func() *Operation {
		return func() *Operation {
			at := vectorCarDeletedAt
			return &Operation{Type: OpTypeTombstone, RotationKeys: []string{}, VerificationMethods: map[string]string{},
				AlsoKnownAs: []string{}, Services: services, EffectiveAt: &at, Prev: prev(prevName)}
		}
	}
	marker := func(mode string) map[string]Service {
		return map[string]Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: mode}}
	}
	// Each signed by the genesis custody key, after the car genesis.
	carDeleteSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-tombstone-plain", carTombstone("car-genesis-k1-custody", noServices())},
		{"car-tombstone-soft", carTombstone("car-genesis-k1-custody", marker(control.DeleteModeSoft))},
		{"car-tombstone-hard", carTombstone("car-genesis-k1-custody", marker(control.DeleteModeHard))},
		{"car-transfer", func() *Operation {
			// The sale to genesis-wallet-r1-signing: era 1 under the buyer's
			// own custody key.
			commitment, err := control.Commit(control.Opening{Controller: dids["genesis-wallet-r1-signing"], Era: 1, Salt: VectorCarTransferSalt})
			if err != nil {
				carErr = fmt.Errorf("car transfer commitment: %w", err)
			}
			at := vectorCarSoldAt
			return &Operation{Type: OpTypeTransfer, RotationKeys: []string{buyerCustodyDID},
				VerificationMethods: map[string]string{}, AlsoKnownAs: []string{}, Services: noServices(),
				ControlCommitment: &commitment, EffectiveAt: &at, Prev: prev("car-genesis-k1-custody")}
		}},
	}
	// The buyer's hard delete after the sale, signed by the buyer's custody key.
	buyerSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-transfer-tombstone-hard", carTombstone("car-transfer", marker(control.DeleteModeHard))},
	}
	// The owner's revoke_since after a compromise of the genesis custody key,
	// signed by that key: it records the window, re-commits the same owner to
	// era 1 and rotates custody to a new key.
	revokeSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-revoke-since", func() *Operation {
			commitment, err := control.Commit(control.Opening{Controller: dids["genesis-wallet-only"], Era: 1, Salt: VectorCarRevokeSinceSalt})
			if err != nil {
				carErr = fmt.Errorf("car revoke_since commitment: %w", err)
			}
			since, at := vectorCarRevokeSince, vectorCarRotatedAt
			return &Operation{Type: OpTypeRevokeSince, RotationKeys: []string{rotatedCustodyDID},
				VerificationMethods: map[string]string{}, AlsoKnownAs: []string{}, Services: noServices(),
				ControlCommitment: &commitment, EffectiveAt: &at, RevokeSince: &since, Prev: prev("car-genesis-k1-custody")}
		}},
	}
	// The owner's hard delete after the rotation, signed by the new key.
	rotatedSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-revoke-since-tombstone-hard", carTombstone("car-revoke-since", marker(control.DeleteModeHard))},
	}

	// The seller's choice at a sale (control.PriorEraServiceID) and the hard
	// delete walk it steers. carTransfer commits controller (a person vector)
	// to era under salt and hands custody to custodyKey; carRevokeSince is the
	// buyer's own revoke_since, which re-commits the buyer to era 2 and drops
	// any marker its head carries.
	carTransfer := func(prevName, controller string, era uint64, salt, at, custodyKey string, services map[string]Service) func() *Operation {
		return func() *Operation {
			commitment, err := control.Commit(control.Opening{Controller: dids[controller], Era: era, Salt: salt})
			if err != nil {
				carErr = fmt.Errorf("car transfer commitment: %w", err)
			}
			effectiveAt := at
			return &Operation{Type: OpTypeTransfer, RotationKeys: []string{custodyKey},
				VerificationMethods: map[string]string{}, AlsoKnownAs: []string{}, Services: services,
				ControlCommitment: &commitment, EffectiveAt: &effectiveAt, Prev: prev(prevName)}
		}
	}
	carRevokeSince := func(prevName string) func() *Operation {
		return func() *Operation {
			commitment, err := control.Commit(control.Opening{Controller: dids["genesis-wallet-r1-signing"], Era: 2, Salt: VectorCarBuyerRevokeSinceSalt})
			if err != nil {
				carErr = fmt.Errorf("car buyer revoke_since commitment: %w", err)
			}
			since, at := vectorCarRevokeSince, vectorCarRotatedAt
			return &Operation{Type: OpTypeRevokeSince, RotationKeys: []string{rotatedCustodyDID},
				VerificationMethods: map[string]string{}, AlsoKnownAs: []string{}, Services: noServices(),
				ControlCommitment: &commitment, EffectiveAt: &at, RevokeSince: &since, Prev: prev(prevName)}
		}
	}
	priorEra := func(id, typ, endpoint string) map[string]Service {
		return map[string]Service{id: {Type: typ, Endpoint: endpoint}}
	}
	protected := priorEra(control.PriorEraServiceID, control.PriorEraServiceType, control.PriorEraProtected)
	erasable := priorEra(control.PriorEraServiceID, control.PriorEraServiceType, control.PriorEraErasable)
	sale := func(services map[string]Service) func() *Operation {
		return carTransfer("car-genesis-k1-custody", "genesis-wallet-r1-signing", 1, VectorCarTransferSalt, vectorCarSoldAt, buyerCustodyDID, services)
	}
	resale := func(prevName string, era uint64, services map[string]Service) func() *Operation {
		return carTransfer(prevName, "genesis-wallet-k1-signing-alias", era, VectorCarResaleSalt, vectorCarResoldAt, resaleCustodyDID, services)
	}
	// car-transfer with a marker, each signed by the genesis custody key: the
	// same sale, to the same buyer and custody key. Protected and erasable are
	// the two markers a transfer may carry. The other three are malformed, as
	// a mirror may replay them from older history; resolution reads each as
	// protected.
	saleSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-transfer-protected", sale(protected)},
		{"car-transfer-erasable", sale(erasable)},
		{"car-transfer-marker-wrong-type", sale(priorEra(control.PriorEraServiceID, "DimoPriorEra", control.PriorEraErasable))},
		{"car-transfer-marker-not-alone", sale(map[string]Service{
			control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraErasable},
			"dimo_org_host":           {Type: "DimoOrgHost", Endpoint: "https://org-host.example.com"},
		})},
		{"car-transfer-marker-capitalized", sale(priorEra(control.PriorEraServiceID, control.PriorEraServiceType, "Erasable"))},
	}
	// Signed by the buyer's custody key: the buyer's deletions after those
	// sales; a resale with the erasable marker after the unmarked car-transfer
	// and a protected one after the erasable sale; and the buyer's own
	// revoke_since after each of car-transfer and car-transfer-erasable.
	saleBuyerSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-transfer-protected-tombstone-hard", carTombstone("car-transfer-protected", marker(control.DeleteModeHard))},
		{"car-transfer-erasable-tombstone-hard", carTombstone("car-transfer-erasable", marker(control.DeleteModeHard))},
		{"car-transfer-erasable-tombstone-soft", carTombstone("car-transfer-erasable", marker(control.DeleteModeSoft))},
		{"car-transfer-marker-wrong-type-tombstone-hard", carTombstone("car-transfer-marker-wrong-type", marker(control.DeleteModeHard))},
		{"car-transfer-marker-not-alone-tombstone-hard", carTombstone("car-transfer-marker-not-alone", marker(control.DeleteModeHard))},
		{"car-transfer-marker-capitalized-tombstone-hard", carTombstone("car-transfer-marker-capitalized", marker(control.DeleteModeHard))},
		{"car-transfer-resale-erasable", resale("car-transfer", 2, erasable)},
		{"car-transfer-erasable-resale-protected", resale("car-transfer-erasable", 2, protected)},
		{"car-transfer-revoke-since", carRevokeSince("car-transfer")},
		{"car-transfer-erasable-revoke-since", carRevokeSince("car-transfer-erasable")},
	}
	// Signed by the second buyer's custody key: the hard deletes after the
	// resales.
	resaleSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-transfer-resale-erasable-tombstone-hard", carTombstone("car-transfer-resale-erasable", marker(control.DeleteModeHard))},
		{"car-transfer-erasable-resale-protected-tombstone-hard", carTombstone("car-transfer-erasable-resale-protected", marker(control.DeleteModeHard))},
	}
	// Signed by the key the buyer's revoke_since rotated to: the buyer's hard
	// delete after car-transfer-revoke-since, and an erasable resale after
	// car-transfer-erasable-revoke-since, era 3.
	buyerRotatedSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-transfer-revoke-since-tombstone-hard", carTombstone("car-transfer-revoke-since", marker(control.DeleteModeHard))},
		{"car-transfer-erasable-revoke-since-resale-erasable", resale("car-transfer-erasable-revoke-since", 3, erasable)},
	}
	// Signed by the second buyer's custody key after that resale.
	rotatedResaleSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-transfer-erasable-revoke-since-resale-erasable-tombstone-hard",
			carTombstone("car-transfer-erasable-revoke-since-resale-erasable", marker(control.DeleteModeHard))},
	}
	// A move (dimo_move) re-commits the current era to the controller's other
	// account, genesis-wallet-k1-signing-alias, and hands custody to
	// movedCustodyDID; nothing else changes, and a prior-era marker the head
	// carries is not copied.
	carMove := func(prevName string, era uint64) func() *Operation {
		return func() *Operation {
			commitment, err := control.Commit(control.Opening{Controller: dids["genesis-wallet-k1-signing-alias"], Era: era, Salt: VectorCarMoveSalt})
			if err != nil {
				carErr = fmt.Errorf("car move commitment: %w", err)
			}
			at := vectorCarMovedAt
			return &Operation{Type: OpTypeMove, RotationKeys: []string{movedCustodyDID},
				VerificationMethods: map[string]string{}, AlsoKnownAs: []string{}, Services: noServices(),
				ControlCommitment: &commitment, EffectiveAt: &at, Prev: prev(prevName)}
		}
	}
	// Signed by the genesis custody key: the owner moves the car, era 0.
	moveSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-move", carMove("car-genesis-k1-custody", 0)},
	}
	// Signed by the buyer's custody key: the buyer moves the car after the
	// unmarked sale and after the erasable one, era 1.
	buyerMoveSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-transfer-move", carMove("car-transfer", 1)},
		{"car-transfer-erasable-move", carMove("car-transfer-erasable", 1)},
	}
	// Signed by the key the moves handed custody to: the hard deletes after
	// them, and a move back after car-move to the genesis commitment, handing
	// custody back to the genesis custody key. The directory refuses that
	// one (ValidateMoveCommitment): the log already held the commitment, and
	// the owner's genesis opening would verify again. It is in no
	// control-state case, as those are chains the directory stores.
	movedSteps := []struct {
		name string
		op   func() *Operation
	}{
		{"car-move-tombstone-hard", carTombstone("car-move", marker(control.DeleteModeHard))},
		{"car-transfer-move-tombstone-hard", carTombstone("car-transfer-move", marker(control.DeleteModeHard))},
		{"car-transfer-erasable-move-tombstone-hard", carTombstone("car-transfer-erasable-move", marker(control.DeleteModeHard))},
		{"car-move-back-to-genesis-commitment", func() *Operation {
			commitment, err := control.Commit(control.Opening{Controller: dids["genesis-wallet-only"], Era: 0, Salt: VectorCarSalt})
			if err != nil {
				carErr = fmt.Errorf("car move back commitment: %w", err)
			}
			at := vectorCarMovedBackAt
			return &Operation{Type: OpTypeMove, RotationKeys: []string{custodyDID},
				VerificationMethods: map[string]string{}, AlsoKnownAs: []string{}, Services: noServices(),
				ControlCommitment: &commitment, EffectiveAt: &at, Prev: prev("car-move")}
		}},
	}
	run := func(list []struct {
		name string
		op   func() *Operation
	}, signer *secp256k1.PrivateKey, signerDID, signerHex string) error {
		for _, s := range list {
			op := s.op()
			if prevErr != nil {
				return prevErr
			}
			if err := add(s.name, op, signer, signerDID, signerHex); err != nil {
				return err
			}
		}
		return nil
	}
	if err := run(steps, wallet, walletDID, vectorWalletKeyHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(orgSteps, orgRoot, orgRootDID, vectorOrgRootHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(personSteps, wallet, walletDID, vectorWalletKeyHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(carSteps, custody, custodyDID, vectorCustodyHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(carDeleteSteps, custody, custodyDID, vectorCustodyHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(buyerSteps, buyerCustody, buyerCustodyDID, vectorBuyerHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(revokeSteps, custody, custodyDID, vectorCustodyHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(rotatedSteps, rotatedCustody, rotatedCustodyDID, vectorRotatedHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(saleSteps, custody, custodyDID, vectorCustodyHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(saleBuyerSteps, buyerCustody, buyerCustodyDID, vectorBuyerHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(resaleSteps, resaleCustody, resaleCustodyDID, vectorResaleHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(buyerRotatedSteps, rotatedCustody, rotatedCustodyDID, vectorRotatedHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(rotatedResaleSteps, resaleCustody, resaleCustodyDID, vectorResaleHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(moveSteps, custody, custodyDID, vectorCustodyHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(buyerMoveSteps, buyerCustody, buyerCustodyDID, vectorBuyerHex); err != nil {
		return VectorFile{}, err
	}
	if err := run(movedSteps, movedCustody, movedCustodyDID, vectorMovedHex); err != nil {
		return VectorFile{}, err
	}
	if carErr != nil {
		return VectorFile{}, carErr
	}
	return VectorFile{Version: vectorFormat, Cases: cases}, nil
}

// ControlStateVector is one golden resolution: a car's operation log, named
// by its did-ops.json cases oldest first, and the control.State the directory
// serves for it on GET /:did/control.
type ControlStateVector struct {
	Name  string        `json:"name"`
	DID   string        `json:"did"`
	Ops   []string      `json:"ops"`
	State control.State `json:"state"`
}

// ControlStateVectorFile is the content of testdata/vectors/control-state.json.
type ControlStateVectorFile struct {
	Version int                  `json:"version"`
	Cases   []ControlStateVector `json:"cases"`
}

// GenerateControlStateVectors resolves the car logs of the did-ops.json
// vectors. A hard delete walks back from the final era through each era a
// revoke_since or an erasable transfer opened, and hardDeletedFrom is the
// start of the era it stops at, absent when that is the genesis era:
//   - soft and hard deletes of a car that never changed hands;
//   - a hard delete by the buyer after a sale with no marker, the protected
//     marker or a malformed one, where hardDeletedFrom is the sale, and after
//     an erasable sale, where it is absent; a soft delete after an erasable
//     sale, which deletes nothing;
//   - a hard delete by the owner after their own revoke_since, where it is
//     absent: the owner's era before the rotation is deleted too;
//   - chains that mix them: a protected sale then an erasable resale (from
//     the sale), an erasable sale then a protected resale (from the resale),
//     a protected sale then the buyer's revoke_since (from the sale), and an
//     erasable sale, the buyer's revoke_since, then an erasable resale
//     (absent);
//   - a hard delete after a move, which replaces the commitment of the era it
//     moves and nothing else, so the walk is as without it: after the
//     owner's move (absent), after the buyer's move following an unmarked
//     sale (from the sale) and following an erasable sale (absent).
func GenerateControlStateVectors() (ControlStateVectorFile, error) {
	ops, err := GenerateVectors()
	if err != nil {
		return ControlStateVectorFile{}, err
	}
	byName := make(map[string]*Vector, len(ops.Cases))
	for i := range ops.Cases {
		byName[ops.Cases[i].Name] = &ops.Cases[i]
	}
	genesis, ok := byName["car-genesis-k1-custody"]
	if !ok {
		return ControlStateVectorFile{}, errors.New("vectors: no car genesis")
	}
	f := ControlStateVectorFile{Version: vectorFormat}
	for _, c := range []struct {
		name string
		ops  []string
	}{
		{"genesis-soft", []string{"car-genesis-k1-custody", "car-tombstone-soft"}},
		{"genesis-hard", []string{"car-genesis-k1-custody", "car-tombstone-hard"}},
		{"genesis-transfer-hard", []string{"car-genesis-k1-custody", "car-transfer", "car-transfer-tombstone-hard"}},
		{"genesis-revokesince-hard", []string{"car-genesis-k1-custody", "car-revoke-since", "car-revoke-since-tombstone-hard"}},
		{"genesis-transfer-protected-hard", []string{"car-genesis-k1-custody", "car-transfer-protected", "car-transfer-protected-tombstone-hard"}},
		{"genesis-transfer-erasable-hard", []string{"car-genesis-k1-custody", "car-transfer-erasable", "car-transfer-erasable-tombstone-hard"}},
		{"genesis-transfer-erasable-soft", []string{"car-genesis-k1-custody", "car-transfer-erasable", "car-transfer-erasable-tombstone-soft"}},
		{"genesis-transfer-resale-erasable-hard", []string{"car-genesis-k1-custody", "car-transfer", "car-transfer-resale-erasable",
			"car-transfer-resale-erasable-tombstone-hard"}},
		{"genesis-transfer-erasable-resale-protected-hard", []string{"car-genesis-k1-custody", "car-transfer-erasable",
			"car-transfer-erasable-resale-protected", "car-transfer-erasable-resale-protected-tombstone-hard"}},
		{"genesis-transfer-revokesince-hard", []string{"car-genesis-k1-custody", "car-transfer", "car-transfer-revoke-since",
			"car-transfer-revoke-since-tombstone-hard"}},
		{"genesis-transfer-erasable-revokesince-resale-erasable-hard", []string{"car-genesis-k1-custody", "car-transfer-erasable",
			"car-transfer-erasable-revoke-since", "car-transfer-erasable-revoke-since-resale-erasable",
			"car-transfer-erasable-revoke-since-resale-erasable-tombstone-hard"}},
		{"genesis-transfer-marker-wrong-type-hard", []string{"car-genesis-k1-custody", "car-transfer-marker-wrong-type",
			"car-transfer-marker-wrong-type-tombstone-hard"}},
		{"genesis-transfer-marker-not-alone-hard", []string{"car-genesis-k1-custody", "car-transfer-marker-not-alone",
			"car-transfer-marker-not-alone-tombstone-hard"}},
		{"genesis-transfer-marker-capitalized-hard", []string{"car-genesis-k1-custody", "car-transfer-marker-capitalized",
			"car-transfer-marker-capitalized-tombstone-hard"}},
		{"genesis-move-hard", []string{"car-genesis-k1-custody", "car-move", "car-move-tombstone-hard"}},
		{"genesis-transfer-move-hard", []string{"car-genesis-k1-custody", "car-transfer", "car-transfer-move",
			"car-transfer-move-tombstone-hard"}},
		{"genesis-transfer-erasable-move-hard", []string{"car-genesis-k1-custody", "car-transfer-erasable", "car-transfer-erasable-move",
			"car-transfer-erasable-move-tombstone-hard"}},
	} {
		log := make([]Operation, 0, len(c.ops))
		for _, name := range c.ops {
			v, ok := byName[name]
			if !ok {
				return ControlStateVectorFile{}, fmt.Errorf("vectors: %s names unknown case %q", c.name, name)
			}
			log = append(log, *v.Unsigned.Signed(v.Alg, v.Sig))
		}
		f.Cases = append(f.Cases, ControlStateVector{
			Name: c.name, DID: genesis.DID, Ops: c.ops, State: *ResolveControlState(genesis.DID, log),
		})
	}
	return f, nil
}
