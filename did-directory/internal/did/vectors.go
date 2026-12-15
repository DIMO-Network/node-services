package did

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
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

// The car vectors' timestamps: the sale; the compromise window the owner's
// revoke_since records and the rotation that ends it; and the deletions.
const (
	vectorCarSoldAt      = "2026-06-01T00:00:00Z"
	vectorCarRevokeSince = "2026-09-01T00:00:00Z"
	vectorCarRotatedAt   = "2026-09-02T00:00:00Z"
	vectorCarDeletedAt   = "2026-12-08T12:00:00Z"
)

// Vector is one golden DID operation with every encoding of it.
type Vector struct {
	Name                string            `json:"name"`
	Unsigned            UnsignedOperation `json:"unsigned"`
	PayloadHex          string            `json:"payloadHex"`
	CBORHex             string            `json:"cborHex"`
	DID                 string            `json:"did"`
	CID                 string            `json:"cid"`
	SignerDIDKey        string            `json:"signerDidKey"`
	SignerPrivateKeyHex string            `json:"signerPrivateKeyHex"`
	Sig                 string            `json:"sig"`
}

// VectorFile is the content of testdata/vectors/did-ops.json.
type VectorFile struct {
	Version int      `json:"version"`
	Cases   []Vector `json:"cases"`
}

// GenerateVectors builds the golden vectors. Everything is deterministic
// including the signatures: decred's ecdsa.Sign is RFC 6979 deterministic.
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

	// EIP-55 checksummed: the person-DID policy (spec §5) requires checksummed aliases.
	alias := []string{"did:ethr:137:0xAB12cd34Ef56aB12Cd34Ef56ab12Cd34Ef56aB12"}
	noServices := func() map[string]Service { return map[string]Service{} }

	var cases []Vector
	cids := map[string]string{}
	dids := map[string]string{}
	add := func(name string, op *Operation, signer *secp256k1.PrivateKey, signerDID, signerHex string) error {
		unsigned := op.ToUnsigned()
		payload, err := json.Marshal(unsigned)
		if err != nil {
			return fmt.Errorf("%s: marshal: %w", name, err)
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
		sig := signK1(signer, payload)
		cids[name] = cid
		cases = append(cases, Vector{
			Name:                name,
			Unsigned:            *unsigned,
			PayloadHex:          hex.EncodeToString(payload),
			CBORHex:             hex.EncodeToString(cbor),
			DID:                 didStr,
			CID:                 cid,
			SignerDIDKey:        signerDID,
			SignerPrivateKeyHex: signerHex,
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
	if carErr != nil {
		return VectorFile{}, carErr
	}
	return VectorFile{Version: 1, Cases: cases}, nil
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
// vectors: soft and hard deletes of a car that never changed hands; a hard
// delete by the buyer after a sale, where hardDeletedFrom is the sale; and a
// hard delete by the owner after their own revoke_since, where
// hardDeletedFrom is the rotation and the era before it survives.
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
	f := ControlStateVectorFile{Version: 1}
	for _, c := range []struct {
		name string
		ops  []string
	}{
		{"genesis-soft", []string{"car-genesis-k1-custody", "car-tombstone-soft"}},
		{"genesis-hard", []string{"car-genesis-k1-custody", "car-tombstone-hard"}},
		{"genesis-transfer-hard", []string{"car-genesis-k1-custody", "car-transfer", "car-transfer-tombstone-hard"}},
		{"genesis-revokesince-hard", []string{"car-genesis-k1-custody", "car-revoke-since", "car-revoke-since-tombstone-hard"}},
	} {
		log := make([]Operation, 0, len(c.ops))
		for _, name := range c.ops {
			v, ok := byName[name]
			if !ok {
				return ControlStateVectorFile{}, fmt.Errorf("vectors: %s names unknown case %q", c.name, name)
			}
			u := v.Unsigned
			log = append(log, Operation{
				Type: u.Type, RotationKeys: u.RotationKeys, VerificationMethods: u.VerificationMethods,
				AlsoKnownAs: u.AlsoKnownAs, Services: u.Services, ControlCommitment: u.ControlCommitment,
				EffectiveAt: u.EffectiveAt, RevokeSince: u.RevokeSince, Prev: u.Prev, Sig: v.Sig,
			})
		}
		f.Cases = append(f.Cases, ControlStateVector{
			Name: c.name, DID: genesis.DID, Ops: c.ops, State: *ResolveControlState(genesis.DID, log),
		})
	}
	return f, nil
}

// signK1 signs data with secp256k1 over sha256(data), returning base64url
// (no padding) of r || s, 32 bytes each.
func signK1(priv *secp256k1.PrivateKey, data []byte) string {
	hash := sha256.Sum256(data)
	sig := dcrecdsa.Sign(priv, hash[:])
	r, s := sig.R(), sig.S()
	rb, sb := r.Bytes(), s.Bytes()
	out := make([]byte, 0, 64)
	out = append(out, rb[:]...)
	out = append(out, sb[:]...)
	return base64.RawURLEncoding.EncodeToString(out)
}
