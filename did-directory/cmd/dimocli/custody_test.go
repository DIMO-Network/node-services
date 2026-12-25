package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// S1: the v2 text is fixed: v1's lines, then the kind and the commitment the
// new controller's opening makes, one per line, no trailing newline.
func TestCustodyAcceptanceV2_Text(t *testing.T) {
	assert.Equal(t,
		"DIMO custody acceptance v2\nCar: did:dimo:car1\nTo: did:dimo:buyer\nEra: 7\nKind: move\nCommitment: c1:abc",
		string(custodyAcceptanceV2("did:dimo:car1", "did:dimo:buyer", 7, custodyKindMove, "c1:abc")))
	assert.Equal(t,
		"DIMO custody acceptance v2\nCar: did:dimo:car1\nTo: did:dimo:buyer\nEra: 8\nKind: transfer\nCommitment: c1:abc",
		string(custodyAcceptanceV2("did:dimo:car1", "did:dimo:buyer", 8, custodyKindTransfer, "c1:abc")))
}

// S1: a v2 proof binds the commitment and the kind as well as the car, the
// new controller and the era. Changing any of them, or reading it as v1 (or
// a v1 proof as v2), fails.
func TestCustodyAcceptanceV2_RoundTrip(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, commitment, err := newCommitment("did:dimo:second", 4, false)
	require.NoError(t, err)
	_, other, err := newCommitment("did:dimo:second", 4, false)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "custody.json")
	key, proof, err := executeCustodyProof(path, true, carDID, custodyAcceptanceV2(carDID, "did:dimo:second", 4, custodyKindMove, commitment))
	require.NoError(t, err)
	require.NoError(t, verifyCustodyProofV2(key, proof, carDID, "did:dimo:second", 4, custodyKindMove, commitment))

	for name, err := range map[string]error{
		"another commitment": verifyCustodyProofV2(key, proof, carDID, "did:dimo:second", 4, custodyKindMove, other),
		"another kind":       verifyCustodyProofV2(key, proof, carDID, "did:dimo:second", 4, custodyKindTransfer, commitment),
		"another era":        verifyCustodyProofV2(key, proof, carDID, "did:dimo:second", 5, custodyKindMove, commitment),
		"another to":         verifyCustodyProofV2(key, proof, carDID, "did:dimo:buyer", 4, custodyKindMove, commitment),
		"another car":        verifyCustodyProofV2(key, proof, "did:dimo:car2", "did:dimo:second", 4, custodyKindMove, commitment),
		"read as v1":         verifyCustodyProof(key, proof, carDID, "did:dimo:second", 4),
		"no proof":           verifyCustodyProofV2(key, "", carDID, "did:dimo:second", 4, custodyKindMove, commitment),
	} {
		assert.Error(t, err, name)
	}

	// A v1 proof over the same car, controller and era is not a v2 one.
	_, v1, err := executeCustodyProof(path, false, carDID, custodyAcceptance(carDID, "did:dimo:second", 4))
	require.NoError(t, err)
	require.NoError(t, verifyCustodyProof(key, v1, carDID, "did:dimo:second", 4))
	assert.Error(t, verifyCustodyProofV2(key, v1, carDID, "did:dimo:second", 4, custodyKindMove, commitment))
}

// signBare signs text itself, with no domain, as acceptances once were.
func signBare(t *testing.T, s *fileSigner, text []byte) string {
	t.Helper()
	if s.k1 != nil {
		h := sha256.Sum256(text)
		sig := dcrecdsa.Sign(s.k1, h[:])
		r, v := sig.R(), sig.S()
		rb, sb := r.Bytes(), v.Bytes()
		return base64.RawURLEncoding.EncodeToString(append(rb[:], sb[:]...))
	}
	sig, err := dimocrypto.SignOperation(s.key, text)
	require.NoError(t, err)
	return sig
}

// Both acceptances are signatures under did:dimo/custody/v1 over their text,
// which stays as it was. One over the bare text, or under another purpose, is
// refused, on a P-256 and on a secp256k1 key.
func TestCustodyProofsAreFramed(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, commitment, err := newCommitment("did:dimo:buyer", 1, false)
	require.NoError(t, err)
	v1 := custodyAcceptance(carDID, "did:dimo:buyer", 1)
	v2 := custodyAcceptanceV2(carDID, "did:dimo:buyer", 1, custodyKindTransfer, commitment)
	assert.Equal(t, "DIMO custody acceptance v1\nCar: "+carDID+"\nTo: did:dimo:buyer\nEra: 1", string(v1))

	p256, err := newFileSignerNew()
	require.NoError(t, err)
	k1, err := newFileSignerK1()
	require.NoError(t, err)
	for _, s := range []*fileSigner{p256, k1} {
		pub, err := didkey.Decode(s.DIDKey())
		require.NoError(t, err)
		for _, c := range []struct {
			text  []byte
			check func(proof string) error
		}{
			{v1, func(p string) error { return verifyCustodyProof(s.DIDKey(), p, carDID, "did:dimo:buyer", 1) }},
			{v2, func(p string) error {
				return verifyCustodyProofV2(s.DIDKey(), p, carDID, "did:dimo:buyer", 1, custodyKindTransfer, commitment)
			}},
		} {
			framed, err := s.SignDomain(context.Background(), didkey.DomainCustody, c.text)
			require.NoError(t, err)
			require.NoError(t, c.check(framed))

			bare := signBare(t, s, c.text)
			require.NoError(t, pub.Verify(c.text, bare), "a good signature, over the bare text")
			assert.Error(t, c.check(bare), s.Algorithm())
			asOp, err := s.SignDomain(context.Background(), didkey.DomainOp, c.text)
			require.NoError(t, err)
			assert.Error(t, c.check(asOp), s.Algorithm())
		}
	}

	// What dimocli custody-proof writes is the framed form.
	key, proof, err := executeCustodyProof(filepath.Join(t.TempDir(), "k.json"), true, carDID, v1)
	require.NoError(t, err)
	pub, err := didkey.Decode(key)
	require.NoError(t, err)
	assert.NoError(t, pub.VerifyDomain(didkey.DomainCustody, v1, proof))
}

// dimocli custody-proof: without a commitment it signs v1 for the next era,
// as before. With --commitment it signs v2 over it; with --opening-file it
// makes the new controller's opening there (0600, never over a file) and
// signs v2 over its commitment. A move's era is the current one, a
// transfer's the next.
func TestCustodyProof_Command(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	head, era := erasableHead(t, cur.DIDKey()) // era 3
	c, _ := carDirectoryAt(t, head, era)
	ctx := context.Background()
	dir := t.TempDir()

	// v1, as today.
	r, err := makeCustodyProof(ctx, c, custodyRequest{Car: carDID, To: "did:dimo:buyer", KeyFile: filepath.Join(dir, "v1.json"), Generate: true})
	require.NoError(t, err)
	assert.Equal(t, uint64(4), r.Era)
	assert.Empty(t, r.Commitment)
	require.NoError(t, verifyCustodyProof(r.Key, r.Proof, carDID, "did:dimo:buyer", 4))

	// A move: the new account makes its opening for the current era.
	openingPath := filepath.Join(dir, "opening.json")
	r, err = makeCustodyProof(ctx, c, custodyRequest{Car: carDID, To: "did:dimo:second", Kind: custodyKindMove,
		OpeningFile: openingPath, KeyFile: filepath.Join(dir, "move.json"), Generate: true})
	require.NoError(t, err)
	assert.Equal(t, uint64(3), r.Era, "a move keeps the era")
	require.NoError(t, verifyCustodyProofV2(r.Key, r.Proof, carDID, "did:dimo:second", 3, custodyKindMove, r.Commitment))
	data, err := os.ReadFile(openingPath)
	require.NoError(t, err)
	var opening control.Opening
	require.NoError(t, json.Unmarshal(data, &opening))
	assert.Equal(t, "did:dimo:second", opening.Controller)
	assert.Equal(t, uint64(3), opening.Era)
	require.NoError(t, control.Verify(r.Commitment, opening))
	assert.ErrorContains(t, writeOpening(openingPath, opening), "nothing is written over")
	lost := control.Opening{Controller: "did:dimo:\xff", Salt: "x"} // JSON has no such text.
	assert.ErrorContains(t, writeOpening(filepath.Join(dir, "lost.json"), lost), "does not hold the opening")
	fi, err := os.Stat(openingPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	_, err = os.Stat(keyFilePath(carDID))
	assert.ErrorIs(t, err, os.ErrNotExist, "nothing goes to the car's keystore entry")
	_, err = LoadOpening(carDID)
	assert.ErrorIs(t, err, os.ErrNotExist, "nor to the car's opening")

	// A transfer with a commitment given: v2 for the next era.
	_, buyerCommitment, err := newCommitment("did:dimo:buyer", 4, false)
	require.NoError(t, err)
	r, err = makeCustodyProof(ctx, c, custodyRequest{Car: carDID, To: "did:dimo:buyer", Commitment: buyerCommitment,
		KeyFile: filepath.Join(dir, "v1.json")})
	require.NoError(t, err)
	assert.Equal(t, uint64(4), r.Era)
	assert.Equal(t, buyerCommitment, r.Commitment)
	require.NoError(t, verifyCustodyProofV2(r.Key, r.Proof, carDID, "did:dimo:buyer", 4, custodyKindTransfer, buyerCommitment))

	_, good, err := newCommitment("did:dimo:second", 3, false)
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		req  custodyRequest
		want string
	}{
		"an unknown kind":           {custodyRequest{Kind: "sale"}, "--kind"},
		"a move without commitment": {custodyRequest{Kind: custodyKindMove}, "--commitment"},
		"both commitment and file":  {custodyRequest{Commitment: good, OpeningFile: filepath.Join(dir, "x.json")}, "--opening-file"},
		"a malformed commitment":    {custodyRequest{Commitment: "c1:nope"}, "--commitment"},
		"an opening file that exists": {custodyRequest{Kind: custodyKindMove, OpeningFile: openingPath,
			KeyFile: filepath.Join(dir, "fresh.json"), Generate: true}, "exists"},
	} {
		req := tc.req
		req.Car, req.To = carDID, "did:dimo:second"
		if req.KeyFile == "" {
			req.KeyFile = filepath.Join(dir, "v1.json")
		}
		_, err := makeCustodyProof(ctx, c, req)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
	}
	_, err = os.Stat(filepath.Join(dir, "fresh.json"))
	assert.ErrorIs(t, err, os.ErrNotExist, "a refused opening file makes no key either")
}
