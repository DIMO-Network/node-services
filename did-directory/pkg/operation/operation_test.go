package operation_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
)

func TestSign_GenesisDerivesADIDAndVerifies(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p256, err := didkey.NewECDSASigner(priv)
	require.NoError(t, err)
	k1priv, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	pqPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	pq, err := didkey.NewMLDSASigner(pqPriv)
	require.NoError(t, err)

	for _, s := range []didkey.Signer{p256, didkey.NewSecp256k1Signer(k1priv), pq} {
		t.Run(s.Algorithm(), func(t *testing.T) {
			u := &operation.Unsigned{
				Type:                operation.TypeCreate,
				RotationKeys:        []string{s.DIDKey()},
				VerificationMethods: map[string]string{"signing": s.DIDKey()},
				Services:            map[string]operation.Service{},
				Alg:                 "whatever the caller left here",
			}
			before := *u
			op, err := operation.Sign(context.Background(), s, u)
			require.NoError(t, err)
			assert.Equal(t, before, *u, "the input is not changed")
			assert.Equal(t, s.Algorithm(), op.Alg)
			assert.Equal(t, []string{}, op.AlsoKnownAs, "never null")

			id, err := operation.DID(op)
			require.NoError(t, err)
			assert.True(t, operation.ValidDID(id), id)
			cid, err := operation.CID(op)
			require.NoError(t, err)
			assert.NotEmpty(t, cid)

			m, err := json.Marshal(op.ToUnsigned())
			require.NoError(t, err)
			pub, err := didkey.Decode(s.DIDKey())
			require.NoError(t, err)
			assert.NoError(t, pub.VerifyDomain("did:dimo/op/v1", m, op.Sig), "the signature covers the unsigned operation, alg included")
			assert.Error(t, pub.Verify(m, op.Sig), "and is not one over the bare JSON")

			raw, err := json.Marshal(op)
			require.NoError(t, err)
			back, err := operation.Decode(raw)
			require.NoError(t, err)
			assert.Equal(t, op, back)
			_, err = operation.Decode([]byte(strings.Replace(string(raw), `"alg"`, `"Alg"`, 1)))
			assert.ErrorIs(t, err, operation.ErrUnknownField)
		})
	}
}

type brokenSigner struct{ didkey.Signer }

func (brokenSigner) SignDomain(context.Context, string, []byte) (string, error) {
	return "", errors.New("the KMS is down")
}

func TestSign_ReportsTheSignersError(t *testing.T) {
	k1, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	op, err := operation.Sign(context.Background(), brokenSigner{didkey.NewSecp256k1Signer(k1)}, &operation.Unsigned{})
	assert.ErrorContains(t, err, "the KMS is down")
	assert.Nil(t, op)
}

func TestAppProfile(t *testing.T) {
	doc := &operation.Document{Service: []did.ServiceEntry{
		{ID: "#dimo_org_host", Type: "DimoOrgHost", ServiceEndpoint: "https://h.example"},
		{ID: "#dimo_app", Type: "DimoApp", ServiceEndpoint: "Fleet Example"},
		{ID: "#dimo_redirect_1", Type: "DimoRedirectUri", ServiceEndpoint: "https://fleet.example/cb"},
	}}
	p, err := operation.AppProfile(doc)
	require.NoError(t, err)
	assert.Equal(t, "Fleet Example", p.Name)
	assert.Equal(t, []string{"https://fleet.example/cb"}, p.RedirectURIs)

	p, err = operation.AppProfile(&operation.Document{})
	require.NoError(t, err)
	assert.Nil(t, p)

	doc.Service[1].ServiceEndpoint = "Fleet\u200b"
	_, err = operation.AppProfile(doc)
	assert.Error(t, err)
}

// A car's document (it has dimoControl) carries no profile, and a document
// that lists a service id twice is refused, as the SDK's appProfile does.
func TestAppProfile_ControlledAndDuplicates(t *testing.T) {
	app := did.ServiceEntry{ID: "#dimo_app", Type: "DimoApp", ServiceEndpoint: "Fleet Example"}

	car := &operation.Document{Service: []did.ServiceEntry{app}, DimoControl: &did.ControlSummary{ControlCommitment: "c"}}
	_, err := operation.AppProfile(car)
	assert.Error(t, err)
	car.Service = nil
	p, err := operation.AppProfile(car)
	require.NoError(t, err)
	assert.Nil(t, p)

	twice := &operation.Document{Service: []did.ServiceEntry{app, {ID: "#dimo_app", Type: "DimoApp", ServiceEndpoint: "Other"}}}
	_, err = operation.AppProfile(twice)
	assert.Error(t, err)
}

// The operation types are the wire strings the directory accepts.
func TestTypes(t *testing.T) {
	assert.Equal(t, "plc_operation", operation.TypeCreate)
	assert.Equal(t, "dimo_transfer", operation.TypeTransfer)
	assert.Equal(t, "dimo_revoke_since", operation.TypeRevokeSince)
	assert.Equal(t, "dimo_move", operation.TypeMove)
	assert.Equal(t, "plc_tombstone", operation.TypeTombstone)
}
