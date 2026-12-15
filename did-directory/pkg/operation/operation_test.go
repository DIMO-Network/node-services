package operation_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
)

func TestSign_GenesisDerivesADIDAndVerifies(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	didKey, err := didkey.Encode(&key.PublicKey)
	require.NoError(t, err)

	u := &operation.Unsigned{
		Type:                operation.TypeCreate,
		RotationKeys:        []string{didKey},
		VerificationMethods: map[string]string{"signing": didKey},
		Services:            map[string]operation.Service{},
	}
	op, err := operation.Sign(key, u)
	require.NoError(t, err)

	id, err := operation.DID(op)
	require.NoError(t, err)
	assert.True(t, operation.ValidDID(id), id)

	cid, err := operation.CID(op)
	require.NoError(t, err)
	assert.NotEmpty(t, cid)

	data, err := json.Marshal(op.ToUnsigned())
	require.NoError(t, err)
	pub, err := didkey.Decode(didKey)
	require.NoError(t, err)
	assert.NoError(t, pub.Verify(data, op.Sig), "the rotation key's signature covers the unsigned operation")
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
