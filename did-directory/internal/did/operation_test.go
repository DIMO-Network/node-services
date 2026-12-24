package did

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateCreate_Valid(t *testing.T) {
	key, didKey := generateTestKey(t)

	op := &Operation{
		Type:         OpTypeCreate,
		RotationKeys: []string{didKey},
		VerificationMethods: map[string]string{
			"signing": didKey,
		},
		AlsoKnownAs: []string{},
		Services:    map[string]Service{},
		Prev:        nil,
	}
	sign(t, key, op)

	err := ValidateCreate(op, NetworkProd)
	assert.NoError(t, err)
}

func TestValidateCreate_NoRotationKeys(t *testing.T) {
	op := wellSigned(&Operation{
		Type:         OpTypeCreate,
		RotationKeys: []string{},
		VerificationMethods: map[string]string{
			"signing": "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169",
		},
	})

	err := ValidateCreate(op, NetworkProd)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "rotation key")
}

func TestValidateCreate_NoVerificationMethods(t *testing.T) {
	_, didKey := generateTestKey(t)

	op := wellSigned(&Operation{
		Type:                OpTypeCreate,
		RotationKeys:        []string{didKey},
		VerificationMethods: map[string]string{},
	})

	err := ValidateCreate(op, NetworkProd)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "verification method")
}

func TestValidateCreate_WithPrev(t *testing.T) {
	_, didKey := generateTestKey(t)
	prev := "bafyrei..."

	op := wellSigned(&Operation{
		Type:         OpTypeCreate,
		RotationKeys: []string{didKey},
		VerificationMethods: map[string]string{
			"signing": didKey,
		},
		Prev: &prev,
	})

	err := ValidateCreate(op, NetworkProd)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "nil prev")
}

func TestValidateCreate_InvalidRotationKey(t *testing.T) {
	op := wellSigned(&Operation{
		Type:         OpTypeCreate,
		RotationKeys: []string{"not-a-did-key"},
		VerificationMethods: map[string]string{
			"signing": "also-not-a-did-key",
		},
	})

	err := ValidateCreate(op, NetworkProd)
	require.ErrorIs(t, err, ErrInvalidKey)
	assert.Contains(t, err.Error(), "rotation key [0]")
}

func TestValidateUpdate_NoPrev(t *testing.T) {
	op := wellSigned(&Operation{
		Type: OpTypeCreate,
		Prev: nil,
	})

	err := ValidateUpdate(op)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "previous CID")
}

func TestVerifyOperationSignature(t *testing.T) {
	key, didKey := generateTestKey(t)

	op := &Operation{
		Type:         OpTypeCreate,
		RotationKeys: []string{didKey},
		VerificationMethods: map[string]string{
			"signing": didKey,
		},
		AlsoKnownAs: []string{},
		Services:    map[string]Service{},
	}
	sign(t, key, op)

	key2, err := VerifyOperationSignature(op, []string{didKey})
	require.NoError(t, err)
	assert.Equal(t, didKey, key2.DIDKey())
}

func TestVerifyOperationSignature_WrongKey(t *testing.T) {
	key, _ := generateTestKey(t)
	_, otherDIDKey := generateTestKey(t)

	op := &Operation{
		Type:         OpTypeCreate,
		RotationKeys: []string{otherDIDKey},
		VerificationMethods: map[string]string{
			"signing": otherDIDKey,
		},
		AlsoKnownAs: []string{},
		Services:    map[string]Service{},
	}
	sign(t, key, op)

	// Verify against a different key should fail.
	_, err := VerifyOperationSignature(op, []string{otherDIDKey})
	assert.ErrorIs(t, err, ErrBadSignature)
}

func TestOperation_IsGenesis(t *testing.T) {
	op := &Operation{Type: OpTypeCreate, Prev: nil}
	assert.True(t, op.IsGenesis())

	prev := "bafyrei..."
	op2 := &Operation{Type: OpTypeCreate, Prev: &prev}
	assert.False(t, op2.IsGenesis())
}

func TestOperation_IsTombstone(t *testing.T) {
	op := &Operation{Type: OpTypeTombstone}
	assert.True(t, op.IsTombstone())

	op2 := &Operation{Type: OpTypeCreate}
	assert.False(t, op2.IsTombstone())
}

func TestOperation_ToUnsigned(t *testing.T) {
	op := &Operation{
		Type:         OpTypeCreate,
		RotationKeys: []string{"did:key:z..."},
		VerificationMethods: map[string]string{
			"signing": "did:key:z...",
		},
		AlsoKnownAs: []string{"at://test.dimo.zone"},
		Services: map[string]Service{
			"storage": {Type: "DimoStorageNode", Endpoint: "https://node.dimo.zone"},
		},
		Sig: "should-be-stripped",
	}

	unsigned := op.ToUnsigned()

	assert.Equal(t, op.Type, unsigned.Type)
	assert.Equal(t, op.RotationKeys, unsigned.RotationKeys)
	assert.Equal(t, op.VerificationMethods, unsigned.VerificationMethods)
	assert.Equal(t, op.AlsoKnownAs, unsigned.AlsoKnownAs)
	assert.Equal(t, op.Services, unsigned.Services)

	// Verify the unsigned struct doesn't have the "sig" JSON key.
	data, err := json.Marshal(unsigned)
	require.NoError(t, err)
	assert.NotContains(t, string(data), `"sig":`)
	assert.NotContains(t, string(data), "should-be-stripped")
}
