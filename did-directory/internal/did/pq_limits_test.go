package did

import (
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pqDIDKey returns a valid did:key for a fresh ML-DSA key of the parameters.
func pqDIDKey(t *testing.T, params mldsa.Parameters) string {
	t.Helper()
	priv, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	s, err := didkey.NewMLDSASigner(priv)
	require.NoError(t, err)
	return s.DIDKey()
}

func TestTooManyPQVerificationMethodsRejectedBeforeDecode(t *testing.T) {
	_, dk := generateTestKey(t)
	// Not valid base58 keys: only a count that runs before any decode can
	// report ErrTooManyPQKeys.
	vms := map[string]string{}
	for i := range MaxPQVerificationMethods + 1 {
		vms[fmt.Sprintf("pq%d", i)] = "did:key:z" + strings.Repeat("z", 3000)
	}
	op := wellSigned(&Operation{Type: OpTypeCreate, RotationKeys: []string{dk}, VerificationMethods: vms})
	assert.ErrorIs(t, ValidateCreate(op, NetworkProd), ErrTooManyPQKeys)

	up := updateOfType(t, OpTypeCreate)
	up.RotationKeys = []string{dk}
	up.VerificationMethods = vms
	assert.ErrorIs(t, ValidateUpdate(up), ErrTooManyPQKeys)
}

func TestOperationCapIs64KiB(t *testing.T) {
	require.Equal(t, 64<<10, MaxOperationBytes)
	_, dk := generateTestKey(t)

	sized := func(n int, rks []string) *Operation {
		op := wellSigned(&Operation{Type: OpTypeCreate, RotationKeys: rks, VerificationMethods: map[string]string{"signing": dk},
			AlsoKnownAs: []string{""}, Services: map[string]Service{}})
		base, err := json.Marshal(op)
		require.NoError(t, err)
		op.AlsoKnownAs[0] = strings.Repeat("a", n-len(base))
		enc, err := json.Marshal(op)
		require.NoError(t, err)
		require.Len(t, enc, n)
		return op
	}

	assert.ErrorIs(t, ValidateCreate(sized(65<<10, []string{dk}), NetworkProd), ErrOperationTooLarge)

	// The cap leaves an operation with ML-DSA-87 keys room for its services.
	pq := []string{pqDIDKey(t, mldsa.MLDSA87()), pqDIDKey(t, mldsa.MLDSA87())}
	assert.NoError(t, ValidateCreate(sized(60<<10, pq), NetworkProd))
}

// Every slot that can hold a post-quantum key holds the longest one, and the
// signature is the longest: such an operation is far below the size cap.
func TestEveryPQSlotFullFitsTheCap(t *testing.T) {
	k87 := func() string { return pqDIDKey(t, mldsa.MLDSA87()) }
	op := &Operation{Type: OpTypeCreate, AlsoKnownAs: []string{}, Services: map[string]Service{},
		VerificationMethods: map[string]string{}, PQReveal: &PQReveal{Key: k87(), Salt: testSalt(0)}, Prev: ptr("cid")}
	for range MaxRotationKeys {
		op.RotationKeys = append(op.RotationKeys, k87())
	}
	for i := range MaxPQVerificationMethods {
		op.VerificationMethods[fmt.Sprintf("pq%d", i)] = k87()
	}
	sign(t, pqSigner(t, mldsa.MLDSA87(), 0), op)
	require.NoError(t, ValidateUpdate(op))
	enc, err := json.Marshal(op)
	require.NoError(t, err)
	assert.Greater(t, len(enc), 40_000)
	assert.Less(t, len(enc), MaxOperationBytes*2/3)
}

// Rotation keys and verification methods may be of either parameter set, on a
// person and on a car, and a verification method of either class stands beside
// rotation keys of the other.
func TestPQKeysAreAccepted(t *testing.T) {
	_, dk := generateTestKey(t)
	for _, params := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
		pq := pqDIDKey(t, params)
		for name, keys := range map[string]Operation{
			"rotation key":        {RotationKeys: []string{pq}, VerificationMethods: map[string]string{"signing": dk}},
			"verification method": {RotationKeys: []string{dk}, VerificationMethods: map[string]string{"signing": pq}},
			"both":                {RotationKeys: []string{pq}, VerificationMethods: map[string]string{"signing": pq}},
			"a car's":             {RotationKeys: []string{pq}, ControlCommitment: ptr(testCommitment(t, "did:dimo:avis", 0))},
		} {
			op := keys
			op.Type = OpTypeCreate
			assert.NoError(t, ValidateCreate(wellSigned(&op), NetworkProd), "%s %s", params, name)
			op.Prev = ptr("cid")
			assert.NoError(t, ValidateUpdate(&op), "%s %s", params, name)
		}
	}
}
