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

	err := ValidateCreate(sized(65<<10, []string{dk}), NetworkProd)
	assert.ErrorIs(t, err, ErrOperationTooLarge)

	// 60 KiB with valid ML-DSA-87 rotation keys clears the limits and is
	// refused only as post-quantum.
	pq := []string{pqDIDKey(t, mldsa.MLDSA87()), pqDIDKey(t, mldsa.MLDSA87())}
	err = ValidateCreate(sized(60<<10, pq), NetworkProd)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrOperationTooLarge)
	assert.ErrorIs(t, err, ErrPQNotYetAccepted)
}

func TestPQRotationKeyNotYetAccepted(t *testing.T) {
	_, dk := generateTestKey(t)
	op := wellSigned(&Operation{Type: OpTypeCreate, RotationKeys: []string{pqDIDKey(t, mldsa.MLDSA65())},
		VerificationMethods: map[string]string{"signing": dk}})
	assert.ErrorIs(t, ValidateCreate(op, NetworkProd), ErrPQNotYetAccepted)

	op = wellSigned(&Operation{Type: OpTypeCreate, RotationKeys: []string{dk},
		VerificationMethods: map[string]string{"signing": pqDIDKey(t, mldsa.MLDSA65())}})
	assert.ErrorIs(t, ValidateCreate(op, NetworkProd), ErrPQNotYetAccepted)

	up := updateOfType(t, OpTypeCreate)
	up.RotationKeys = []string{pqDIDKey(t, mldsa.MLDSA87())}
	up.VerificationMethods = map[string]string{"signing": dk}
	assert.ErrorIs(t, ValidateUpdate(up), ErrPQNotYetAccepted)
}

func TestClassicalOpsUnchanged(t *testing.T) {
	_, dk := generateTestKey(t)
	op := wellSigned(&Operation{Type: OpTypeCreate, RotationKeys: []string{dk}, VerificationMethods: map[string]string{"signing": dk}})
	assert.NoError(t, ValidateCreate(op, NetworkProd))
}
