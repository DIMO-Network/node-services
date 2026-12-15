package provenance

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A JWS by an ML-DSA did:key is refused whatever its alg says, including an
// empty one, which must not match the (absent) algorithm of an unsupported key
// type. PQ keys are not accepted in provenance until M3.
func TestVerify_MLDSADIDKeyRefused(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	k, err := didkey.FromMLDSA(priv.PublicKey())
	require.NoError(t, err)
	id := k.DIDKey()
	kid := id + "#" + strings.TrimPrefix(id, "did:key:")
	h := header(id)
	h.Source = id

	input, err := SigningInput(h, data)
	require.NoError(t, err)
	for _, alg := range []string{"", "ML-DSA-65"} {
		hdr, err := json.Marshal(map[string]string{"alg": alg, "kid": kid})
		require.NoError(t, err)
		protected := base64.RawURLEncoding.EncodeToString(hdr)
		sig, err := priv.Sign(nil, []byte(protected+"."+base64.RawURLEncoding.EncodeToString(input)), &mldsa.Options{})
		require.NoError(t, err)
		jws := protected + ".." + base64.RawURLEncoding.EncodeToString(sig)

		_, err = Verify(context.Background(), DIDKeys{}, h, data, Signatures{Source: jws})
		assert.ErrorIs(t, err, ErrBadSignature, "alg %q", alg)
	}
}
