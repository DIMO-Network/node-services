package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The proof is what dauth's pkg/dpop verifies: an ES256 JWS with the key in
// the header and the request bound in the claims. This checks the encoding
// without importing dauth, which depends on this module.
func TestDPoPProof(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Date(2026, 9, 22, 12, 0, 0, 0, time.UTC)

	proof, err := dpopProof(key, "POST", "http://localhost:8080/exchange", "", now)
	require.NoError(t, err)
	parts := strings.Split(proof, ".")
	require.Len(t, parts, 3)

	var header struct {
		Typ string            `json:"typ"`
		Alg string            `json:"alg"`
		JWK map[string]string `json:"jwk"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &header))
	assert.Equal(t, "dpop+jwt", header.Typ)
	assert.Equal(t, "ES256", header.Alg)
	assert.Equal(t, "EC", header.JWK["kty"])
	assert.Equal(t, "P-256", header.JWK["crv"])
	x, err := base64.RawURLEncoding.DecodeString(header.JWK["x"])
	require.NoError(t, err)
	assert.Equal(t, key.X.FillBytes(make([]byte, 32)), x)

	var claims struct {
		JTI string `json:"jti"`
		HTM string `json:"htm"`
		HTU string `json:"htu"`
		IAT int64  `json:"iat"`
		ATH string `json:"ath"`
	}
	raw, err = base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &claims))
	assert.Len(t, claims.JTI, 32)
	assert.Equal(t, "POST", claims.HTM)
	assert.Equal(t, "http://localhost:8080/exchange", claims.HTU)
	assert.Equal(t, now.Unix(), claims.IAT)
	assert.Empty(t, claims.ATH, "no token presented, no ath")

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	require.Len(t, sig, 64, "JWS ES256 is r||s, 32 bytes each")
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	assert.True(t, ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])))

	again, err := dpopProof(key, "POST", "http://localhost:8080/exchange", "", now)
	require.NoError(t, err)
	assert.NotEqual(t, proof, again, "every proof has its own jti")

	// A proof for a request that presents a token hashes it into ath.
	bound, err := dpopProof(key, "POST", "http://localhost:3000/query", "the.access.token", now)
	require.NoError(t, err)
	raw, err = base64.RawURLEncoding.DecodeString(strings.Split(bound, ".")[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &claims))
	sum := sha256.Sum256([]byte("the.access.token"))
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), claims.ATH)
}

func TestDPoPProofNeedsP256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, err = dpopProof(key, "POST", "http://localhost:8080/exchange", "", time.Now())
	assert.Error(t, err)
}

func TestJWTClaims(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	token := b64([]byte(`{"alg":"RS256"}`)) + "." + b64([]byte(`{"sub":"did:dimo:renter","grants":[{"subject":"did:dimo:car"}]}`)) + ".sig"
	out, err := jwtClaims(token)
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(out, &claims))
	assert.Equal(t, "did:dimo:renter", claims["sub"])

	_, err = jwtClaims("not.a-jwt")
	assert.Error(t, err)
}

// An org's local root is secp256k1, which cannot make ES256 proofs. exchange
// signs in as signin does, binding the identity token to the P-256 key kept
// beside the root, and proves that key to /exchange, so the access token comes
// back bound to it and dq takes proofs from it. An app's assertion names the
// same key.
func TestExchange_LocalSecp256k1Root(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root, err := newFileSignerK1()
	require.NoError(t, err)
	require.NoError(t, saveSigner(orgDID, root))
	pub, err := didkey.Decode(root.DIDKey())
	require.NoError(t, err)
	app, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, SaveKey("did:dimo:app", app.key))
	dauth := fakeDauth(t, pub)

	for _, client := range []string{"", "did:dimo:app"} {
		access, err := mintAccessToken(dauth, exchangeRequest{
			Caller: orgDID, Grant: "at://" + orgDID + "/network.dimo.delegation/g", Vehicle: "did:dimo:car",
			Abilities: []string{"command:lock"}, Client: client,
		})
		require.NoError(t, err, "client %q", client)
		stored, err := LoadDPoPKey(orgDID)
		require.NoError(t, err)
		assert.True(t, stored.Equal(access.key), "the access token is bound to the key signin keeps for the root")
		jwk, err := publicJWK(&stored.PublicKey)
		require.NoError(t, err)
		assert.Equal(t, jwkThumbprint(jwk), tokenJKT(t, access.Token))

		proof, err := dpopProof(access.key, "POST", "https://dq.test/query", access.Token, time.Now())
		require.NoError(t, err)
		jkt, err := dpop.NewVerifier().Verify(proof, "POST", "https://dq.test/query", access.Token)
		require.NoError(t, err)
		assert.Equal(t, tokenJKT(t, access.Token), jkt, "a request to dq proves the token's key")
	}
}

// A P-256 key is its own DPoP key, as before: no second key is made.
func TestExchange_P256KeyIsItsOwnDPoPKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	sg, err := newFileSignerNew()
	require.NoError(t, err)
	require.NoError(t, SaveKey(orgDID, sg.key))
	pub, err := didkey.Decode(sg.DIDKey())
	require.NoError(t, err)

	access, err := mintAccessToken(fakeDauth(t, pub), exchangeRequest{Caller: orgDID, Vehicle: "did:dimo:car", Abilities: []string{"telemetry:read"}})
	require.NoError(t, err)
	assert.True(t, sg.key.Equal(access.key))
	_, err = LoadDPoPKey(orgDID)
	assert.ErrorIs(t, err, os.ErrNotExist, "no DPoP key beside a P-256 root")
}
