package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const exchange = "https://dauth.example/exchange"

// dauthKeys stands in for the network: dauth's key set under kid, or no answer.
type dauthKeys struct{ kid string }

func (d *dauthKeys) RoundTrip(r *http.Request) (*http.Response, error) {
	if d.kid == "" || r.URL.String() != exchange+"/keys" {
		return nil, errors.New("no answer")
	}
	pub := signingKey().PublicKey
	body, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": d.kid, "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, err
}

// surfaces are the two ways in. Each says whether it took the token.
func surfaces(t *testing.T) map[string]func(raw string) bool {
	t.Helper()
	log := zerolog.Nop()
	mw, err := NewJWTMiddleware(exchange, exchange+"/keys", "dq", &log)
	require.NoError(t, err)
	icpt, err := NewGRPCFetchAuthInterceptor(exchange, exchange+"/keys", "dq", true, nil, &log)
	require.NoError(t, err)
	return map[string]func(string) bool{
		"http": func(raw string) bool {
			var seen *DQClaim
			h := mw.CheckJWT(AddClaimHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen, _ = DQClaimFromContext(r.Context()) })))
			r := httptest.NewRequest(http.MethodPost, "/query", nil)
			r.Header.Set("Authorization", "DPoP "+raw)
			h.ServeHTTP(httptest.NewRecorder(), r)
			return seen != nil && seen.Subject == "did:dimo:developer"
		},
		"grpc": func(raw string) bool {
			seen, err := call(icpt, raw)
			return err == nil && seen.Subject == "did:dimo:developer"
		},
	}
}

func signed(t *testing.T, kid string, method jwt.SigningMethod, change func(*tokenclaims.Token)) string {
	t.Helper()
	now := time.Now()
	claims := &tokenclaims.Token{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: exchange, Subject: "did:dimo:developer", Audience: jwt.ClaimStrings{"dq"},
			IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(15 * time.Minute)),
		},
		Confirmation: &tokenclaims.Confirmation{JKT: "key"},
		Grants:       []tokenclaims.Grant{{Subject: "did:dimo:car", Abilities: []string{tokenclaims.AbilityRawRead}, Windows: tokenclaims.Windows{{Start: new(now.Add(-time.Hour)), End: &now}}}},
	}
	if change != nil {
		change(claims)
	}
	tok := jwt.NewWithClaims(method, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	raw, err := tok.SignedString(signingKey())
	require.NoError(t, err)
	return raw
}

func withDauth(t *testing.T, run func(t *testing.T, d *dauthKeys)) {
	t.Helper()
	was := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = was })
	synctest.Test(t, func(t *testing.T) {
		d := &dauthKeys{kid: "a"}
		http.DefaultTransport = d
		run(t, d)
	})
}

// dauth may be away for as long as tokens live, and longer.
func TestTokens_WhileDauthIsAway(t *testing.T) {
	withDauth(t, func(t *testing.T, d *dauthKeys) {
		for name, takes := range surfaces(t) {
			d.kid = ""
			assert.False(t, takes(signed(t, "a", jwt.SigningMethodRS256, nil)), "%s: dauth hasn't answered yet", name)
			d.kid = "a"
			time.Sleep(30 * time.Second)
			raw := signed(t, "a", jwt.SigningMethodRS256, nil)
			require.True(t, takes(raw), name)

			d.kid = ""
			for minute := 1; minute < 15; minute++ {
				time.Sleep(time.Minute)
				require.True(t, takes(raw), "%s: away for %d minutes", name, minute)
			}
			time.Sleep(2 * time.Minute)
			assert.False(t, takes(raw), "%s: it has expired", name)
			assert.True(t, takes(signed(t, "a", jwt.SigningMethodRS256, nil)), name)

			// It is back, with another key.
			d.kid = "b"
			time.Sleep(30 * time.Second)
			assert.True(t, takes(signed(t, "b", jwt.SigningMethodRS256, nil)), name)
			assert.False(t, takes(signed(t, "a", jwt.SigningMethodRS256, nil)), "%s: dauth has removed this one", name)

			// One that is removed is refused soon, though nobody names an unknown key.
			raw = signed(t, "b", jwt.SigningMethodRS256, nil)
			d.kid = "c"
			time.Sleep(5 * time.Minute)
			assert.False(t, takes(raw), name)
		}
	})
}

func TestTokens_Refused(t *testing.T) {
	type claims = tokenclaims.Token
	withDauth(t, func(t *testing.T, _ *dauthKeys) {
		for name, takes := range surfaces(t) {
			good := signed(t, "a", jwt.SigningMethodRS256, nil)
			require.True(t, takes(good), name)
			require.True(t, takes(signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.Audience = append(c.Audience, "din") })), name)
			for what, raw := range map[string]string{
				"another algorithm": signed(t, "a", jwt.SigningMethodRS512, nil),
				"PSS":               signed(t, "a", jwt.SigningMethodPS256, nil),
				"an unknown key":    signed(t, "x", jwt.SigningMethodRS256, nil),
				"no key ID":         signed(t, "", jwt.SigningMethodRS256, nil),
				"changed":           good[:len(good)-8] + "AAAAAAAA",
				"no token":          "x",
				"the issuer":        signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.Issuer = "https://dauth.example/signin" }),
				"the audience":      signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.Audience = jwt.ClaimStrings{"din"} }),
				"expired":           signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Second)) }),
				"no expiry":         signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.ExpiresAt = nil }),
				"not yet valid":     signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(time.Minute)) }),
				"from the future":   signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.IssuedAt = jwt.NewNumericDate(time.Now().Add(time.Minute)) }),
				"no subject":        signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.Subject = "" }),
				"no key binding":    signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.Confirmation = nil }),
				"no grants":         signed(t, "a", jwt.SigningMethodRS256, func(c *claims) { c.Grants = nil }),
			} {
				assert.False(t, takes(raw), "%s: %s", name, what)
			}
		}
	})
}
