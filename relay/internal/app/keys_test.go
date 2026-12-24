package app

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The sign-in service changes its key every day. Sessions under the new one must be
// taken soon, also when a token with a key that nobody knows came just before.
func TestJWKS_TakesANewKeySoon(t *testing.T) {
	was := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = was })
	synctest.Test(t, func(t *testing.T) {
		served, fetches := "", 0 // the key ID, none while the service is down
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
			fetches++
			if served == "" {
				return nil, errors.New("down")
			}
			set := jwkset.NewMemoryStorage()
			k, err := jwkset.NewJWKFromKey(key, jwkset.JWKOptions{Metadata: jwkset.JWKMetadataOptions{KID: served, ALG: jwkset.AlgRS256, USE: jwkset.UseSig}})
			if err != nil {
				return nil, err
			}
			if err := set.KeyWrite(r.Context(), k); err != nil {
				return nil, err
			}
			raw, err := set.JSONPublic(r.Context())
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(raw)))}, err
		})
		keys, err := jwks(t.Context(), "https://sign-in.example/keys", slog.New(slog.DiscardHandler))
		require.NoError(t, err)
		find := func(kid string) error {
			_, err := keys(&jwt.Token{Method: jwt.SigningMethodRS256, Header: map[string]any{"alg": "RS256", "kid": kid}})
			return err
		}

		require.Error(t, find("a"), "the service is down")
		served = "a"
		require.NoError(t, find("a"), "it is back")

		time.Sleep(time.Minute)
		require.Error(t, find("unknown"))
		served = "b"
		start := time.Now()
		require.NoError(t, find("b"))
		require.LessOrEqual(t, time.Since(start), 30*time.Second)

		// Unknown keys must not make many requests to the service.
		time.Sleep(time.Minute)
		fetches = 0
		for start = time.Now(); time.Since(start) < 5*time.Minute; {
			require.Error(t, find("unknown"))
		}
		require.LessOrEqual(t, fetches, 11)
	})
}
