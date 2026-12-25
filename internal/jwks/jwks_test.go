package jwks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var signingKey = func() *rsa.PublicKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &k.PublicKey
}()

func published(kid string) map[string]string {
	b64 := base64.RawURLEncoding.EncodeToString
	return map[string]string{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
		"n": b64(signingKey.N.Bytes()), "e": b64(big.NewInt(int64(signingKey.E)).Bytes()),
	}
}

func set(t *testing.T, keys ...map[string]string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"keys": keys})
	require.NoError(t, err)
	return raw
}

// issuer publishes the key kid, and answers after takes. None is published while it is
// down.
type issuer struct {
	t       *testing.T
	kid     atomic.Pointer[string]
	takes   time.Duration
	fetches atomic.Int32
	failed  atomic.Int32
}

func issuing(t *testing.T, kid string, takes time.Duration) *issuer {
	i := &issuer{t: t, takes: takes}
	i.kid.Store(&kid)
	return i
}

func (i *issuer) publish(kid string) { i.kid.Store(&kid) }

func (i *issuer) RoundTrip(r *http.Request) (*http.Response, error) {
	i.fetches.Add(1)
	select {
	case <-time.After(i.takes):
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	kid := *i.kid.Load()
	if kid == "" {
		return nil, errors.New("down")
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(set(i.t, published(kid)))))}, nil
}

func (i *issuer) remote() *Set {
	s := Remote("https://sign-in.example/keys", func(error) { i.failed.Add(1) })
	s.Fetch = Fetch(&http.Client{Transport: i}, "https://sign-in.example/keys", maxBytes)
	return s
}

func find(s *Set, kid string) error {
	_, err := s.Keyfunc(&jwt.Token{Method: jwt.SigningMethodRS256, Header: map[string]any{"alg": "RS256", "kid": kid}})
	return err
}

func TestRemote_IssuerStartsLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := issuing(t, "", 0)
		s := i.remote()
		require.Error(t, find(s, "a"))
		assert.EqualValues(t, 1, i.failed.Load())
		i.publish("a")
		require.Error(t, find(s, "a"), "it was asked just now")
		time.Sleep(30 * time.Second)
		require.NoError(t, find(s, "a"))
		assert.EqualValues(t, 2, i.fetches.Load())
	})
}

// However requests with unknown keys come, a new key is taken within half a minute.
func TestRemote_TakesANewKeyUnderAnyLoad(t *testing.T) {
	const takes = 300 * time.Millisecond
	for name, tc := range map[string]struct{ every, asleep time.Duration }{
		"none":                 {time.Hour, 0},
		"now and then":         {200 * time.Millisecond, 0},
		"many":                 {5 * time.Millisecond, 0},
		"around each fetch":    {5 * time.Millisecond, 29*time.Second + 900*time.Millisecond},
		"just after each one":  {5 * time.Millisecond, 30*time.Second + takes},
		"just before each one": {5 * time.Millisecond, 29 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				i := issuing(t, "a", takes)
				s := i.remote()
				require.NoError(t, find(s, "a"))
				ctx, stop := context.WithCancel(t.Context())
				go func() {
					for n := 1; ctx.Err() == nil; n++ {
						go func() { _ = find(s, "unknown") }()
						time.Sleep(tc.every)
						if n%40 == 0 {
							time.Sleep(tc.asleep)
						}
					}
				}()
				for _, kid := range []string{"b", "c", "d"} {
					time.Sleep(7*time.Minute + 11*time.Second)
					i.publish(kid)
					i.fetches.Store(0)
					start := time.Now()
					for find(s, kid) != nil {
						time.Sleep(10 * time.Millisecond)
					}
					assert.LessOrEqual(t, time.Since(start), 30*time.Second+2*takes)
					assert.LessOrEqual(t, i.fetches.Load(), int32(2))
				}
				stop()
				time.Sleep(time.Hour)
			})
		})
	}
}

func TestSet_WhoWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := issuing(t, "a", 2*time.Second)
		s := i.remote()
		wait := func(kid string) (time.Duration, error) {
			start := time.Now()
			err := find(s, kid)
			return time.Since(start), err
		}
		require.NoError(t, find(s, "a"))
		time.Sleep(time.Minute)
		i.publish("b")
		type answer struct {
			took time.Duration
			err  error
		}
		got := make(chan answer, 20)
		for range cap(got) {
			go func() { took, err := wait("b"); got <- answer{took, err} }()
		}
		synctest.Wait()
		took, err := wait("a")
		require.NoError(t, err)
		assert.Zero(t, took, "a known key waits for no fetch that an unknown one started")
		for range cap(got) {
			assert.Equal(t, answer{2 * time.Second, nil}, <-got)
		}
		assert.EqualValues(t, 2, i.fetches.Load(), "one for them all")
		took, err = wait("unknown")
		require.Error(t, err)
		assert.Zero(t, took, "nobody waits for a fetch that hasn't begun")

		// A request that ends doesn't end the fetch.
		time.Sleep(time.Minute)
		i.publish("c")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, ok := s.Key(ctx, "c")
		assert.False(t, ok)
		time.Sleep(time.Second)
		require.NoError(t, find(s, "c"))
	})
}

func TestSet_RS256Only(t *testing.T) {
	s := &Set{Keys: map[string]*rsa.PublicKey{"a": signingKey}}
	require.NoError(t, find(s, "a"))
	for _, m := range []jwt.SigningMethod{jwt.SigningMethodRS512, jwt.SigningMethodPS256, jwt.SigningMethodHS256, jwt.SigningMethodNone} {
		_, err := s.Keyfunc(&jwt.Token{Method: m, Header: map[string]any{"kid": "a"}})
		require.Error(t, err, m.Alg())
	}
}

func TestSet_FetchesAgainEveryHour(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := issuing(t, "a", 0)
		s := i.remote()
		require.NoError(t, find(s, "a"))
		i.publish("b")
		time.Sleep(time.Hour - time.Second)
		require.NoError(t, find(s, "a"))
		time.Sleep(time.Second)
		require.Error(t, find(s, "a"), "the issuer has removed it")
		require.NoError(t, find(s, "b"))

		// An issuer that hangs costs a request the time of one fetch, and no key.
		i.takes = time.Hour
		time.Sleep(time.Hour)
		start := time.Now()
		require.NoError(t, find(s, "b"))
		assert.Equal(t, 5*time.Second, time.Since(start))
		require.NoError(t, find(s, "b"))
		assert.Equal(t, 5*time.Second, time.Since(start), "and only one request")
		assert.EqualValues(t, 1, i.failed.Load())
	})
}

func TestParse(t *testing.T) {
	good := published("a")
	with := func(kv ...string) map[string]string {
		k := published("b")
		for i := 0; i < len(kv); i += 2 {
			k[kv[i]] = kv[i+1]
		}
		return k
	}
	for name, tc := range map[string]struct {
		keys []map[string]string
		want []string // none: an error
	}{
		"two":                      {[]map[string]string{good, with()}, []string{"a", "b"}},
		"a key of another type":    {[]map[string]string{good, with("kty", "EC")}, []string{"a"}},
		"a key for encryption":     {[]map[string]string{good, with("use", "enc")}, []string{"a"}},
		"a key without a use":      {[]map[string]string{with("use", "")}, []string{"b"}},
		"no key":                   {nil, nil},
		"only one of another type": {[]map[string]string{with("kty", "EC")}, nil},
		"a bad modulus":            {[]map[string]string{good, with("n", "!")}, nil},
		"a bad exponent":           {[]map[string]string{good, with("e", "AQ")}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			keys, err := Parse(set(t, tc.keys...))
			assert.Equal(t, tc.want == nil, err != nil, "%v", err)
			assert.Len(t, keys, len(tc.want))
			for _, kid := range tc.want {
				assert.True(t, signingKey.Equal(keys[kid]))
			}
		})
	}
	_, err := Parse([]byte("<html>"))
	require.Error(t, err)
}
