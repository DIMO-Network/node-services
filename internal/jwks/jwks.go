// Package jwks keeps an issuer's published signing keys, for services that check its
// tokens. Keys are RSA: every issuer here signs with RS256.
package jwks

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Remote's schedule, and how long one fetch of it may take. The time has to fit into
// what its users give a request: node-relay 50 seconds, din's documents 25.
const (
	remoteTTL      = time.Hour
	remoteInterval = 30 * time.Second
	remoteTimeout  = 5 * time.Second
	// maxBytes bounds a set.
	maxBytes = 1 << 20
)

// Remote is the key set at url: fetched for the first request, then every hour, and for a
// key it doesn't hold at most every 30 seconds. failed is told of each fetch that gave no
// set. The service starts without the issuer, and works once that answers.
func Remote(url string, failed func(error)) *Set {
	return &Set{
		Fetch: Fetch(&http.Client{}, url, maxBytes), Failed: failed,
		TTL: remoteTTL, Interval: remoteInterval, Timeout: remoteTimeout,
	}
}

// Set is one issuer's key set: fetched again when it is due, by one request at a time.
//
// It is due every TTL whatever the requests name, so a key the issuer has removed stops
// verifying within that time, and on a key ID it does not hold at most once every
// Interval, so a new key is picked up promptly. A fetch that fails keeps the keys there
// were, on purpose: an issuer that is away doesn't make its tokens bad. So a removed key
// verifies for as long as nothing can be fetched.
//
// Nobody waits for the next time it is due, only for a fetch that runs: requests with
// unknown keys can't put off when a new one is found.
//
// Its fields are set before the first use. After that Keys and AttemptedAt are the Set's.
type Set struct {
	// Fetch is how the set is fetched; nil means it never changes.
	Fetch func(ctx context.Context) ([]byte, error)
	// Parse reads a fetched set; nil means the function Parse.
	Parse func(data []byte) (map[string]*rsa.PublicKey, error)
	// Failed, when set, is told of each fetch that gave no set.
	Failed func(error)
	// Now is the clock the schedule runs on; nil means time.Now.
	Now func() time.Time
	// TTL and Interval are the schedule, and Timeout what one fetch may take.
	TTL, Interval, Timeout time.Duration
	// Keys are the keys it starts with, by ID, fetched at AttemptedAt. Without them the
	// first request fetches.
	Keys map[string]*rsa.PublicKey
	// AttemptedAt is when the key set was last fetched or tried: a failed fetch counts,
	// so an issuer's outage costs one fetch per interval, not one per request.
	AttemptedAt time.Time

	mu sync.Mutex // guards Keys, AttemptedAt and what follows
	// refreshing is closed when the fetch in flight ends; nil when none is.
	// refreshingAll says it was started because the whole set was due, so even
	// requests whose key is known wait for it.
	refreshing    chan struct{}
	refreshingAll bool
}

func (s *Set) clock() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Key returns the key kid names. When the set is due for a fetch, the request
// that notices starts one, single-flight, and the request waits for it if its
// kid is unknown or the whole set was due; a request whose kid is known waits
// for no fetch an unknown kid started. A failed fetch keeps the keys there
// were.
func (s *Set) Key(ctx context.Context, kid string) (*rsa.PublicKey, bool) {
	s.mu.Lock()
	k, ok := s.Keys[kid]
	if s.Fetch == nil {
		s.mu.Unlock()
		return k, ok
	}
	if s.refreshing == nil {
		now := s.clock()
		since := now.Sub(s.AttemptedAt)
		all := since >= s.TTL
		if all || (!ok && since >= s.Interval) {
			s.refreshing, s.refreshingAll, s.AttemptedAt = make(chan struct{}), all, now
			go s.refresh(s.refreshing)
		}
	}
	wait := s.refreshing
	if wait == nil || (ok && !s.refreshingAll) {
		s.mu.Unlock()
		return k, ok
	}
	s.mu.Unlock()
	select {
	case <-wait:
	case <-ctx.Done():
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok = s.Keys[kid]
	return k, ok
}

// refresh fetches the key set under its own deadline, detached from the
// request that started it, and replaces the keys only on success.
func (s *Set) refresh(done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
	defer cancel()
	body, err := s.Fetch(ctx)
	var keys map[string]*rsa.PublicKey
	if err == nil {
		parse := s.Parse
		if parse == nil {
			parse = Parse
		}
		keys, err = parse(body)
	}
	s.mu.Lock()
	if err == nil {
		s.Keys = keys
	}
	s.refreshing, s.refreshingAll = nil, false
	s.mu.Unlock()
	if err != nil && s.Failed != nil {
		s.Failed(err)
	}
	close(done)
}

// Keyfunc is Key for a jwt.Parser, and refuses what isn't RS256. It waits no longer than
// Timeout.
func (s *Set) Keyfunc(t *jwt.Token) (any, error) {
	if t.Method != jwt.SigningMethodRS256 {
		return nil, errors.New("token must be RS256")
	}
	kid, _ := t.Header["kid"].(string)
	if k, ok := s.Key(context.Background(), kid); ok {
		return k, nil
	}
	return nil, errors.New("unknown signing key")
}

// Fetch returns a fetch of url through client, of at most maxBytes.
func Fetch(client *http.Client, url string, maxBytes int64) func(ctx context.Context) ([]byte, error) {
	return func(ctx context.Context) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			// Not resp.Status, whose text is the server's to choose.
			return nil, fmt.Errorf("fetch JWKS: %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err == nil && int64(len(body)) > maxBytes {
			return nil, fmt.Errorf("fetch JWKS: more than %d bytes", maxBytes)
		}
		return body, err
	}
}

// Key is an RSA signing key as a JWKS gives it.
type Key struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// Decode returns the RSA signing keys a JWKS lists, unchecked.
func Decode(data []byte) ([]Key, error) {
	var set struct {
		Keys []Key `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("parse JWKS: %w", err)
	}
	return slices.DeleteFunc(set.Keys, func(k Key) bool {
		return k.Kty != "RSA" || (k.Use != "" && k.Use != "sig")
	}), nil
}

// Parse reads a set, which must hold at least one RSA signing key and no bad one.
func Parse(data []byte) (map[string]*rsa.PublicKey, error) {
	set, err := Decode(data)
	if err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set {
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, fmt.Errorf("JWKS key %q: n: %w", k.Kid, err)
		}
		e, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, fmt.Errorf("JWKS key %q: e: %w", k.Kid, err)
		}
		eInt := new(big.Int).SetBytes(e)
		if !eInt.IsInt64() || eInt.Int64() < 3 {
			return nil, fmt.Errorf("JWKS key %q: bad exponent", k.Kid)
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(eInt.Int64())}
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS holds no RSA signing keys")
	}
	return keys, nil
}
