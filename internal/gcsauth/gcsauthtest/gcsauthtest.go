// Package gcsauthtest stands in for GCS's XML API in tests: an S3 server (s3test)
// behind a proxy that accepts only bearer tokens it has been told are valid,
// the way GCS accepts Workload Identity access tokens, and re-signs each
// request for that server. DuckDB's httpfs speaks the same XML API to both, so a
// gs:// lake that works through the proxy differs from real GCS only in the
// token's issuer.
package gcsauthtest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/internal/s3test"
	"golang.org/x/oauth2"
)

// Proxy is the bearer-token front for the S3 server.
type Proxy struct {
	// URL is the proxy's http:// endpoint, for the GCS secret's ENDPOINT.
	URL string

	endpoint string
	mu       sync.Mutex
	valid    map[string]bool
	seen     map[string]int // requests per method that passed
	denied   int
}

// StartProxy fronts the S3 server at endpoint. No token is valid until Allow.
func StartProxy(t *testing.T, endpoint string) *Proxy {
	t.Helper()
	p := &Proxy{endpoint: endpoint, valid: map[string]bool{}, seen: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(srv.Close)
	p.URL = srv.URL
	return p
}

// Allow makes tok valid.
func (p *Proxy) Allow(tok string) { p.mu.Lock(); p.valid[tok] = true; p.mu.Unlock() }

// Revoke makes tok invalid, as GCS does once a token expires.
func (p *Proxy) Revoke(tok string) { p.mu.Lock(); delete(p.valid, tok); p.mu.Unlock() }

// Denied counts requests refused for a missing or invalid bearer token.
func (p *Proxy) Denied() int { p.mu.Lock(); defer p.mu.Unlock(); return p.denied }

// Seen counts accepted requests by HTTP method.
func (p *Proxy) Seen(method string) int { p.mu.Lock(); defer p.mu.Unlock(); return p.seen[method] }

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	if !ok || !p.valid[tok] {
		p.denied++
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>AuthenticationRequired</Code><Message>Invalid Credentials</Message></Error>`)
		return
	}
	p.seen[r.Method]++
	p.mu.Unlock()

	s3test.Forward(w, r, p.endpoint)
}

// Tokens is an oauth2.TokenSource whose token the test rotates, standing in
// for the metadata server. Each token claims an hour of life.
type Tokens struct {
	mu  sync.Mutex
	tok string
}

// NewTokens starts with tok.
func NewTokens(tok string) *Tokens { return &Tokens{tok: tok} }

// Set makes tok the token handed out from now on.
func (s *Tokens) Set(tok string) { s.mu.Lock(); s.tok = tok; s.mu.Unlock() }

// Token implements oauth2.TokenSource. The expiry sits inside gcsauth's
// early-refresh window, so every call reaches here and rotation is seen at
// once.
func (s *Tokens) Token() (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &oauth2.Token{AccessToken: s.tok, TokenType: "Bearer", Expiry: time.Now().Add(time.Minute)}, nil
}
