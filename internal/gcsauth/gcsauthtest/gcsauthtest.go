// Package gcsauthtest stands in for GCS's XML API in tests: an S3 server (s3test)
// behind a proxy that accepts only bearer tokens it has been told are valid,
// the way GCS accepts Workload Identity access tokens, and re-signs each
// request for that server. DuckDB's httpfs sends both the same requests, so a gs://
// lake that works through the proxy has shown that it gets by on a bearer token alone.
//
// It has not shown what GCS answers. Behind the proxy is an S3 server, and Google's
// XML API differs from S3 where a lake can meet it:
//   - Deleting one object that isn't there is a 404 (NoSuchKey) on GCS, and a success
//     here. What GCS says of such an object in a delete of many is in none of its pages.
//   - GCS has no deletion on a condition (ETag, Last-Modified, size), and no delete
//     markers.
//   - GCS keeps a deleted object for seven days by default (soft delete). Here it is
//     gone at once.
//
// A change that starts to use one of these on a gs:// lake is not tested by what
// passes here.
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

// Lead is how long before a token's end Google's metadata server starts to hand out the
// next one. Until then it answers with the same token, however often it is asked.
const Lead = 4 * time.Minute

// Tokens is an oauth2.TokenSource that stands in for the metadata server in the last
// minutes of a token's hour, which is all of the hour in which anything happens: every
// token it hands out has Lead left when the test makes it, and it hands out that one,
// with that end, until the test makes the next (Set). So gcsauth asks at every look, as
// it does from ten minutes before a token's end, and gets a new token no sooner than the
// real server gives one. What no test here can show is the hour's length: the old token
// has at most Lead left when the new one comes, less the time until gcsauth looks.
type Tokens struct {
	mu  sync.Mutex
	tok string
	end time.Time
}

// NewTokens starts with tok.
func NewTokens(tok string) *Tokens { return &Tokens{tok: tok, end: time.Now().Add(Lead)} }

// Set makes tok the token handed out from now on.
func (s *Tokens) Set(tok string) {
	s.mu.Lock()
	s.tok, s.end = tok, time.Now().Add(Lead)
	s.mu.Unlock()
}

// Token implements oauth2.TokenSource.
func (s *Tokens) Token() (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &oauth2.Token{AccessToken: s.tok, TokenType: "Bearer", Expiry: s.end}, nil
}
