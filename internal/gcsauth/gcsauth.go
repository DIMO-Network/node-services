// Package gcsauth gives DuckDB keyless access to Google Cloud Storage.
//
// DuckDB's httpfs reaches GCS through its S3-compatible XML API. With HMAC
// keys it signs requests like S3; with a GCS secret that carries BEARER_TOKEN
// it sends "Authorization: Bearer <token>" instead, for gs:// and gcs:// URLs
// only. httpfs never refreshes that token, so this package mints it from
// Application Default Credentials (Workload Identity on GKE: the metadata
// server hands out the bound service account's token) and replaces the
// secret before the token expires. No key material exists anywhere.
//
// A new token reaches the next transaction, not the one that runs: DuckDB looks secrets
// up as they were when the transaction began, so httpfs' own retry after a 401 finds the
// old token again. A statement that outlives its token fails, and only a new transaction
// can succeed. A token lives for an hour, but the metadata server hands out the same one
// until about four minutes before its end, so a transaction can begin with one that has
// three minutes left. So work that can take long must go in parts, each a transaction of
// its own, that are tried again when they fail.
package gcsauth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	// ScopeReadWrite lets the token read, create and delete objects. Bucket IAM
	// on the service account decides what it may actually do.
	ScopeReadWrite = "https://www.googleapis.com/auth/devstorage.read_write"
	// ScopeReadOnly is for callers that only read.
	ScopeReadOnly = "https://www.googleapis.com/auth/devstorage.read_only"

	// earlyExpiry makes a cached token count as expired this long before its real
	// expiry: from then on the source is asked at every look. When it has another one
	// is up to the source. The metadata server of GKE answers with the same token until
	// about four minutes before its end (x/oauth2 itself asks it 3m45s early, "the
	// shortest MDS cache is currently 4 minutes"), and Run looks once a minute, so
	// there DuckDB gets the replacement when the old token has three to four minutes
	// left, not ten. A source that makes a token whenever it is asked gives all ten.
	// Metadata-server tokens live about an hour.
	earlyExpiry = 10 * time.Minute
	// DefaultInterval is how often Run checks for a new token.
	DefaultInterval = time.Minute
)

// IsGCSPath reports whether p is a gs:// or gcs:// URL, the schemes httpfs
// routes to GCS (and the only ones a GCS bearer secret applies to).
func IsGCSPath(p string) bool {
	return strings.HasPrefix(p, "gs://") || strings.HasPrefix(p, "gcs://")
}

// Options configures a Secret.
type Options struct {
	// Name is the DuckDB secret name. Required.
	Name string
	// Scope is the OAuth scope requested from ADC; empty means ScopeReadWrite.
	Scope string
	// TokenSource overrides ADC (tests). Nil uses google.DefaultTokenSource.
	TokenSource oauth2.TokenSource
	// Endpoint points httpfs at a GCS-compatible endpoint other than
	// storage.googleapis.com (tests and emulators only): host[:port], or a URL
	// whose http:// scheme turns TLS off.
	Endpoint string
}

// Secret produces the DuckDB GCS secret statement from a fresh token.
type Secret struct {
	name     string
	endpoint string
	useSSL   bool
	ts       oauth2.TokenSource

	mu      sync.Mutex
	applied string // last token Run wrote into DuckDB
}

// New builds a Secret. Without opts.TokenSource it resolves ADC, which fails
// fast when the pod has no Google identity.
func New(ctx context.Context, opts Options) (*Secret, error) {
	if opts.Name == "" {
		return nil, errors.New("gcsauth: secret name is required")
	}
	ts := opts.TokenSource
	if ts == nil {
		scope := opts.Scope
		if scope == "" {
			scope = ScopeReadWrite
		}
		var err error
		ts, err = google.DefaultTokenSource(ctx, scope)
		if err != nil {
			return nil, fmt.Errorf("gcsauth: application default credentials: %w", err)
		}
	}
	s := &Secret{
		name:   opts.Name,
		useSSL: true,
		ts:     oauth2.ReuseTokenSourceWithExpiry(nil, ts, earlyExpiry),
	}
	if opts.Endpoint != "" {
		s.endpoint = opts.Endpoint
		if u, err := url.Parse(opts.Endpoint); err == nil && u.Host != "" {
			s.endpoint = u.Host
			s.useSSL = u.Scheme != "http"
		}
	}
	return s, nil
}

// token returns the current access token, asking the source when the cached
// one is inside its early-expiry window.
func (s *Secret) token() (string, error) {
	tok, err := s.ts.Token()
	if err != nil {
		return "", fmt.Errorf("gcsauth: fetching access token: %w", err)
	}
	if tok.AccessToken == "" {
		return "", errors.New("gcsauth: empty access token")
	}
	return tok.AccessToken, nil
}

// ExecWith builds CREATE OR REPLACE SECRET for the current token and runs it
// through exec (a connection init hook, say). The token is scrubbed from any
// error exec returns, since DuckDB may echo the statement.
func (s *Secret) ExecWith(exec func(stmt string) error) error {
	tok, err := s.token()
	if err != nil {
		return err
	}
	if err := exec(s.statement(tok)); err != nil {
		return redact(s.name, tok, err)
	}
	return nil
}

func redact(name, tok string, err error) error {
	return fmt.Errorf("gcsauth: replacing secret %s: %s", name, strings.ReplaceAll(err.Error(), tok, "…"))
}

func (s *Secret) statement(tok string) string {
	parts := []string{"TYPE gcs", "BEARER_TOKEN " + quote(tok)}
	if s.endpoint != "" {
		parts = append(parts, "ENDPOINT "+quote(s.endpoint), "URL_STYLE 'path'", fmt.Sprintf("USE_SSL %t", s.useSSL))
	}
	return "CREATE OR REPLACE SECRET " + s.name + " (" + strings.Join(parts, ", ") + ")"
}

// Execer is the subset of *sql.DB, *sql.Conn and *sql.Tx Apply needs.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Apply writes the current token into DuckDB when it differs from the last
// one written. Temporary secrets belong to the database instance, so one
// write on any pooled connection reaches every connection.
func (s *Secret) Apply(ctx context.Context, db Execer) error {
	tok, err := s.token()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok == s.applied {
		return nil
	}
	if _, err := db.ExecContext(ctx, s.statement(tok)); err != nil {
		// DuckDB may echo the statement; never let the token reach the caller.
		return redact(s.name, tok, err)
	}
	s.applied = tok
	return nil
}

// Run calls Apply every interval (DefaultInterval when zero) until ctx ends.
// onErr, when set, sees each failure; the loop keeps going, because the next
// attempt may succeed before the current token runs out.
func (s *Secret) Run(ctx context.Context, db Execer, interval time.Duration, onErr func(error)) {
	if interval <= 0 {
		interval = DefaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Apply(ctx, db); err != nil && onErr != nil && ctx.Err() == nil {
				onErr(err)
			}
		}
	}
}

func quote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "''") + "'"
}
