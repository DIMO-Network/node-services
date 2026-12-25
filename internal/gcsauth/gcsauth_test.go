package gcsauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/internal/gcsauth/gcsauthtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

type staticTokens struct {
	mu  sync.Mutex
	tok string
}

func (s *staticTokens) set(tok string) { s.mu.Lock(); s.tok = tok; s.mu.Unlock() }
func (s *staticTokens) Token() (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &oauth2.Token{AccessToken: s.tok, Expiry: time.Now().Add(time.Minute)}, nil
}

type recordExec struct {
	mu    sync.Mutex
	stmts []string
	err   error
}

func (r *recordExec) ExecContext(_ context.Context, q string, _ ...any) (sql.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stmts = append(r.stmts, q)
	return nil, r.err
}

func (r *recordExec) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.stmts) }

func TestStatement(t *testing.T) {
	ts := &staticTokens{tok: "ya29.a'b"}
	s, err := New(context.Background(), Options{Name: "lake_gcs", TokenSource: ts})
	require.NoError(t, err)
	var got string
	require.NoError(t, s.ExecWith(func(stmt string) error { got = stmt; return nil }))
	assert.Equal(t, "CREATE OR REPLACE SECRET lake_gcs (TYPE gcs, BEARER_TOKEN 'ya29.a''b')", got)

	s, err = New(context.Background(), Options{Name: "x", TokenSource: ts, Endpoint: "http://127.0.0.1:9999"})
	require.NoError(t, err)
	require.NoError(t, s.ExecWith(func(stmt string) error { got = stmt; return nil }))
	assert.Equal(t, "CREATE OR REPLACE SECRET x (TYPE gcs, BEARER_TOKEN 'ya29.a''b', ENDPOINT '127.0.0.1:9999', URL_STYLE 'path', USE_SSL false)", got)
}

func TestApplyWritesOnlyNewTokens(t *testing.T) {
	ts := &staticTokens{tok: "t1"}
	s, err := New(context.Background(), Options{Name: "n", TokenSource: ts})
	require.NoError(t, err)
	db := &recordExec{}
	require.NoError(t, s.Apply(context.Background(), db))
	require.NoError(t, s.Apply(context.Background(), db))
	assert.Equal(t, 1, db.count(), "an unchanged token is not rewritten")
	ts.set("t2")
	require.NoError(t, s.Apply(context.Background(), db))
	assert.Equal(t, 2, db.count())
	assert.Contains(t, db.stmts[1], "'t2'")
}

// On GKE: asked from ten minutes before the token's end, the metadata server gives the
// same one until its last minutes. Nothing is written until it gives the next.
func TestApplyAsTheMetadataServerAnswers(t *testing.T) {
	ts := gcsauthtest.NewTokens("t1")
	s, err := New(context.Background(), Options{Name: "n", TokenSource: ts})
	require.NoError(t, err)
	db := &recordExec{}
	for range 3 {
		require.NoError(t, s.Apply(context.Background(), db))
	}
	assert.Equal(t, 1, db.count())
	ts.Set("t2")
	require.NoError(t, s.Apply(context.Background(), db))
	require.Equal(t, 2, db.count(), "the next look has it")
	assert.Contains(t, db.stmts[1], "'t2'")
}

func TestErrorsNeverCarryTheToken(t *testing.T) {
	ts := &staticTokens{tok: "secret-token-123"}
	s, err := New(context.Background(), Options{Name: "n", TokenSource: ts})
	require.NoError(t, err)
	db := &recordExec{err: errors.New("Parser Error near BEARER_TOKEN 'secret-token-123'")}
	err = s.Apply(context.Background(), db)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "secret-token-123")
	err = s.ExecWith(func(stmt string) error { return errors.New("bad: " + stmt) })
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "secret-token-123")
}

func TestRunPicksUpRotation(t *testing.T) {
	ts := &staticTokens{tok: "t1"}
	s, err := New(context.Background(), Options{Name: "n", TokenSource: ts})
	require.NoError(t, err)
	db := &recordExec{}
	require.NoError(t, s.Apply(context.Background(), db))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, db, 10*time.Millisecond, nil)
	ts.set("t2")
	require.Eventually(t, func() bool { return db.count() == 2 }, 2*time.Second, 10*time.Millisecond)
}

// TestADCFromMetadataServer is the Workload Identity path: with no key file
// anywhere, ADC asks the GKE metadata server for the bound service account's
// token, and that token lands in the secret.
func TestADCFromMetadataServer(t *testing.T) {
	var gotScopes string
	md := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "missing Metadata-Flavor", http.StatusForbidden)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/instance/service-accounts/default/token"):
			gotScopes = r.URL.Query().Get("scopes")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.workload-identity", "expires_in": 3599, "token_type": "Bearer",
			})
		case strings.HasSuffix(r.URL.Path, "/project/project-id"):
			_, _ = w.Write([]byte("test-project"))
		default:
			_, _ = w.Write([]byte(""))
		}
	}))
	defer md.Close()
	home := t.TempDir()
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(md.URL, "http://"))
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("CLOUDSDK_CONFIG", home)
	t.Setenv("HOME", home)

	s, err := New(context.Background(), Options{Name: "lake_gcs", Scope: ScopeReadOnly})
	require.NoError(t, err)
	var got string
	require.NoError(t, s.ExecWith(func(stmt string) error { got = stmt; return nil }))
	assert.Equal(t, "CREATE OR REPLACE SECRET lake_gcs (TYPE gcs, BEARER_TOKEN 'ya29.workload-identity')", got)
	assert.Contains(t, gotScopes, "devstorage.read_only")
}

func TestIsGCSPath(t *testing.T) {
	assert.True(t, IsGCSPath("gs://b/lake/"))
	assert.True(t, IsGCSPath("gcs://b/lake/"))
	assert.False(t, IsGCSPath("s3://b/lake/"))
	assert.False(t, IsGCSPath("/data/lake"))
}
