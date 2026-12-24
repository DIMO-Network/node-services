package s3test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Role plays AWS for a pod that has a role and no keys: it hands out temporary
// credentials, and lets a request through to the S3 server only if it names ones
// that haven't run out. It doesn't check the signature itself.
type Role struct {
	// Endpoint is where S3 is, for whoever has the role.
	Endpoint string
	// Backend is the S3 server behind it, which takes the root credentials.
	Backend string

	creds    *httptest.Server
	mu       sync.Mutex
	lifetime time.Duration
	expiry   map[string]time.Time // by access key ID
	refused  int
	revoked  bool
}

// StartRole stands before the S3 server at endpoint. The credentials it hands out
// last for lifetime.
func StartRole(t *testing.T, endpoint string, lifetime time.Duration) *Role {
	t.Helper()
	r := &Role{Backend: endpoint, lifetime: lifetime, expiry: map[string]time.Time{}}
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if signed, valid := r.check(req); !valid {
			// What S3 answers to nobody, and to credentials that ran out.
			status, code := http.StatusForbidden, "AccessDenied"
			if signed {
				status, code = http.StatusBadRequest, "ExpiredToken"
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>refused</Message></Error>`, code)
			return
		}
		Forward(w, req, endpoint)
	}))
	t.Cleanup(s3.Close)
	r.creds = httptest.NewServer(http.HandlerFunc(r.serveCredentials))
	t.Cleanup(r.creds.Close)
	r.Endpoint = s3.URL
	return r
}

// PodIdentity is the environment of a pod that asks an agent on its node for the
// role's credentials (EKS Pod Identity).
func (r *Role) PodIdentity() map[string]string {
	return map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": r.creds.URL + "/credentials",
		"AWS_EC2_METADATA_DISABLED":          "true",
	}
}

// TokenFile is the environment of a pod that trades the token in a file for the
// role's credentials (IRSA). DuckDB can't be tested with it: its AWS client has no
// setting for another STS than AWS's own.
func (r *Role) TokenFile(t *testing.T) map[string]string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(file, []byte("a token"), 0o600))
	return map[string]string{
		"AWS_WEB_IDENTITY_TOKEN_FILE": file,
		"AWS_ROLE_ARN":                "arn:aws:iam::000000000000:role/test",
		"AWS_ENDPOINT_URL_STS":        r.creds.URL,
		"AWS_EC2_METADATA_DISABLED":   "true",
	}
}

// Issued counts the credentials handed out, Refused the requests with ones that
// had run out or were never handed out.
func (r *Role) Issued() int  { r.mu.Lock(); defer r.mu.Unlock(); return len(r.expiry) }
func (r *Role) Refused() int { r.mu.Lock(); defer r.mu.Unlock(); return r.refused }

// Revoke takes the role away, or gives it back: without it no credentials are
// handed out and none are good.
func (r *Role) Revoke(revoked bool) { r.mu.Lock(); r.revoked = revoked; r.mu.Unlock() }

func (r *Role) serveCredentials(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	if r.revoked {
		r.mu.Unlock()
		http.Error(w, "no such role", http.StatusForbidden)
		return
	}
	id := fmt.Sprintf("ASIATEST%d", len(r.expiry)+1)
	expiry := time.Now().Add(r.lifetime)
	r.expiry[id] = expiry
	r.mu.Unlock()
	if req.Method == http.MethodPost {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>session-%s</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`,
			id, id, expiry.UTC().Format(time.RFC3339Nano))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"AccessKeyId": id, "SecretAccessKey": "secret", "Token": "session-" + id, "Expiration": expiry.UTC().Format(time.RFC3339Nano)})
}

var credential = regexp.MustCompile(`Credential=([^/]+)/`)

func (r *Role) check(req *http.Request) (signed, valid bool) {
	q := req.URL.Query()
	id, _, _ := strings.Cut(q.Get("X-Amz-Credential"), "/")
	token := q.Get("X-Amz-Security-Token")
	if m := credential.FindStringSubmatch(req.Header.Get("Authorization")); m != nil {
		id, token = m[1], req.Header.Get("X-Amz-Security-Token")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.revoked && time.Now().Before(r.expiry[id]) && token == "session-"+id {
		return true, true
	}
	r.refused++
	return id != "", false
}
