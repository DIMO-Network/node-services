package s3test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Role plays AWS for a pod that has a role and no keys: it hands out temporary
// credentials, and lets a request through to the S3 server only if it names ones
// that haven't run out, for its region. It doesn't check the signature itself.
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
	withheld bool
	kmsKeys  map[string]int
}

// StartRole stands before the S3 server at endpoint. The credentials it hands out
// last for lifetime.
func StartRole(t *testing.T, endpoint string, lifetime time.Duration) *Role {
	t.Helper()
	r := &Role{Backend: endpoint, lifetime: lifetime, expiry: map[string]time.Time{}, kmsKeys: map[string]int{}}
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
		// S3 encrypts what is created, and refuses the header on what only reads.
		q, key := req.URL.Query(), req.Header.Get("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id")
		switch {
		case req.Method == http.MethodPut && !q.Has("partNumber"), req.Method == http.MethodPost && q.Has("uploads"):
			r.mu.Lock()
			r.kmsKeys[key]++
			r.mu.Unlock()
		case key != "" && (req.Method == http.MethodGet || req.Method == http.MethodHead):
			http.Error(w, "a KMS key on a read", http.StatusBadRequest)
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
	env := noKeys()
	env["AWS_CONTAINER_CREDENTIALS_FULL_URI"] = r.creds.URL + "/credentials"
	return env
}

// TokenFile is the environment of a pod that trades the token in a file for the
// role's credentials (IRSA). DuckDB's AWS client takes no notice of the last one and
// goes to AWS's own STS: the relay's e2e test lets that name lead to STS.
func (r *Role) TokenFile(t *testing.T) map[string]string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(file, []byte("a token"), 0o600))
	env := noKeys()
	env["AWS_WEB_IDENTITY_TOKEN_FILE"] = file
	env["AWS_ROLE_ARN"] = "arn:aws:iam::000000000000:role/test"
	env["AWS_ENDPOINT_URL_STS"] = r.creds.URL
	return env
}

// STS serves AWS's Security Token Service.
func (r *Role) STS() http.Handler { return http.HandlerFunc(r.serveCredentials) }

// Issued counts the credentials handed out, Refused the requests with ones that
// had run out or were never handed out.
func (r *Role) Issued() int  { r.mu.Lock(); defer r.mu.Unlock(); return len(r.expiry) }
func (r *Role) Refused() int { r.mu.Lock(); defer r.mu.Unlock(); return r.refused }

// KMSKeys counts the objects that were created, by the KMS key that their request
// named. This server encrypts nothing.
func (r *Role) KMSKeys() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.kmsKeys)
}

// Withhold makes the credentials service fail, or work again. Those that it handed
// out stay good.
func (r *Role) Withhold(withheld bool) { r.mu.Lock(); r.withheld = withheld; r.mu.Unlock() }

// Revoke takes the role away, or gives it back: without it no credentials are
// handed out and none are good.
func (r *Role) Revoke(revoked bool) { r.mu.Lock(); r.revoked = revoked; r.mu.Unlock() }

func (r *Role) serveCredentials(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	if r.revoked || r.withheld {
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

var credential = regexp.MustCompile(`Credential=([^/]+)/[^/]+/([^/]+)/`)

func (r *Role) check(req *http.Request) (signed, valid bool) {
	q := req.URL.Query()
	auth, token := "Credential="+q.Get("X-Amz-Credential"), q.Get("X-Amz-Security-Token")
	if a := req.Header.Get("Authorization"); a != "" {
		auth, token = a, req.Header.Get("X-Amz-Security-Token")
	}
	var id, region string
	if m := credential.FindStringSubmatch(auth); m != nil {
		id, region = m[1], m[2]
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.revoked && time.Now().Before(r.expiry[id]) && token == "session-"+id && region == Region {
		return true, true
	}
	r.refused++
	return id != "", false
}
