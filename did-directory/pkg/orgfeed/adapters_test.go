package orgfeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// auditLog serves an org's operations as the registry's /:did/log/audit does.
type auditLog struct {
	mu    sync.Mutex
	keys  []string
	calls int
}

func (a *auditLog) AuditLog(_ context.Context, _ string) ([]json.RawMessage, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	var out []json.RawMessage
	for i, k := range a.keys {
		op := did.Operation{Type: did.OpTypeCreate, VerificationMethods: map[string]string{"signing": "did:key:zRoot", "dimo_org": k}}
		raw, _ := json.Marshal(map[string]any{"operation": op, "createdAt": time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC)})
		out = append(out, raw)
	}
	return out, nil
}

// The directory is asked once per TTL, and a refresh is honoured at most once
// per MinRefresh per org: a stream of junk under an org's subject must not
// turn into a stream of requests to the registry.
func TestDirectoryKeys(t *testing.T) {
	ctx := context.Background()
	_, k1 := newKey(t)
	_, k2 := newKey(t)
	dir := &auditLog{keys: []string{k1}}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	keys := &DirectoryKeys{Dir: dir, TTL: time.Minute, MinRefresh: 10 * time.Second, now: func() time.Time { return now }}

	s, err := keys.Keys(ctx, org, false)
	require.NoError(t, err)
	assert.Equal(t, k1, s[0].Key)
	_, _ = keys.Keys(ctx, org, false)
	assert.Equal(t, 1, dir.calls, "cached")

	dir.keys = []string{k1, k2}
	s, _ = keys.Keys(ctx, org, true)
	assert.Len(t, s, 1, "a refresh within MinRefresh of the last fetch is not honoured")
	assert.Equal(t, 1, dir.calls)

	now = now.Add(11 * time.Second)
	s, _ = keys.Keys(ctx, org, true)
	assert.Len(t, s, 2)
	assert.Equal(t, 2, dir.calls)

	now = now.Add(2 * time.Minute)
	_, _ = keys.Keys(ctx, org, false)
	assert.Equal(t, 3, dir.calls, "past the TTL")
}

type docs map[string]*did.DIDDocument

func (d docs) Resolve(_ context.Context, didStr string) (*did.DIDDocument, error) {
	doc, ok := d[didStr]
	if !ok {
		return nil, errors.New("not found")
	}
	return doc, nil
}

// HostSource reads the commit log from the host the org's DID names, as a
// DPoP-bound caller, which is how a self-hosted host is reached too.
func TestHostSource(t *testing.T) {
	ctx := context.Background()
	c, _, _, _, _ := setup(t)
	c.add("a")
	c.add("b")
	c.add("c")
	key, err := dpop.GenerateKey()
	require.NoError(t, err)

	var gotAuth, gotProof, gotAfter string
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/orgs/"+org+"/commits" {
			http.NotFound(w, r)
			return
		}
		gotAuth, gotProof, gotAfter = r.Header.Get("Authorization"), r.Header.Get(dpop.HeaderName), r.URL.Query().Get("after")
		var out []repo.Committed
		for _, cm := range c.all {
			if r.URL.Query().Get("after") == "1" && cm.Seq <= 1 {
				continue
			}
			out = append(out, cm)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"commits": out})
	}))
	defer host.Close()

	src := &HostSource{
		Documents:    docs{org: {ID: org, Service: []did.ServiceEntry{{ID: "#dimo_org_host", ServiceEndpoint: host.URL}}}},
		Token:        func(context.Context) (string, error) { return "tok", nil },
		Key:          key,
		AllowPrivate: true, // httptest listens on loopback over http
	}
	page, err := src.Commits(ctx, org, 1)
	require.NoError(t, err)
	require.Len(t, page, 2)
	assert.Equal(t, int64(2), page[0].Seq)
	assert.Equal(t, "1", gotAfter)
	assert.Equal(t, dpop.TokenType+" tok", gotAuth)
	assert.NotEmpty(t, gotProof)

	// An org whose DID names no host cannot be filled.
	src.Documents = docs{org: {ID: org}}
	_, err = src.Commits(ctx, org, 0)
	assert.ErrorContains(t, err, "names no #dimo_org_host")

	// A refusal is an error, with the status.
	src.Documents = docs{org: {ID: org, Service: []did.ServiceEntry{{ID: org + "#dimo_org_host", ServiceEndpoint: host.URL + "/nope"}}}}
	_, err = src.Commits(ctx, org, 0)
	assert.ErrorContains(t, err, "404")
}

// Whoever controls an org DID chooses its #dimo_org_host, and a follower on
// DIMO's hub calls it. Without AllowPrivate it calls only https endpoints on
// public addresses, checked at dial time so DNS cannot rebind past it, and
// follows no redirect.
func TestHostSourceRefusesPrivateEndpoints(t *testing.T) {
	ctx := context.Background()
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	src := func(endpoint string) *HostSource {
		return &HostSource{
			Documents: docs{org: {ID: org, Service: []did.ServiceEntry{{ID: "#dimo_org_host", ServiceEndpoint: endpoint}}}},
			Token:     func(context.Context) (string, error) { return "tok", nil },
			Key:       key,
		}
	}
	_, err = src("http://org-host.example").Commits(ctx, org, 0)
	assert.ErrorContains(t, err, "https")
	_, err = src("https://user:pw@org-host.example").Commits(ctx, org, 0)
	assert.Error(t, err)

	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("a private address was dialled")
	}))
	defer tls.Close()
	_, err = src(tls.URL).Commits(ctx, org, 0)
	assert.ErrorContains(t, err, "not a public address")
	for _, ep := range []string{"https://169.254.169.254", "https://10.0.0.1", "https://[::1]:8443", "https://100.64.0.1", "https://[::ffff:127.0.0.1]"} {
		_, err = src(ep).Commits(ctx, org, 0)
		assert.ErrorContains(t, err, "not a public address", ep)
	}

	// A redirect is an answer, not a new place to go.
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			t.Error("the redirect was followed")
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer redirect.Close()
	s := src(redirect.URL)
	s.AllowPrivate = true
	_, err = s.Commits(ctx, org, 0)
	assert.ErrorContains(t, err, "302")

	// What a host answers on a refusal goes into our logs only as a short,
	// printable snippet.
	loud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(strings.Repeat("x", 300) + "SECRET\x1b[31m"))
	}))
	defer loud.Close()
	s = src(loud.URL)
	s.AllowPrivate = true
	_, err = s.Commits(ctx, org, 0)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "SECRET")
	assert.NotContains(t, err.Error(), "\x1b")
}

// An org the directory has no key for is remembered for MinRefresh, so junk
// published under made-up orgs costs the registry one request per org, not
// one per message.
func TestDirectoryKeysRemembersFailures(t *testing.T) {
	ctx := context.Background()
	dir := &auditLog{}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	keys := &DirectoryKeys{Dir: dir, MinRefresh: 10 * time.Second, now: func() time.Time { return now }}
	for range 5 {
		_, err := keys.Keys(ctx, org, true)
		assert.ErrorContains(t, err, "publishes no #dimo_org key")
	}
	assert.Equal(t, 1, dir.calls)
	now = now.Add(11 * time.Second)
	_, _ = keys.Keys(ctx, org, false)
	assert.Equal(t, 2, dir.calls)
}

// Entries past their lifetime are dropped as new ones come in, so junk under
// made-up orgs does not grow the cache without bound.
func TestDirectoryKeysForgetsExpired(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	keys := &DirectoryKeys{Dir: &auditLog{}, MinRefresh: 10 * time.Second, now: func() time.Time { return now }}
	for i := range 2000 {
		_, _ = keys.Keys(ctx, fmt.Sprintf("did:dimo:junk%d", i), false)
	}
	now = now.Add(11 * time.Second)
	for i := range 2000 {
		_, _ = keys.Keys(ctx, fmt.Sprintf("did:dimo:more%d", i), false)
	}
	keys.mu.Lock()
	defer keys.mu.Unlock()
	assert.Less(t, len(keys.cache), 2100)
}
