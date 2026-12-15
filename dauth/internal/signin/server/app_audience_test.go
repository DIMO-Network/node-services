package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/DIMO-Network/node-services/dauth/internal/signin/token"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testApp = "did:dimo:app1"

// appProfile is the services a published app DID carries: its name and a
// redirect URI.
var appProfile = []Service{
	{ID: "#dimo_app", Type: "DimoApp", Endpoint: "Fleet Example"},
	{ID: "#dimo_redirect_1", Type: "DimoRedirectUri", Endpoint: "https://fleet.example/cb"},
}

// publish puts did in the directory with the given services.
func (e *testEnv) publish(did string, services ...Service) {
	if _, ok := e.directory.docs[did]; !ok {
		e.directory.docs[did] = []VerificationMethod{}
	}
	if e.directory.services == nil {
		e.directory.services = map[string][]Service{}
	}
	e.directory.services[did] = services
}

// appChallenge asks for a challenge for testDID with the given audience and
// scope, bound to the holder key.
func (e *testEnv) appChallenge(t *testing.T, audience []string, scope string) (int, map[string]any) {
	t.Helper()
	return e.post(t, "/challenge", map[string]any{"did": testDID, "audience": audience, "scope": scope, "jkt": e.holder.Thumbprint()})
}

// An app DID whose document carries a valid app profile is an audience: the challenge
// names it, and the store keeps it as the token's aud.
func TestAppAudienceAccepted(t *testing.T) {
	for name, services := range map[string][]Service{
		"relative service id": appProfile,
		"absolute service id": {{ID: testApp + "#dimo_app", Type: "DimoApp", Endpoint: "Fleet Example"}},
		"name only":           {{ID: "#dimo_app", Type: "DimoApp", Endpoint: "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.publish(testApp, services...)

			status, body := e.appChallenge(t, []string{testApp}, "read")
			require.Equal(t, http.StatusOK, status, body)
			assert.Contains(t, body["challenge"], "\nFor: "+testApp+"\nScope: read\nKey: "+e.holder.Thumbprint()+"\n")
			stored, err := e.handlers.Store.Peek(context.Background(), body["nonce"].(string))
			require.NoError(t, err)
			assert.Equal(t, []string{testApp}, stored.Audience)
			assert.Equal(t, []string{"read"}, stored.Scopes)
			assert.EqualValues(t, 1, e.directory.serviceResolves.Load(), "one resolve per challenge")
		})
	}
}

// Every way an app audience is refused at /challenge, and whether the
// directory was asked.
func TestAppAudienceRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		setup    func(e *testEnv)
		audience []string
		scope    string
		status   int
		code     string
		// resolves is how many directory resolves the refusal may cost.
		resolves int32
		// jkt replaces the holder's thumbprint when set.
		jkt string
	}{
		{
			name:     "no #dimo_app",
			setup:    func(e *testEnv) { e.publish(testApp, appProfile[1]) },
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name:     "no services at all",
			setup:    func(e *testEnv) { e.publish(testApp) },
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name: "#dimo_app of another type",
			setup: func(e *testEnv) {
				e.publish(testApp, Service{ID: "#dimo_app", Type: "LinkedDomains", Endpoint: "Fleet Example"})
			},
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name: "the DID glued to dimo_app without '#'",
			setup: func(e *testEnv) {
				e.publish(testApp, Service{ID: testApp + "dimo_app", Type: "DimoApp", Endpoint: "Fleet Example"})
			},
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name:     "DimoApp under another id",
			setup:    func(e *testEnv) { e.publish(testApp, Service{ID: "#app", Type: "DimoApp", Endpoint: "Fleet Example"}) },
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name: "#dimo_app of another DID",
			setup: func(e *testEnv) {
				e.publish(testApp, Service{ID: "did:dimo:other#dimo_app", Type: "DimoApp", Endpoint: "Fleet Example"})
			},
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name:     "empty endpoint",
			setup:    func(e *testEnv) { e.publish(testApp, Service{ID: "#dimo_app", Type: "DimoApp"}) },
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name: "a profile on a controlled (car) DID",
			setup: func(e *testEnv) {
				e.publish(testApp, appProfile...)
				e.directory.controlled = map[string]bool{testApp: true}
			},
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name:     "a whitespace-only name",
			setup:    func(e *testEnv) { e.publish(testApp, Service{ID: "#dimo_app", Type: "DimoApp", Endpoint: "   "}) },
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name: "a redirect with no valid name",
			setup: func(e *testEnv) {
				e.publish(testApp, Service{ID: "#dimo_app", Type: "DimoApp", Endpoint: " padded "}, appProfile[1])
			},
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name: "a document whose id is another DID",
			setup: func(e *testEnv) {
				e.publish(testApp, appProfile...)
				e.directory.docIDs = map[string]string{testApp: "did:dimo:other"}
			},
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name:     "unknown DID",
			audience: []string{"did:dimo:nobody"}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name: "DID the directory will not serve",
			setup: func(e *testEnv) {
				e.directory.err = fmt.Errorf("%w: deactivated", ErrDIDUnusable)
			},
			audience: []string{testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request", resolves: 1,
		},
		{
			name: "directory error",
			setup: func(e *testEnv) {
				e.publish(testApp, appProfile...)
				e.directory.err = fmt.Errorf("%w: connection refused", ErrDirectory)
			},
			audience: []string{testApp}, scope: "read",
			status: http.StatusServiceUnavailable, code: "server_error", resolves: 1,
		},
		{
			name:     "an app and a second audience",
			setup:    func(e *testEnv) { e.publish(testApp, appProfile...) },
			audience: []string{testApp, "org-host"}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request",
		},
		{
			name:     "a second audience and an app",
			setup:    func(e *testEnv) { e.publish(testApp, appProfile...) },
			audience: []string{"org-host", testApp}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request",
		},
		{
			name: "two apps",
			setup: func(e *testEnv) {
				e.publish(testApp, appProfile...)
				e.publish("did:dimo:app2", appProfile...)
			},
			audience: []string{testApp, "did:dimo:app2"}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request",
		},
		{
			name:     "scope write",
			setup:    func(e *testEnv) { e.publish(testApp, appProfile...) },
			audience: []string{testApp}, scope: "write",
			status: http.StatusBadRequest, code: "invalid_scope",
		},
		{
			name:     "scope read write",
			setup:    func(e *testEnv) { e.publish(testApp, appProfile...) },
			audience: []string{testApp}, scope: "read write",
			status: http.StatusBadRequest, code: "invalid_scope",
		},
		{
			name:     "scope read approve",
			setup:    func(e *testEnv) { e.publish(testApp, appProfile...) },
			audience: []string{testApp}, scope: "read approve",
			status: http.StatusBadRequest, code: "invalid_scope",
		},
		{
			name:     "scope approve",
			setup:    func(e *testEnv) { e.publish(testApp, appProfile...) },
			audience: []string{testApp}, scope: "approve",
			status: http.StatusBadRequest, code: "invalid_scope",
		},
		{
			name:     "a DID of another method",
			audience: []string{"did:web:fleet.example"}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request",
		},
		{
			name:     "a did:dimo DID with a path",
			audience: []string{"did:dimo:a/../x"}, scope: "read",
			status: http.StatusBadRequest, code: "invalid_request",
		},
		{
			name:     "an app with a bad jkt",
			setup:    func(e *testEnv) { e.publish(testApp, appProfile...) },
			audience: []string{testApp}, scope: "read", jkt: "abc",
			status: http.StatusBadRequest, code: "invalid_request",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			if tc.setup != nil {
				tc.setup(e)
			}
			req := map[string]any{"did": testDID, "audience": tc.audience, "scope": tc.scope, "jkt": e.holder.Thumbprint()}
			if tc.jkt != "" {
				req["jkt"] = tc.jkt
			}
			resp := postFull(t, e.ts.URL+"/challenge", req)
			assert.Equal(t, tc.status, resp.status, resp.body)
			assert.Equal(t, tc.code, resp.body["error"], resp.body)
			assert.NotEmpty(t, resp.body["error_description"])
			if tc.status == http.StatusServiceUnavailable {
				assert.Equal(t, "1", resp.header.Get("Retry-After"))
			}
			assert.Equal(t, tc.resolves, e.directory.serviceResolves.Load(), "directory resolves")
		})
	}
}

// The static allow-list works as before: its entries are never resolved and
// are not held to the app rules, even when one is a did:dimo DID.
func TestStaticAudiencesUnchanged(t *testing.T) {
	e := newTestEnv(t)
	const listed = "did:dimo:listed"
	e.handlers.AllowedAudiences = []string{"org-host", "dq", listed}
	e.publish(testApp, appProfile...)

	for name, tc := range map[string]struct {
		audience []string
		scope    string
	}{
		"one static entry, read write":   {[]string{"org-host"}, "read write"},
		"several static entries":         {[]string{"dq", "org-host"}, "read"},
		"a listed DID, approve":          {[]string{listed}, "read approve"},
		"a listed DID beside another":    {[]string{listed, "org-host"}, "write"},
		"no audience: the default":       {nil, "read write"},
		"an empty audience: the default": {[]string{}, "read"},
	} {
		t.Run(name, func(t *testing.T) {
			status, body := e.appChallenge(t, tc.audience, tc.scope)
			assert.Equal(t, http.StatusOK, status, body)
		})
	}
	assert.Zero(t, e.directory.serviceResolves.Load(), "a static audience is never resolved")

	status, body := e.appChallenge(t, []string{"evil"}, "read")
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Equal(t, "invalid_request", body["error"])
	assert.Equal(t, "requested audience is not allowed", body["error_description"])

	status, body = e.appChallenge(t, []string{"org-host", "evil"}, "read")
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Equal(t, "requested audience is not allowed", body["error_description"])
	assert.Zero(t, e.directory.serviceResolves.Load())
}

// The whole sign-in to an app: the person's #wallet key signs a challenge
// whose audience is the app DID and whose jkt is the app's DPoP key, and the
// app redeems it at /token with that key. /token is unchanged: the token is
// the person's, for the app, bound to the app's key, and single-use.
func TestAppSignInEndToEnd(t *testing.T) {
	e := newTestEnv(t)
	e.publish(testApp, appProfile...)
	const person = "did:dimo:person1"
	wallet := e.publishK1(t, person, "wallet")
	app, err := dpop.GenerateKey()
	require.NoError(t, err)

	status, body := e.post(t, "/challenge", map[string]any{"did": person, "audience": []string{testApp}, "scope": "read", "jkt": app.Thumbprint()})
	require.Equal(t, http.StatusOK, status, body)
	msg, n := body["challenge"].(string), body["nonce"].(string)
	assert.Contains(t, msg, "sign in as\n"+person+"\n")
	assert.Contains(t, msg, "\nFor: "+testApp+"\nScope: read\nKey: "+app.Thumbprint()+"\n")
	redeem := map[string]any{"nonce": n, "signature": signK1(t, wallet, msg), "key": "wallet"}

	// No proof, and a proof from another key (the login's, say): refused,
	// and the challenge is left for the app.
	status, body = e.postWith(t, "/token", "", redeem)
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Equal(t, "invalid_dpop_proof", body["error"])
	status, body = e.redeem(t, e.holder, redeem)
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Equal(t, "invalid_dpop_proof", body["error"])

	status, body = e.redeem(t, app, redeem)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, "DPoP", body["token_type"])
	assert.Equal(t, "read", body["scope"])
	assert.EqualValues(t, 600, body["expires_in"])

	var claims token.Claims
	_, err = jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(testIssuer), jwt.WithAudience(testApp)).
		ParseWithClaims(body["token"].(string), &claims, func(*jwt.Token) (any, error) { return e.pub, nil })
	require.NoError(t, err)
	assert.Equal(t, jwt.ClaimStrings{testApp}, claims.Audience)
	assert.Equal(t, person, claims.Subject)
	assert.Equal(t, "read", claims.Scope)
	require.NotNil(t, claims.Cnf)
	assert.Equal(t, app.Thumbprint(), claims.Cnf.JKT)
	assert.Equal(t, "wallet", e.tokenClaims(t, body["token"].(string))["vm"])

	// A second redemption, with a fresh proof from the right key: refused.
	status, body = e.redeem(t, app, redeem)
	assert.Equal(t, http.StatusUnauthorized, status, body)
	assert.Equal(t, "invalid_grant", body["error"])

	// /token never looks at the app's document: the profile is checked once,
	// when the challenge is issued.
	assert.EqualValues(t, 1, e.directory.serviceResolves.Load())
}

// Through the real directory client: the document's service entries as the
// directory serves them, and its status codes mapped as for /token, with
// 400 in place of 401.
func TestAppAudienceThroughDirectoryClient(t *testing.T) {
	const (
		noProfile = "did:dimo:noprofile"
		carApp    = "did:dimo:car"
		wrongID   = "did:dimo:wrongid"
		badName   = "did:dimo:badname"
	)
	docs := map[string]any{
		testApp: map[string]any{"id": testApp, "verificationMethod": []any{}, "service": []map[string]string{
			{"id": "#dimo_app", "type": "DimoApp", "serviceEndpoint": "Fleet Example"},
			{"id": "#dimo_redirect_1", "type": "DimoRedirectUri", "serviceEndpoint": "https://fleet.example/cb"},
		}},
		noProfile: map[string]any{"id": noProfile, "verificationMethod": []any{}, "service": []map[string]string{
			{"id": "#dimo_org_host", "type": "DimoOrgHost", "serviceEndpoint": "https://host.example"},
		}},
		carApp: map[string]any{"id": carApp, "verificationMethod": []any{}, "dimoControl": map[string]any{"era": 1}, "service": []map[string]string{
			{"id": "#dimo_app", "type": "DimoApp", "serviceEndpoint": "Fleet Example"},
		}},
		wrongID: map[string]any{"id": "did:dimo:other", "verificationMethod": []any{}, "service": []map[string]string{
			{"id": "#dimo_app", "type": "DimoApp", "serviceEndpoint": "Fleet Example"},
		}},
		badName: map[string]any{"id": badName, "verificationMethod": []any{}, "service": []map[string]string{
			{"id": "#dimo_app", "type": "DimoApp", "serviceEndpoint": "   "},
		}},
	}
	var dirStatus atomic.Int32
	dirStatus.Store(http.StatusOK)
	var hits atomic.Int32
	dir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if s := int(dirStatus.Load()); s != http.StatusOK {
			http.Error(w, "nope", s)
			return
		}
		doc, ok := docs[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.Error(w, `{"error":"DID not found"}`, http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(dir.Close)
	e := newTestEnv(t)
	e.handlers.Verifier = &Verifier{Directory: &DirectoryClient{Client: client.New(dir.URL)}}

	status, body := e.appChallenge(t, []string{testApp}, "read")
	assert.Equal(t, http.StatusOK, status, body)

	status, body = e.appChallenge(t, []string{noProfile}, "read")
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Equal(t, "invalid_request", body["error"])

	for _, did := range []string{carApp, wrongID, badName} {
		status, body = e.appChallenge(t, []string{did}, "read")
		assert.Equal(t, http.StatusBadRequest, status, did)
		assert.Equal(t, "invalid_request", body["error"], did)
	}

	status, body = e.appChallenge(t, []string{"did:dimo:nobody"}, "read")
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Equal(t, "invalid_request", body["error"])

	for _, tc := range []struct {
		dirStatus int
		want      int
		code      string
	}{
		{http.StatusBadRequest, http.StatusBadRequest, "invalid_request"},
		{http.StatusRequestTimeout, http.StatusServiceUnavailable, "server_error"},
		{http.StatusGone, http.StatusBadRequest, "invalid_request"},
		{http.StatusUnprocessableEntity, http.StatusBadRequest, "invalid_request"},
		{http.StatusTooManyRequests, http.StatusServiceUnavailable, "server_error"},
		{http.StatusInternalServerError, http.StatusServiceUnavailable, "server_error"},
		{http.StatusBadGateway, http.StatusServiceUnavailable, "server_error"},
	} {
		t.Run(http.StatusText(tc.dirStatus), func(t *testing.T) {
			dirStatus.Store(int32(tc.dirStatus))
			defer dirStatus.Store(http.StatusOK)
			resp := postFull(t, e.ts.URL+"/challenge", map[string]any{"did": testDID, "audience": []string{testApp}, "scope": "read", "jkt": e.holder.Thumbprint()})
			assert.Equal(t, tc.want, resp.status, resp.body)
			assert.Equal(t, tc.code, resp.body["error"])
			if tc.want == http.StatusServiceUnavailable {
				assert.Equal(t, "1", resp.header.Get("Retry-After"))
			}
		})
	}

	// The client applies isDID itself, as for verification methods.
	before := hits.Load()
	_, err := (&DirectoryClient{Client: client.New(dir.URL)}).AppProfile(context.Background(), "did:dimo:a/../x")
	assert.ErrorIs(t, err, ErrDIDUnusable)
	assert.Equal(t, before, hits.Load(), "an invalid DID never reaches the directory")
}

type response struct {
	status int
	header http.Header
	body   map[string]any
}

// postFull posts body as JSON to url and returns the status, the headers and
// the decoded body.
func postFull(t *testing.T, url string, body any) response {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	resp, err := http.Post(url, "application/json", strings.NewReader(string(raw)))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	return response{status: resp.StatusCode, header: resp.Header, body: out}
}
