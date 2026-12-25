package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// realDirectory serves POST /:did and GET /:did/log/audit over the
// directory's own validator and an in-memory store, so what dimocli submits is
// checked by the rules the directory runs.
func realDirectory(t *testing.T) (*client.Client, store.Store) {
	t.Helper()
	st := store.NewMemoryStore()
	v := handlers.NewValidator(st, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")[0]
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			var op did.Operation
			if err := json.NewDecoder(r.Body).Decode(&op); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			acc, err := v.CheckSubmission(r.Context(), d, &op, time.Now().UTC())
			if rej, ok := handlers.IsRejection(err); ok {
				w.WriteHeader(rej.Status)
				_ = json.NewEncoder(w).Encode(rej.Body)
				return
			}
			require.NoError(t, err)
			if _, err = st.AppendAfter(r.Context(), d, acc.ExpectedHead, acc.CID, &op); errors.Is(err, store.ErrHeadChanged) {
				w.WriteHeader(http.StatusConflict)
				return
			}
			require.NoError(t, err)
			_ = json.NewEncoder(w).Encode(map[string]string{"did": d, "cid": acc.CID})
		default:
			recs, err := st.GetLog(r.Context(), d)
			require.NoError(t, err)
			if len(recs) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if strings.TrimPrefix(r.URL.Path, "/") == d { // the document
				head := &recs[len(recs)-1].Operation
				if head.IsTombstone() {
					w.WriteHeader(http.StatusGone)
					return
				}
				doc, err := did.GenerateDocument(d, head, nil)
				assert.NoError(t, err)
				_ = json.NewEncoder(w).Encode(doc)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/control") {
				ops := make([]did.Operation, len(recs))
				for i := range recs {
					ops[i] = recs[i].Operation
				}
				_ = json.NewEncoder(w).Encode(did.ResolveControlState(d, ops))
				return
			}
			_ = json.NewEncoder(w).Encode(recs)
		}
	}))
	t.Cleanup(srv.Close)
	return client.New(srv.URL), st
}

func headOf(t *testing.T, st store.Store, d string) *did.Operation {
	t.Helper()
	rec, err := st.GetLatest(context.Background(), d)
	require.NoError(t, err)
	return &rec.Operation
}

func TestApp_CreateThenSet(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	c, st := realDirectory(t)
	ctx := context.Background()

	opts, err := buildAppCreate("Fleet Example", []string{"https://fleet.example/cb", "http://localhost:8787/cb"})
	require.NoError(t, err)
	signer, err := localRootFor(opts)
	require.NoError(t, err)
	var out bytes.Buffer
	d, err := executeCreate(ctx, c, opts, signer, &out)
	require.NoError(t, err)
	assert.Contains(t, out.String(), "Key stored at")

	op := headOf(t, st, d)
	assert.Equal(t, did.Service{Type: "DimoApp", Endpoint: "Fleet Example"}, op.Services["dimo_app"])
	assert.Equal(t, "https://fleet.example/cb", op.Services["dimo_redirect_1"].Endpoint)
	assert.Equal(t, "http://localhost:8787/cb", op.Services["dimo_redirect_2"].Endpoint)
	assert.Equal(t, signer.DIDKey(), op.VerificationMethods["signing"], "the #signing key /exchange assertions use")

	// An unrelated service and key an app already has stay through set.
	extra, err := signOpWith(ctx, signer, &did.UnsignedOperation{
		Type: did.OpTypeCreate, RotationKeys: op.RotationKeys,
		VerificationMethods: map[string]string{"signing": signer.DIDKey(), "wallet": signer.DIDKey()},
		AlsoKnownAs:         []string{"at://fleet.example"},
		Services: map[string]did.Service{
			"dimo_app": op.Services["dimo_app"], "dimo_redirect_1": op.Services["dimo_redirect_1"],
			"dimo_redirect_2": op.Services["dimo_redirect_2"],
			"storage":         {Type: "DimoStorageNode", Endpoint: "https://node7.dimo.zone"},
		},
		Prev: ptrTo(headCID(t, st, d)),
	})
	require.NoError(t, err)
	_, err = c.Submit(ctx, d, extra)
	require.NoError(t, err)

	// set: new name, one redirect replaces both.
	name := "Fleet Two"
	out.Reset()
	require.NoError(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, &name, []string{"https://two.example/cb"}, false, &out))
	op = headOf(t, st, d)
	assert.Equal(t, "Fleet Two", op.Services["dimo_app"].Endpoint)
	assert.Equal(t, "https://two.example/cb", op.Services["dimo_redirect_1"].Endpoint)
	assert.NotContains(t, op.Services, "dimo_redirect_2", "the redirects are replaced, not merged")
	assert.Equal(t, did.Service{Type: "DimoStorageNode", Endpoint: "https://node7.dimo.zone"}, op.Services["storage"])
	assert.Contains(t, op.VerificationMethods, "wallet")
	assert.Equal(t, []string{"at://fleet.example"}, op.AlsoKnownAs)

	// set with only --redirect keeps the name; with only --name keeps the redirects.
	require.NoError(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, nil, []string{"https://three.example/cb"}, false, &out))
	op = headOf(t, st, d)
	assert.Equal(t, "Fleet Two", op.Services["dimo_app"].Endpoint)
	assert.Equal(t, "https://three.example/cb", op.Services["dimo_redirect_1"].Endpoint)
	renamed := "Fleet Three"
	require.NoError(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, &renamed, nil, false, &out))
	op = headOf(t, st, d)
	assert.Equal(t, "Fleet Three", op.Services["dimo_app"].Endpoint)
	assert.Equal(t, "https://three.example/cb", op.Services["dimo_redirect_1"].Endpoint)

	// --clear-redirects removes every redirect and keeps the name.
	require.NoError(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, nil, nil, true, &out))
	op = headOf(t, st, d)
	assert.Equal(t, "Fleet Three", op.Services["dimo_app"].Endpoint)
	assert.NotContains(t, op.Services, "dimo_redirect_1")
	assert.Contains(t, op.Services, "storage")

	// A refused set submits nothing.
	before := headCID(t, st, d)
	bad := "Fleet\u202e"
	assert.Error(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, &bad, nil, false, &out))
	assert.Error(t, executeAppSet(ctx, c, &turnkeyFlags{}, d, nil, []string{"http://example.com/cb"}, false, &out))
	assert.Equal(t, before, headCID(t, st, d))
}

func TestApp_CreateRefusals(t *testing.T) {
	_, err := buildAppCreate("", []string{"https://fleet.example/cb"})
	assert.Error(t, err)
	_, err = buildAppCreate("Fleet", []string{"http://example.com/cb"})
	assert.Error(t, err)
	_, err = buildAppCreate("Fleet", []string{"https://fleet.example/cb#f"})
	assert.Error(t, err)
	_, err = buildAppCreate("Fleet", []string{"https://a.example", "https://a.example"})
	assert.Error(t, err)
	eleven := make([]string, 11)
	for i := range eleven {
		eleven[i] = "https://fleet.example/" + string(rune('a'+i))
	}
	_, err = buildAppCreate("Fleet", eleven)
	assert.Error(t, err)
	_, err = buildAppCreate("Fleet", nil)
	assert.NoError(t, err, "a name with no redirects is a valid profile")
}

// app set takes the heads the SDK's buildAppUpdate takes: an app already, or
// a plain DID (uncontrolled, no services, no #wallet or #dimo_org key), and
// refuses every other.
func TestApp_SetHeads(t *testing.T) {
	const k1, k2 = "did:key:zDnaeAAAA", "did:key:zDnaeBBBB"
	plain := func() *did.Operation {
		return &did.Operation{
			Type: did.OpTypeCreate, RotationKeys: []string{k1},
			VerificationMethods: map[string]string{"signing": k1}, AlsoKnownAs: []string{}, Services: map[string]did.Service{},
		}
	}
	anApp := func() *did.Operation {
		op := plain()
		op.VerificationMethods["wallet"] = k2
		op.Services = map[string]did.Service{
			"dimo_app": {Type: "DimoApp", Endpoint: "Fleet"},
			"storage":  {Type: "DimoStorageNode", Endpoint: "https://node7.dimo.zone"},
		}
		return op
	}

	t.Run("a plain DID takes its first profile", func(t *testing.T) {
		u, err := buildAppSet(plain(), "bafy", ptrTo("Fleet"), []string{"https://fleet.example/cb"}, false)
		require.NoError(t, err)
		assert.Equal(t, did.Service{Type: "DimoApp", Endpoint: "Fleet"}, u.Services["dimo_app"])
		assert.Equal(t, "https://fleet.example/cb", u.Services["dimo_redirect_1"].Endpoint)
		assert.Equal(t, "bafy", *u.Prev)
	})
	t.Run("an app keeps its other keys and services", func(t *testing.T) {
		u, err := buildAppSet(anApp(), "bafy", ptrTo("Fleet Two"), nil, false)
		require.NoError(t, err)
		assert.Equal(t, "Fleet Two", u.Services["dimo_app"].Endpoint)
		assert.Contains(t, u.Services, "storage")
		assert.Contains(t, u.VerificationMethods, "wallet", "an app may hold other keys")
	})

	refused := map[string]func() *did.Operation{
		"a car": func() *did.Operation {
			op := plain()
			op.VerificationMethods = map[string]string{}
			op.ControlCommitment = ptrTo("commitment")
			return op
		},
		"a deactivated DID": func() *did.Operation { return &did.Operation{Type: did.OpTypeTombstone} },
		"a person (#wallet)": func() *did.Operation {
			op := plain()
			op.VerificationMethods["wallet"] = k2
			return op
		},
		"an org (#dimo_org)": func() *did.Operation {
			op := plain()
			op.VerificationMethods["dimo_org"] = k2
			return op
		},
		"a DID with a service": func() *did.Operation {
			op := plain()
			op.Services["dimo_org_host"] = did.Service{Type: "DimoOrgHost", Endpoint: "https://h.example"}
			return op
		},
		"a controlled head with an app profile": func() *did.Operation {
			op := anApp()
			op.ControlCommitment = ptrTo("commitment")
			return op
		},
		"an app with no verification method": func() *did.Operation {
			op := anApp()
			op.VerificationMethods = map[string]string{}
			return op
		},
	}
	for label, head := range refused {
		t.Run("refuses "+label, func(t *testing.T) {
			_, err := buildAppSet(head(), "bafy", ptrTo("Fleet"), []string{"https://fleet.example/cb"}, false)
			assert.Error(t, err)
		})
	}

	t.Run("no profile and no --name", func(t *testing.T) {
		_, err := buildAppSet(plain(), "bafy", nil, []string{"https://a.example"}, false)
		assert.Error(t, err)
	})
}

// --clear-redirects removes every redirect; with no --redirect and without
// it, the redirects stay; both at once is refused.
func TestApp_SetClearRedirects(t *testing.T) {
	head := &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{"did:key:zDnaeAAAA"},
		VerificationMethods: map[string]string{"signing": "did:key:zDnaeAAAA"}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{
			"dimo_app":        {Type: "DimoApp", Endpoint: "Fleet"},
			"dimo_redirect_1": {Type: "DimoRedirectUri", Endpoint: "https://a.example/cb"},
			"dimo_redirect_2": {Type: "DimoRedirectUri", Endpoint: "https://b.example/cb"},
		},
	}
	u, err := buildAppSet(head, "bafy", nil, nil, false)
	require.NoError(t, err)
	assert.Equal(t, head.Services, u.Services, "no --redirect keeps them")

	u, err = buildAppSet(head, "bafy", nil, nil, true)
	require.NoError(t, err)
	assert.Equal(t, map[string]did.Service{"dimo_app": {Type: "DimoApp", Endpoint: "Fleet"}}, u.Services)

	_, err = buildAppSet(head, "bafy", nil, []string{"https://c.example/cb"}, true)
	assert.Error(t, err)
}

func ptrTo[T any](v T) *T { return &v }

func headCID(t *testing.T, st store.Store, d string) string {
	t.Helper()
	rec, err := st.GetLatest(context.Background(), d)
	require.NoError(t, err)
	return rec.CID
}

// brokenApp is an app published before the rules, or under the old redirect
// rule: its stored profile fails today's checks.
func brokenApp(name, redirect string) *did.Operation {
	op := &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{"did:key:zDnaeAAAA"},
		VerificationMethods: map[string]string{"signing": "did:key:zDnaeAAAA"}, AlsoKnownAs: []string{"at://old"},
		Services: map[string]did.Service{
			"dimo_app": {Type: "DimoApp", Endpoint: name},
			"storage":  {Type: "DimoStorageNode", Endpoint: "https://node7.dimo.zone"},
		},
	}
	if redirect != "" {
		op.Services["dimo_redirect_1"] = did.Service{Type: "DimoRedirectUri", Endpoint: redirect}
	}
	return op
}

func TestApp_SetRepairsBrokenProfile(t *testing.T) {
	const badName = "Fleet\u200b" // a zero-width space
	const badURI = "https://exa<mple.com/"

	t.Run("a bad name is replaced by --name", func(t *testing.T) {
		u, err := buildAppSet(brokenApp(badName, "https://fleet.example/cb"), "bafy", ptrTo("Fleet"), nil, false)
		require.NoError(t, err)
		assert.Equal(t, "Fleet", u.Services["dimo_app"].Endpoint)
		assert.Equal(t, "https://fleet.example/cb", u.Services["dimo_redirect_1"].Endpoint, "a valid redirect is kept")
		assert.Contains(t, u.Services, "storage")
		assert.Equal(t, []string{"at://old"}, u.AlsoKnownAs)
	})
	t.Run("a bad redirect is replaced by --redirect", func(t *testing.T) {
		u, err := buildAppSet(brokenApp("Fleet", badURI), "bafy", nil, []string{"https://fleet.example/cb"}, false)
		require.NoError(t, err)
		assert.Equal(t, "Fleet", u.Services["dimo_app"].Endpoint, "a valid name is kept")
		assert.Equal(t, "https://fleet.example/cb", u.Services["dimo_redirect_1"].Endpoint)
	})
	t.Run("a bad redirect is dropped by --clear-redirects", func(t *testing.T) {
		u, err := buildAppSet(brokenApp("Fleet", badURI), "bafy", nil, nil, true)
		require.NoError(t, err)
		assert.NotContains(t, u.Services, "dimo_redirect_1")
	})
	t.Run("omitting --name on a bad name is refused", func(t *testing.T) {
		_, err := buildAppSet(brokenApp(badName, ""), "bafy", nil, nil, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "the current name breaks the rules; pass --name")
	})
	t.Run("keeping a bad redirect is refused", func(t *testing.T) {
		_, err := buildAppSet(brokenApp("Fleet", badURI), "bafy", nil, nil, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "a current redirect URI breaks the rules; pass --redirect or --clear-redirects")
		_, err = buildAppSet(brokenApp("Fleet", badURI), "bafy", ptrTo("Fleet Two"), nil, false)
		require.Error(t, err, "a new name does not fix a bad redirect")
	})
	t.Run("a bad new value is still refused", func(t *testing.T) {
		_, err := buildAppSet(brokenApp(badName, badURI), "bafy", ptrTo("Fleet"), []string{"https://fleet.example:99999/"}, false)
		assert.Error(t, err)
	})
	t.Run("a controlled head is still refused", func(t *testing.T) {
		op := brokenApp(badName, badURI)
		op.ControlCommitment = ptrTo("commitment")
		_, err := buildAppSet(op, "bafy", ptrTo("Fleet"), []string{"https://fleet.example/cb"}, false)
		assert.Error(t, err)
	})
	t.Run("an app with #wallet and #dimo_org is repaired", func(t *testing.T) {
		op := brokenApp(badName, badURI)
		op.VerificationMethods["wallet"] = "did:key:zDnaeBBBB"
		op.VerificationMethods["dimo_org"] = "did:key:zDnaeCCCC"
		u, err := buildAppSet(op, "bafy", ptrTo("Fleet"), []string{"https://fleet.example/cb"}, false)
		require.NoError(t, err)
		assert.Contains(t, u.VerificationMethods, "wallet")
		assert.Contains(t, u.VerificationMethods, "dimo_org")
	})
	t.Run("a head with redirects but no dimo_app is an app", func(t *testing.T) {
		op := brokenApp("", badURI)
		delete(op.Services, "dimo_app")
		u, err := buildAppSet(op, "bafy", ptrTo("Fleet"), []string{"https://fleet.example/cb"}, false)
		require.NoError(t, err)
		assert.Equal(t, "Fleet", u.Services["dimo_app"].Endpoint)
	})
}

// The flag errors say which flag is wrong.
func TestApp_SetMessages(t *testing.T) {
	head := brokenApp("Fleet", "")
	eleven := make([]string, 11)
	for i := range eleven {
		eleven[i] = fmt.Sprintf("https://fleet.example/%d", i)
	}
	_, err := buildAppSet(head, "bafy", nil, eleven, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at most 10 --redirect")
	_, err = buildAppCreate("Fleet", eleven)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at most 10 --redirect")
	_, err = buildAppSet(head, "bafy", ptrTo(""), nil, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--name must not be empty")
}

// Repair semantics, the same as the SDK's buildAppUpdate.
func TestApp_SetRepairRows(t *testing.T) {
	svc := func(typ, ep string) did.Service { return did.Service{Type: typ, Endpoint: ep} }
	head := func(services map[string]did.Service) *did.Operation {
		op := brokenApp("Fleet", "")
		for id, s := range services {
			op.Services[id] = s
		}
		return op
	}

	t.Run("a kept name under the wrong type is refused", func(t *testing.T) {
		op := head(map[string]did.Service{"dimo_app": svc("Wrong", "Fleet")})
		_, err := buildAppSet(op, "bafy", nil, nil, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pass --name")
		u, err := buildAppSet(op, "bafy", ptrTo("Fleet"), nil, false)
		require.NoError(t, err)
		assert.Equal(t, "DimoApp", u.Services["dimo_app"].Type)
	})
	t.Run("kept redirects under the wrong type are refused", func(t *testing.T) {
		op := head(map[string]did.Service{"dimo_redirect_1": svc("Wrong", "https://a.example/cb")})
		_, err := buildAppSet(op, "bafy", nil, nil, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pass --redirect or --clear-redirects")
		u, err := buildAppSet(op, "bafy", nil, []string{"https://a.example/cb"}, false)
		require.NoError(t, err)
		assert.Equal(t, "DimoRedirectUri", u.Services["dimo_redirect_1"].Type)
	})
	t.Run("kept redirects with gaps are renumbered in numeric order", func(t *testing.T) {
		op := head(map[string]did.Service{
			"dimo_redirect_10": svc("DimoRedirectUri", "https://c.example/cb"),
			"dimo_redirect_3":  svc("DimoRedirectUri", "https://b.example/cb"),
			"dimo_redirect_1":  svc("DimoRedirectUri", "https://a.example/cb"),
		})
		u, err := buildAppSet(op, "bafy", nil, nil, false)
		require.NoError(t, err)
		assert.Equal(t, "https://a.example/cb", u.Services["dimo_redirect_1"].Endpoint)
		assert.Equal(t, "https://b.example/cb", u.Services["dimo_redirect_2"].Endpoint)
		assert.Equal(t, "https://c.example/cb", u.Services["dimo_redirect_3"].Endpoint)
		assert.NotContains(t, u.Services, "dimo_redirect_10")
	})
	t.Run("every app-ish service is removed when the profile is replaced", func(t *testing.T) {
		op := head(map[string]did.Service{
			"dimo_redirect_11": svc("DimoRedirectUri", "https://a.example/cb"),
			"dimo_redirect_0":  svc("DimoRedirectUri", "https://a.example/cb"),
			"dimo_redirect_01": svc("DimoRedirectUri", "https://a.example/cb"),
			"callback":         svc("DimoRedirectUri", "https://a.example/cb"),
			"namer":            svc("DimoApp", "Other"),
			"dimo_redirect_2":  svc("Wrong", "https://a.example/cb"),
		})
		u, err := buildAppSet(op, "bafy", ptrTo("Fleet"), nil, true)
		require.NoError(t, err)
		assert.Equal(t, map[string]did.Service{
			"dimo_app": svc("DimoApp", "Fleet"),
			"storage":  svc("DimoStorageNode", "https://node7.dimo.zone"),
		}, u.Services)
	})
	t.Run("an out-of-range redirect is not kept silently", func(t *testing.T) {
		op := head(map[string]did.Service{"dimo_redirect_11": svc("DimoRedirectUri", "https://a.example/cb")})
		_, err := buildAppSet(op, "bafy", nil, nil, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pass --redirect or --clear-redirects")
	})
	t.Run("a dimo_app typed as a redirect makes keeping redirects refuse", func(t *testing.T) {
		op := head(map[string]did.Service{"dimo_app": svc("DimoRedirectUri", "Fleet")})
		_, err := buildAppSet(op, "bafy", ptrTo("Fleet Two"), nil, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "pass --redirect or --clear-redirects")
		u, err := buildAppSet(op, "bafy", ptrTo("Fleet Two"), nil, true)
		require.NoError(t, err, "clearing the redirects repairs it")
		assert.Equal(t, svc("DimoApp", "Fleet Two"), u.Services["dimo_app"])
	})
	t.Run("kept duplicate redirects say what to pass", func(t *testing.T) {
		op := head(map[string]did.Service{
			"dimo_redirect_1": svc("DimoRedirectUri", "https://a.example/cb"),
			"dimo_redirect_2": svc("DimoRedirectUri", "https://a.example/cb"),
		})
		_, err := buildAppSet(op, "bafy", nil, nil, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "current redirect URIs repeat; pass --redirect or --clear-redirects")
	})
}
