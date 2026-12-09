package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/did-directory/internal/did"
	"github.com/DIMO-Network/did-directory/internal/handlers"
	"github.com/DIMO-Network/did-directory/internal/store"
	"github.com/DIMO-Network/did-directory/pkg/client"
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
		switch {
		case r.Method == http.MethodPost:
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
			_, err = st.AppendAfter(r.Context(), d, acc.ExpectedHead, acc.CID, &op)
			require.NoError(t, err)
			_ = json.NewEncoder(w).Encode(map[string]string{"did": d, "cid": acc.CID})
		default:
			recs, err := st.GetLog(r.Context(), d)
			require.NoError(t, err)
			if len(recs) == 0 {
				w.WriteHeader(http.StatusNotFound)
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
	bad := "Fleet‮"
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
		"an app whose stored profile breaks the rules": func() *did.Operation {
			op := anApp()
			op.Services["dimo_redirect_1"] = did.Service{Type: "DimoRedirectUri", Endpoint: "http://example.com/cb"}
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
