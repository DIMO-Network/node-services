package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func appServices(name, redirect string) map[string]did.Service {
	return map[string]did.Service{
		"dimo_app":        {Type: "DimoApp", Endpoint: name},
		"dimo_redirect_1": {Type: "DimoRedirectUri", Endpoint: redirect},
	}
}

type appKey struct {
	priv *ecdsa.PrivateKey
	did  string
}

func newAppKey(t *testing.T) appKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	d, err := dimocrypto.EncodeDIDKey(&k.PublicKey)
	require.NoError(t, err)
	return appKey{k, d}
}

func (k appKey) sign(t *testing.T, op *did.Operation) *did.Operation {
	t.Helper()
	data, err := json.Marshal(op.ToUnsigned())
	require.NoError(t, err)
	op.Sig, err = dimocrypto.SignOperation(k.priv, data)
	require.NoError(t, err)
	return op
}

func (k appKey) genesis(t *testing.T, services map[string]did.Service) (*did.Operation, string) {
	t.Helper()
	op := k.sign(t, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{k.did},
		VerificationMethods: map[string]string{"signing": k.did},
		AlsoKnownAs:         []string{}, Services: services,
	})
	d, err := did.DeriveFromGenesis(op)
	require.NoError(t, err)
	return op, d
}

func (f *fixture) postOp(path string, op *did.Operation) (int, []byte) {
	f.t.Helper()
	raw, err := json.Marshal(op)
	require.NoError(f.t, err)
	return f.post(path, raw)
}

func TestSubmit_AppProfile(t *testing.T) {
	f := newFixture(t)
	k := newAppKey(t)

	// A valid profile is accepted and resolves.
	op, d := k.genesis(t, appServices("Fleet Example", "https://fleet.example/cb"))
	status, body := f.postOp("/"+d, op)
	require.Equal(t, http.StatusOK, status, string(body))
	status, body = f.get("/" + d)
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, string(body), `"serviceEndpoint":"Fleet Example"`)
	assert.Contains(t, string(body), `"type":"DimoRedirectUri"`)

	// A plc update that replaces the profile is checked the same way.
	var out struct {
		CID string `json:"cid"`
	}
	status, body = f.get("/" + d + "/log/audit")
	require.Equal(t, http.StatusOK, status)
	var log []struct {
		CID string `json:"cid"`
	}
	require.NoError(t, json.Unmarshal(body, &log))
	out.CID = log[len(log)-1].CID

	bad := k.sign(t, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{k.did},
		VerificationMethods: map[string]string{"signing": k.did}, AlsoKnownAs: []string{},
		Services: appServices("Fleet Example", "http://example.com/cb"), Prev: &out.CID,
	})
	status, body = f.postOp("/"+d, bad)
	assert.Equal(t, http.StatusBadRequest, status, string(body))
	assert.Contains(t, string(body), "invalid update operation")

	good := k.sign(t, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{k.did},
		VerificationMethods: map[string]string{"signing": k.did}, AlsoKnownAs: []string{},
		Services: appServices("Fleet Two", "http://127.0.0.1:3000/cb"), Prev: &out.CID,
	})
	status, body = f.postOp("/"+d, good)
	assert.Equal(t, http.StatusOK, status, string(body))

	// A genesis with a refused profile is a 400 in the existing style.
	k2 := newAppKey(t)
	op2, d2 := k2.genesis(t, appServices("Fleet\u202e", "https://fleet.example/cb"))
	status, body = f.postOp("/"+d2, op2)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, string(body), "invalid create operation")
}

// The app profile rules apply when the directory accepts a new operation
// (CheckSubmission, POST /:did), not to stored history a mirror replays
// (CheckReplay): an operation the registry accepted before the rules existed
// must not halt a mirror. Everything else is the same on both paths.
func TestValidator_AppProfile(t *testing.T) {
	v := NewValidator(store.NewMemoryStore(), 0)
	k := newAppKey(t)

	op, d := k.genesis(t, appServices("Fleet Example", "https://fleet.example/cb"))
	for _, check := range []func(context.Context, string, *did.Operation, time.Time) (*Accepted, error){v.CheckSubmission, v.CheckReplay} {
		acc, err := check(context.Background(), d, op, time.Now())
		require.NoError(t, err)
		assert.True(t, acc.Genesis)
	}

	for label, services := range map[string]map[string]did.Service{
		"http on example.com":      appServices("Fleet", "http://example.com/cb"),
		"fragment":                 appServices("Fleet", "https://fleet.example/cb#frag"),
		"userinfo":                 appServices("Fleet", "https://u@fleet.example/cb"),
		"zero-width name":          appServices("Fleet\u200bExample", "https://fleet.example/cb"),
		"redirect, no app":         {"dimo_redirect_1": {Type: "DimoRedirectUri", Endpoint: "https://fleet.example/cb"}},
		"dimo_app of another type": {"dimo_app": {Type: "Other", Endpoint: "Fleet"}},
	} {
		t.Run(label, func(t *testing.T) {
			bad, bd := newAppKey(t).genesis(t, services)
			_, err := v.CheckSubmission(context.Background(), bd, bad, time.Now())
			rej, ok := IsRejection(err)
			require.True(t, ok, "%v", err)
			assert.Equal(t, http.StatusBadRequest, rej.Status)
			assert.Contains(t, rej.Body["error"], "invalid create operation")

			acc, err := v.CheckReplay(context.Background(), bd, bad, time.Now())
			require.NoError(t, err, "stored history replays")
			assert.True(t, acc.Genesis)
		})
	}

	t.Run("replay still holds every other check", func(t *testing.T) {
		bad, bd := newAppKey(t).genesis(t, appServices("Fleet", "http://example.com/cb"))
		bad.AlsoKnownAs = []string{"at://mallory"} // after signing
		_, err := v.CheckReplay(context.Background(), bd, bad, time.Now())
		_, ok := IsRejection(err)
		assert.True(t, ok, "%v", err)
	})

	t.Run("localhost, 127.0.0.1 and [::1] over http", func(t *testing.T) {
		for _, uri := range []string{"http://localhost:8787/cb", "http://127.0.0.1:1/cb", "http://[::1]:1/cb"} {
			ok, od := newAppKey(t).genesis(t, appServices("Fleet", uri))
			_, err := v.CheckSubmission(context.Background(), od, ok, time.Now())
			assert.NoError(t, err, uri)
		}
	})
}

// An update that a new submission refuses replays too, after a genesis that
// carried no profile.
func TestValidator_AppProfileUpdateReplays(t *testing.T) {
	st := store.NewMemoryStore()
	v := NewValidator(st, 0)
	k := newAppKey(t)
	gen, d := k.genesis(t, map[string]did.Service{})
	acc, err := v.CheckSubmission(context.Background(), d, gen, time.Now())
	require.NoError(t, err)
	_, err = st.AppendAfter(context.Background(), d, "", acc.CID, gen)
	require.NoError(t, err)

	upd := k.sign(t, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{k.did},
		VerificationMethods: map[string]string{"signing": k.did}, AlsoKnownAs: []string{},
		Services: appServices("Fleet", "http://example.com/cb"), Prev: &acc.CID,
	})
	_, err = v.CheckSubmission(context.Background(), d, upd, time.Now())
	rej, ok := IsRejection(err)
	require.True(t, ok, "%v", err)
	assert.Contains(t, rej.Body["error"], "invalid update operation")
	_, err = v.CheckReplay(context.Background(), d, upd, time.Now())
	assert.NoError(t, err)
}

// A car carries a control commitment: any app service on it is refused in the
// genesis and in a dimo_transfer.
func TestSubmit_AppProfileRefusedOnCar(t *testing.T) {
	f := newFixture(t)
	car := func(services map[string]did.Service) (*did.Operation, string, appKey) {
		k := newAppKey(t)
		op := k.sign(t, &did.Operation{
			Type: did.OpTypeCreate, RotationKeys: []string{k.did}, AlsoKnownAs: []string{},
			Services: services, ControlCommitment: strPtr(commitmentFor(t, "did:dimo:avis", 0)),
		})
		d, err := did.DeriveFromGenesis(op)
		require.NoError(t, err)
		return op, d, k
	}

	op, d, _ := car(appServices("Fleet", "https://fleet.example/cb"))
	status, body := f.postOp("/"+d, op)
	assert.Equal(t, http.StatusBadRequest, status, string(body))
	assert.Contains(t, string(body), "controlled")

	// The car without app services is fine, and a transfer that adds some is not.
	op, d, k := car(map[string]did.Service{})
	status, body = f.postOp("/"+d, op)
	require.Equal(t, http.StatusOK, status, string(body))
	var out struct {
		CID string `json:"cid"`
	}
	require.NoError(t, json.Unmarshal(body, &out))

	at := time.Now().UTC().Format(time.RFC3339)
	tr := k.sign(t, &did.Operation{
		Type: did.OpTypeTransfer, RotationKeys: []string{k.did}, AlsoKnownAs: []string{},
		Services: appServices("Fleet", "https://fleet.example/cb"), Prev: &out.CID,
		ControlCommitment: strPtr(commitmentFor(t, "did:dimo:hertz", 1)), EffectiveAt: &at,
	})
	status, body = f.postOp("/"+d, tr)
	assert.Equal(t, http.StatusBadRequest, status, string(body))
	assert.Contains(t, string(body), "controlled")
}

func commitmentFor(t *testing.T, controller string, era uint64) string {
	t.Helper()
	salt, err := control.NewSalt()
	require.NoError(t, err)
	c, err := control.Commit(control.Opening{Controller: controller, Era: era, Salt: salt})
	require.NoError(t, err)
	return c
}
