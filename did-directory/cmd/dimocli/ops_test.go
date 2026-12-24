package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pqCommits are state, so an update that leaves them out removes them. No
// command that changes something else may do that.
func TestUpdatesKeepPQCommits(t *testing.T) {
	_, k, err := newKey()
	require.NoError(t, err)
	_, next, err := newKey()
	require.NoError(t, err)
	head := &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{k}, VerificationMethods: map[string]string{"signing": k},
		Services: map[string]did.Service{}, PQCommits: []string{"zQmOne", "zQmTwo"}}

	plan, err := buildUpdate(head, "cid", updateOptions{Aliases: "at://x"})
	require.NoError(t, err)
	assert.Equal(t, head.PQCommits, plan.Op.PQCommits, "update")
	assert.Equal(t, head.PQCommits, buildRotate(head, "cid", next).PQCommits, "rotate")
	assert.Equal(t, head.PQCommits, buildRotateTo(head, "cid", next).PQCommits, "rotate --to-turnkey")
	name := "Fleet Example"
	app, err := buildAppSet(head, "cid", &name, nil, false)
	require.NoError(t, err)
	assert.Equal(t, head.PQCommits, app.PQCommits, "app set")
}

// The next operation is built from the head, so a head with a field this
// dimocli does not know is not one it can follow.
func TestLatestOperationIsDecodedStrictly(t *testing.T) {
	entry := `{"type":"plc_operation","prev":null}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"cid":"c1","operation":{"later":"field"}},{"cid":"c2","operation":` + entry + `}]`))
	}))
	t.Cleanup(srv.Close)
	cid, op, err := getLatestCIDAndOp(context.Background(), client.New(srv.URL), "did:dimo:x")
	require.NoError(t, err)
	assert.Equal(t, "c2", cid)
	assert.Equal(t, did.OpTypeCreate, op.Type)

	entry = `{"type":"plc_operation","prev":null,"later":"field"}`
	_, _, err = getLatestCIDAndOp(context.Background(), client.New(srv.URL), "did:dimo:x")
	assert.ErrorIs(t, err, did.ErrUnknownField)
}

func TestNewCommitmentPublic(t *testing.T) {
	o, c, err := newCommitment("did:dimo:buyer", 1, true)
	require.NoError(t, err)
	assert.True(t, o.Public)
	plain, err := control.Commit(control.Opening{Controller: o.Controller, Era: o.Era, Salt: o.Salt})
	require.NoError(t, err)
	assert.Equal(t, plain, c, "the flag does not change the commitment")
	o, _, _ = newCommitment("did:dimo:buyer", 1, false)
	assert.False(t, o.Public)
}
