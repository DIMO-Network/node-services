package server

import (
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/proof"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A verifier anchored on the directory reads an org's #dimo_org keys over time
// from the registry's audit log, so a proof spanning a rotation still verifies
// (spec 2026-12-02 decision 42). This runs the real handlers and client, so
// the audit log's wire form is what the schedule is built from.
func TestDirectoryAnchorsFollowOrgKeyRotation(t *testing.T) {
	f := newFlow(t)

	custody, custodyDIDKey := f.key()
	genesis := f.sign(custody, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{custodyDIDKey},
		AlsoKnownAs: []string{}, Services: map[string]did.Service{},
		ControlCommitment: ptr(f.commitment("did:dimo:avis", 0)),
	})
	vehicle, err := did.DeriveFromGenesis(genesis)
	require.NoError(t, err)
	status, body := f.submit(vehicle, genesis)
	require.Equal(t, http.StatusOK, status, body)

	root, rootDIDKey := f.key()
	_, before := f.key()
	_, after := f.key()
	orgGenesis := f.sign(root, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{rootDIDKey},
		VerificationMethods: map[string]string{"dimo_org": before},
		AlsoKnownAs:         []string{}, Services: map[string]did.Service{},
	})
	org, err := did.DeriveFromGenesis(orgGenesis)
	require.NoError(t, err)
	status, body = f.submit(org, orgGenesis)
	require.Equal(t, http.StatusOK, status, body)
	head := body["cid"].(string)

	rotation := f.sign(root, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{rootDIDKey},
		VerificationMethods: map[string]string{"dimo_org": after},
		AlsoKnownAs:         []string{}, Services: map[string]did.Service{},
		Prev: &head,
	})
	status, body = f.submit(org, rotation)
	require.Equal(t, http.StatusOK, status, body)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = f.app.Listener(ln) }()
	t.Cleanup(func() { _ = f.app.Shutdown() })

	c := client.New("http://" + ln.Addr().String())
	p := &proof.Proof{Vehicle: vehicle, Commits: []repo.Committed{{Commit: repo.Commit{DID: org}}}}
	anchors, err := proof.DirectoryAnchors(t.Context(), c, p)
	require.NoError(t, err)

	schedule := anchors.Keys[org]
	require.Len(t, schedule, 2, "%v", schedule)
	assert.Equal(t, before, schedule[0].Key)
	assert.Equal(t, after, schedule[1].Key)
	assert.False(t, schedule[1].From.Before(schedule[0].From))
	assert.Equal(t, []string{before}, schedule.At(schedule[1].From.Add(-repo.KeyGrace-time.Second)), "a commit made before the rotation is the old key's")
	assert.Equal(t, []string{after}, schedule.At(schedule[1].From.Add(repo.KeyGrace)), "and one made after it the new key's")
	require.NotNil(t, anchors.Control)
	assert.Equal(t, vehicle, anchors.Control.DID)
}
