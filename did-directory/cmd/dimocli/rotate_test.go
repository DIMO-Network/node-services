package main

import (
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// P2: the prior-era marker rides on a dimo_transfer only, and the directory
// refuses it on every other operation. The head after an erasable sale is
// that transfer, so a rotation or a revoke_since straight after it must not
// copy the marker; every other service stays.
func TestRotate_DropsPriorEraMarker(t *testing.T) {
	_, old, err := newKey()
	require.NoError(t, err)
	_, next, err := newKey()
	require.NoError(t, err)
	head, _ := erasableHead(t, old)
	marked := func(op *did.UnsignedOperation) *did.Operation {
		return &did.Operation{Type: op.Type, Services: op.Services, ControlCommitment: op.ControlCommitment}
	}

	for name, op := range map[string]*did.UnsignedOperation{
		"rotate":    buildRotate(&head, "cid1", next),
		"rotate to": buildRotateTo(&head, "cid1", next),
	} {
		assert.Equal(t, map[string]did.Service{}, op.Services, name)
		require.NoError(t, did.ValidateTransferMarker(marked(op), &head), name)
	}
	assert.Contains(t, head.Services, control.PriorEraServiceID, "the head is not mutated")

	// An org root keeps its other services.
	other := map[string]did.Service{
		OrgHostServiceID:          {Type: OrgHostServiceType, Endpoint: "https://orghost.dimo.zone"},
		control.PriorEraServiceID: {Type: control.PriorEraServiceType, Endpoint: control.PriorEraProtected},
	}
	org := &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{old},
		VerificationMethods: map[string]string{"signing": old}, Services: other}
	assert.Equal(t, map[string]did.Service{OrgHostServiceID: other[OrgHostServiceID]}, buildRotate(org, "cid1", next).Services)
}

// The revoke_since dimocli signs re-commits the era after the head and drops
// the head's prior-era marker, and the directory takes it.
func TestRevokeSince_DropsPriorEraMarker(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cur, err := newFileSignerNew()
	require.NoError(t, err)
	_, next, err := newKey()
	require.NoError(t, err)
	head, era := erasableHead(t, cur.DIDKey())
	_, commitment, err := newCommitment("did:dimo:fleet", 4, false)
	require.NoError(t, err)
	now := time.Now().UTC()
	since := now.Add(-time.Minute).Format(time.RFC3339)
	issued := now.Format(time.RFC3339)

	unsigned := buildRevokeSince(&head, "bafyprev", next, commitment, since, issued)
	assert.Equal(t, map[string]did.Service{}, unsigned.Services)
	op, err := signOpWith(t.Context(), cur, unsigned)
	require.NoError(t, err)
	directoryAccepts(t, head, era, op)
}
