package main

import (
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
