package triggersrepo

import (
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/services/secrets"
	"github.com/DIMO-Network/node-services/vt/tests"
	"github.com/stretchr/testify/require"
)

// A secret that can't be read counts as long as its webhook is there.
// Not parallel: it looks at all webhooks of the database.
func TestCheckSigningSecrets(t *testing.T) {
	tc := tests.SetupTestContainer(t)
	repo := NewRepository(tc.DB)
	hook := createTestTriggerWithFailures(t, repo, t.Context(), 0, StatusEnabled)
	cipher, err := secrets.NewAESGCM(make([]byte, 32))
	require.NoError(t, err)
	repo.SetCipher(cipher)
	_, err = repo.RotateSigningSecret(t.Context(), hook.ID, hook.OwnerDid)
	require.NoError(t, err)
	require.NoError(t, repo.CheckSigningSecrets(t.Context()))

	repo.SetCipher(nil)
	require.Error(t, repo.CheckSigningSecrets(t.Context()))
	require.NoError(t, repo.DeleteTrigger(t.Context(), hook.ID, hook.OwnerDid))
	require.NoError(t, repo.CheckSigningSecrets(t.Context()))
}
