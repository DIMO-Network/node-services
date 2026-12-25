package migrations_test

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/db/migrations"
	"github.com/DIMO-Network/node-services/vt/tests"
	"github.com/stretchr/testify/require"
)

func TestRunGoose(t *testing.T) {
	tests.SetupTestContainer(t)
}

// Going back to the narrow column leaves every secret whole: it refuses while one
// doesn't fit.
func TestSigningSecretDown(t *testing.T) {
	tc := tests.SetupTestContainer(t)
	const plainID, encryptedID = "550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440001"
	plain, encrypted := strings.Repeat("ab", 32), strings.Repeat("cd", 92)
	for id, secret := range map[string]string{plainID: plain, encryptedID: encrypted} {
		_, err := tc.DB.ExecContext(t.Context(), `INSERT INTO vt.triggers (id, service, metric_name, condition, target_uri, status, owner_did, signing_secret)
			VALUES ($1, 'signals', 'vss.speed', 'true', 'https://a.example', 'enabled', 'did:dimo:a', $2)`, id, secret)
		require.NoError(t, err)
	}
	stored := func(id string) string {
		t.Helper()
		var s sql.NullString
		require.NoError(t, tc.DB.QueryRowContext(t.Context(), `SELECT signing_secret FROM vt.triggers WHERE id = $1`, id).Scan(&s))
		return s.String
	}

	err := migrations.RunGoose(t.Context(), []string{"down-to", "7"}, tc.Settings)
	require.ErrorContains(t, err, "1 webhooks have an encrypted signing secret")
	require.Equal(t, encrypted, stored(encryptedID))
	require.Equal(t, plain, stored(plainID))

	_, err = tc.DB.ExecContext(t.Context(), `UPDATE vt.triggers SET signing_secret = NULL WHERE length(signing_secret) > 64`)
	require.NoError(t, err)
	require.NoError(t, migrations.RunGoose(t.Context(), []string{"down-to", "7"}, tc.Settings))
	require.Equal(t, plain, stored(plainID))
	_, err = tc.DB.ExecContext(t.Context(), `UPDATE vt.triggers SET signing_secret = $1`, encrypted)
	require.Error(t, err)

	require.NoError(t, migrations.RunGoose(t.Context(), []string{"up"}, tc.Settings))
	require.Equal(t, plain, stored(plainID))
	_, err = tc.DB.ExecContext(t.Context(), `UPDATE vt.triggers SET signing_secret = $1`, encrypted)
	require.NoError(t, err)
}
