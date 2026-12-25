package e2e_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/vt/internal/app"
	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// A vt that stored signing secrets as they are gets a key to encrypt them with.
// Every webhook goes on being signed with the secret that its owner has.
//
// Not parallel: no other vt may start on this database without the key while
// encrypted secrets are in it.
func TestSigningSecretsGetEncrypted(t *testing.T) {
	const car = "did:dimo:vehsecrets"
	without := startNode(t)
	owner := without.owner(time.Now().Add(-time.Hour))
	old := without.webhook(owner, "vss.speed", "value > 0", "/old", car)

	var settings config.Settings
	with := startNode(t, func(s *config.Settings) {
		s.SigningSecretKeyHex = strings.Repeat("5a", 32)
		settings = *s
	})
	added := with.webhook(owner, "vss.speed", "value > 0", "/new", car)
	t.Cleanup(func() {
		for _, id := range []string{old.ID, added.ID} {
			_, err := without.tc.Postgres.DB.Exec(`DELETE FROM vt.vehicle_subscriptions WHERE trigger_id = $1`, id)
			require.NoError(t, err)
			_, err = without.tc.Postgres.DB.Exec(`DELETE FROM vt.triggers WHERE id = $1`, id)
			require.NoError(t, err)
		}
	})
	stored := func(id string) (s string) {
		t.Helper()
		require.NoError(t, without.tc.Postgres.DB.QueryRow(`SELECT signing_secret FROM vt.triggers WHERE id = $1`, id).Scan(&s))
		return s
	}
	// at has the endpoints: a webhook goes on calling the one it was made with.
	wantSigned := func(at *node, path, secret string) {
		t.Helper()
		settle()
		before := at.called(path)
		with.send(car, vss.SignalData{Name: "speed", Timestamp: time.Now(), ValueNumber: 5})
		require.Eventually(t, func() bool { return at.called(path) > before }, 10*time.Second, 10*time.Millisecond)
		at.mu.Lock()
		call := at.last[path]
		at.mu.Unlock()
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(call.header.Get("X-DIMO-Timestamp") + "." + call.body))
		require.Equal(t, hex.EncodeToString(mac.Sum(nil)), call.header.Get("X-DIMO-Signature"), path)
	}

	require.Equal(t, old.SigningSecret, stored(old.ID))
	wantSigned(without, "/old", old.SigningSecret)
	require.Len(t, added.SigningSecret, 64)
	require.Len(t, stored(added.ID), 184)
	wantSigned(with, "/new", added.SigningSecret)

	for path, hook := range map[string]struct {
		id string
		at *node
	}{"/old": {old.ID, without}, "/new": {added.ID, with}} {
		var rotated struct{ SigningSecret string }
		require.NoError(t, json.Unmarshal([]byte(with.api(owner, http.MethodPost, "/v1/webhooks/"+hook.id+"/rotate-secret", nil)), &rotated))
		require.Len(t, rotated.SigningSecret, 64)
		require.Len(t, stored(hook.id), 184)
		wantSigned(hook.at, path, rotated.SigningSecret)
	}

	for key, reason := range map[string]string{"": "SIGNING_SECRET_KEY_HEX is not set", strings.Repeat("77", 32): "is SIGNING_SECRET_KEY_HEX wrong?"} {
		settings.SigningSecretKeyHex = key
		_, err := app.CreateServers(t.Context(), &settings, zerolog.Nop())
		require.ErrorContains(t, err, "2 of ")
		require.ErrorContains(t, err, reason)
	}
}
