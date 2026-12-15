package exchange

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Era 0 is the genesis era, not a missing one: it must decode non-nil.
func TestOrgHostDecodesEraZero(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vehicle":"did:dimo:car","historical":{},"live":["command:unlock"],"era":0,"at":"2026-12-05T00:00:00Z"}`))
	}))
	t.Cleanup(srv.Close)
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	host := &OrgHost{BaseURL: srv.URL, Key: key, Identity: func(context.Context) (string, error) { return "identity", nil }}

	cov, err := host.Authorize(context.Background(), AuthorizeRequest{Vehicle: "did:dimo:car", Abilities: []string{"command:unlock"}})
	require.NoError(t, err)
	require.NotNil(t, cov.Era)
	assert.Equal(t, uint64(0), *cov.Era)
}
