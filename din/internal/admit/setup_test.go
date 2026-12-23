package admit

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

// New wires the bounds, a key cache and one org-host client that keeps
// enough idle connections for concurrent admissions.
func TestNew_Wiring(t *testing.T) {
	der, err := x509.MarshalECPrivateKey(newKey(t))
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600))

	a, err := New(Config{
		OrgHostURL: "https://orgs.example", DirectoryURL: "https://dir.example", DauthURL: "https://dauth.example",
		DID: "did:dimo:din", KeyFile: keyFile, GrantTTL: time.Minute,
		MaxEventAge: time.Hour, TimeSkew: time.Minute, MaxEvents: 10, KeyTTL: 30 * time.Second,
	})
	require.NoError(t, err)
	assert.Equal(t, time.Hour, a.MaxEventAge)
	assert.Equal(t, time.Minute, a.TimeSkew)
	assert.Equal(t, 10, a.MaxEvents)
	require.IsType(t, &KeyCache{}, a.Keys)
	require.NotNil(t, a.Upstream)
	assert.Equal(t, rate.Limit(UpstreamRate), a.Upstream.global.Limit())
	assert.Equal(t, UpstreamBurst, a.Upstream.global.Burst())
	assert.Equal(t, rate.Limit(SourceRate), a.Upstream.sources.limit)
	assert.Equal(t, SourceBurst, a.Upstream.sources.burst)
	assert.Same(t, a.Upstream, a.Keys.(*KeyCache).upstream, "directory and org host calls share one pacer")

	host, ok := a.Authorizer.(*OrgHost)
	require.True(t, ok)
	require.NotNil(t, host.HTTP)
	require.NotNil(t, host.Turn)
	require.NoError(t, host.Turn(withSource(t.Context(), relay)))
	assert.Less(t, a.Upstream.sources.get(relay).Tokens(), float64(SourceBurst), "a retry is the relay's to pay")
	assert.Less(t, a.Upstream.global.Tokens(), float64(UpstreamBurst))
	tr, ok := host.HTTP.Transport.(*http.Transport)
	require.True(t, ok)
	assert.Equal(t, 16, tr.MaxIdleConnsPerHost)
	assert.Same(t, orgHostClient, host.HTTP, "every org host call shares one client")
}
