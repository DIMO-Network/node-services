package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/relay/internal/worldtest"
)

const contract = "0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF"

func pemKey(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func settings(t *testing.T) Settings {
	t.Helper()
	return Settings{
		BaseURL: "https://node-relay.example/", RelayDID: worldtest.DID("relay"), SigningKey: pemKey(t, elliptic.P256()), DatabaseURL: "postgres://x", KafkaBrokers: []string{"k:9092"},
		NodeControlURL: "http://nc:8082", IdentityURL: "https://identity.example/query", DirectoryURL: "https://directory.example", OrgHostURL: "https://org.example",
		DauthURL: "https://dauth.example", SessionIssuer: "https://auth.example", SessionJWKSURL: "https://auth.example/keys", SessionClient: "node-relay",
		ChainID: 137, VehicleAddress: contract, MaxPerNode: 1000, MaxTotal: 5000,
	}
}

func TestSettings_Check(t *testing.T) {
	s := settings(t)
	_, err := s.Check()
	require.NoError(t, err)
	assert.Equal(t, "https://node-relay.example", s.BaseURL)
	assert.Equal(t, "https://dauth.example/signin", s.DauthIssuer)
	assert.Equal(t, "https://dauth.example/signin/keys", s.DauthJWKSURL)

	other := pemKey(t, elliptic.P384())
	for want, change := range map[string]func(*Settings){
		"RELAY_DID \"did:dimo:placeholder\"":          func(s *Settings) { s.RelayDID = "did:dimo:placeholder" },
		"RELAY_DID \"did:dimo:PLACEHOLDERPLACEHOLDER": func(s *Settings) { s.RelayDID = "did:dimo:PLACEHOLDERPLACEHOLDER" },
		"RELAY_DID \"\"":           func(s *Settings) { s.RelayDID = "" },
		"SIGNING_KEY: not a PEM":   func(s *Settings) { s.SigningKey = "hunter2" },
		"SIGNING_KEY: not a P-256": func(s *Settings) { s.SigningKey = other },
		"DATABASE_URL":             func(s *Settings) { s.DatabaseURL = "" },
		"KAFKA_BROKERS":            func(s *Settings) { s.KafkaBrokers = nil },
		"BASE_URL":                 func(s *Settings) { s.BaseURL = "node-relay.example" },
		"ORG_HOST_URL":             func(s *Settings) { s.OrgHostURL = "" },
		"SESSION_CLIENT_ID":        func(s *Settings) { s.SessionClient = "" },
		"CHAIN_ID":                 func(s *Settings) { s.ChainID = 0 },
		"VEHICLE_NFT_ADDRESS":      func(s *Settings) { s.VehicleAddress = "0x0" },
		"MAX_VEHICLES_PER_NODE":    func(s *Settings) { s.MaxPerNode = 1201 },
	} {
		s := settings(t)
		change(&s)
		_, err := s.Check()
		require.ErrorContains(t, err, want)
		assert.NotContains(t, err.Error(), "hunter2")
		assert.NotContains(t, err.Error(), "BEGIN")
	}
}
