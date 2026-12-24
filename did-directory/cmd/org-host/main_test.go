package main

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost"
)

// Each setting gets to its own place. All of them differ here.
func TestOptions(t *testing.T) {
	assert.Equal(t, orghost.Options{
		RegisterPerMinute: 1, RegisterPerCallerPerMinute: 2, RegisterMaxPerDay: 3, RegisterAttemptsPerCallerPerMinute: 4,
		NodeRatePerSecond: 5, NodeBurst: 6, AllNodesRatePerSecond: 7, PageSize: 8, AuthorizeConcurrency: 9,
		Issuers: []string{"issuer"}, Admins: []string{"admin"}, FeedReaders: []string{"reader"}, IssuerAdmins: []string{"issuer-admin"}, StaticIssuer: "static",
	}, options(&orghost.Settings{
		RegisterRateLimitPerMinute: 1, RegisterRateLimitPerCallerPerMinute: 2, RegisterMaxPerDay: 3, RegisterAttemptsPerCallerPerMinute: 4,
		NodeRateLimitRPS: 5, NodeRateLimitBurst: 6, AllNodesRateLimitRPS: 7, PageSize: 8, AuthorizeConcurrency: 9,
		IssuerDIDs: []string{"issuer"}, AdminDIDs: []string{"admin"}, FeedReaderDIDs: []string{"reader"}, IssuerAdminDIDs: []string{"issuer-admin"}, IdentityIssuer: "static",
	}))
}
