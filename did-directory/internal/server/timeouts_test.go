package server

import (
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
)

// fasthttp treats a zero timeout as none, so a client trickling its request
// would hold a connection open forever.
func TestNew_ServerTimeouts(t *testing.T) {
	cfg := New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 100}, storetest.Memory(t), zerolog.Nop()).Config()
	assert.NotZero(t, cfg.ReadTimeout)
	assert.NotZero(t, cfg.WriteTimeout)
	assert.NotZero(t, cfg.IdleTimeout)
	assert.Equal(t, maxBodyBytes, cfg.BodyLimit)
}
