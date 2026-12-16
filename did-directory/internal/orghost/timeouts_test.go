package orghost

import (
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/stretchr/testify/assert"
)

// fasthttp treats a zero timeout as none, so a client trickling its request
// would hold a connection open forever.
func TestNew_ServerTimeouts(t *testing.T) {
	cfg := newHost(t, store.NewMemoryStore()).app.Config()
	assert.NotZero(t, cfg.ReadTimeout)
	assert.NotZero(t, cfg.WriteTimeout)
	assert.NotZero(t, cfg.IdleTimeout)
	assert.Equal(t, maxBodyBytes, cfg.BodyLimit)
}
