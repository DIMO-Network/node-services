package materializer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Decoding waits for a rebuild, so one that takes long makes the next one wait.
func TestMaybeRefreshRawTypes_LeavesTimeToDecode(t *testing.T) {
	m := &DuckLakeMaterializer{lastRawTypes: time.Now().Add(-16 * time.Minute), rawTypesTook: time.Minute}
	require.NoError(t, m.maybeRefreshRawTypes(t.Context(), 15*time.Minute))
	m.rawTypesTook = 40 * time.Second
	assert.Panics(t, func() { _ = m.maybeRefreshRawTypes(t.Context(), 15*time.Minute) }, "it is due, and there is no lake")
}
