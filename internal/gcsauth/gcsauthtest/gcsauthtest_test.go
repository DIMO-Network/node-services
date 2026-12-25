package gcsauthtest

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// As the metadata server does: the same token with the same end, until the next one.
func TestTokens_TheSameUntilTheNext(t *testing.T) {
	tokens := NewTokens("a")
	first, err := tokens.Token()
	require.NoError(t, err)
	time.Sleep(5 * time.Millisecond)
	again, err := tokens.Token()
	require.NoError(t, err)
	assert.Equal(t, *first, *again)
	assert.InDelta(t, Lead.Seconds(), time.Until(first.Expiry).Seconds(), 5)

	tokens.Set("b")
	next, err := tokens.Token()
	require.NoError(t, err)
	assert.Equal(t, "b", next.AccessToken)
	assert.True(t, next.Expiry.After(first.Expiry))
	assert.Equal(t, "a", first.AccessToken, "what was handed out stays as it was")
}
