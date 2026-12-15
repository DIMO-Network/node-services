package orgfeed

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedactionCarriesOnlyItsPlace(t *testing.T) {
	c, _, _, _, _ := setup(t)
	c.add("a")
	b, err := json.Marshal(FeedEntry(c.opening("did:dimo:car")))
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	assert.ElementsMatch(t, []string{"did", "seq", "prev", "collection", "cid", "redacted"}, slices.Collect(maps.Keys(m)))
	var back Entry
	require.NoError(t, json.Unmarshal(b, &back))
	assert.True(t, back.Redacted)
	assert.NoError(t, checkRedaction(&back))
}

func TestSignedEntryEncodesAsTheCommit(t *testing.T) {
	c, _, _, _, _ := setup(t)
	pub := c.publicOpening("did:dimo:car")
	want, err := json.Marshal(pub)
	require.NoError(t, err)
	got, err := json.Marshal(FeedEntry(pub))
	require.NoError(t, err)
	assert.JSONEq(t, string(want), string(got))
}
