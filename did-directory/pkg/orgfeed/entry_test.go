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

// Every field that a redaction drops is refused in one, and a withheld opening has
// none of what vouched for its record.
func TestRedactionCarriesNoneOfWhatItDrops(t *testing.T) {
	c, _, _, _, _ := setup(t)
	opening := c.opening("did:dimo:car")
	for name, leak := range map[string]func(*Entry){
		"record":      func(e *Entry) { e.Record = opening.Record },
		"alg":         func(e *Entry) { e.Alg = opening.Alg },
		"sig":         func(e *Entry) { e.Sig = opening.Sig },
		"rkey":        func(e *Entry) { e.RKey = opening.RKey },
		"rev":         func(e *Entry) { e.Rev = opening.Rev },
		"committedBy": func(e *Entry) { e.CommittedBy = org },
		"approvedBy":  func(e *Entry) { e.ApprovedBy = []string{org} },
	} {
		e := FeedEntry(opening)
		require.NoError(t, checkRedaction(&e), name)
		leak(&e)
		assert.ErrorIs(t, checkRedaction(&e), ErrInvalid, name)
	}

	require.NotEmpty(t, opening.Alg)
	w := Withheld(&opening)
	assert.Empty(t, w.Alg)
	assert.Empty(t, w.Sig)
	assert.Empty(t, w.Record)
	assert.NotEmpty(t, opening.Alg, "the caller's commit stays whole")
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
