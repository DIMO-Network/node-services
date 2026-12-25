package ingest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTimeCode(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	for d, want := range map[time.Duration]Code{
		0: "", TimeSkew: "", TimeSkew + 1: CodeTimeAhead, -MaxEventAge: "", -MaxEventAge - 1: CodeTimeOld,
	} {
		assert.Equal(t, want, TimeCode(now.Add(d), now), d)
	}
	assert.Equal(t, CodeTimeOld, TimeCode(time.Time{}, now))
}

func TestStoredTime(t *testing.T) {
	at := time.Date(2026, 12, 23, 1, 0, 0, 1_999_999, time.FixedZone("CET", 3600))
	want := time.Date(2026, 12, 23, 0, 0, 0, 1_000_000, time.UTC)
	assert.Equal(t, want, StoredTime(at))
	assert.Equal(t, want, StoredTime(want))
}

func TestMarshal_IsBounded(t *testing.T) {
	refused := make([]Refused, MaxListed+1)
	id := strings.Repeat("\x01", 5000) // six bytes each in JSON
	for i := range refused {
		refused[i] = Refused{i, id, CodeMalformed}
	}
	b, err := Marshal(strings.Repeat("é", 5000), refused)
	require.NoError(t, err)
	assert.Less(t, len(b), MaxAnswerBytes)
	var got Refusals
	require.NoError(t, json.Unmarshal(b, &got))
	assert.Len(t, got.Refused, MaxListed)
	assert.True(t, got.Truncated)
	assert.True(t, SameID(got.Refused[0].ID, id))
	assert.False(t, SameID("", id))
}

func TestIsRefusals(t *testing.T) {
	assert.True(t, IsRefusals(RefusalsType))
	assert.True(t, IsRefusals(RefusalsType+"; charset=utf-8"))
	for _, s := range []string{"", "*/*", "application/json", "text/plain; charset=utf-8"} {
		assert.False(t, IsRefusals(s), s)
	}
}
