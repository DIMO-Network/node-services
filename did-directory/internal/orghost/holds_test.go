package orghost

import (
	"encoding/json"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A stored claim over a car that this version can't read is nobody's hold, and
// not an error for the others who ask about the car.
func TestHoldsOf_SkipsWhatItCannotRead(t *testing.T) {
	good := delegationRecord("did:dimo:org", map[string]any{
		"permission":     []map[string]any{permission("did:dimo:car", "dimo:command.lock")},
		"dimo:exclusive": []string{"dimo:command.lock"},
	})
	_, err := odrl.Decode(must(json.Marshal(good)))
	require.NoError(t, err)
	holds, err := holdsOf([]store.Stored{{URI: "bad", Record: json.RawMessage(`{"permission":7,"dimo:exclusive":["x"]}`)}, {URI: "good", Record: must(json.Marshal(good))}}, day(5))
	require.NoError(t, err)
	require.Len(t, holds, 1)
	assert.Equal(t, "good", holds[0].URI)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
