package odrl

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestODRLVectorsUpToDate(t *testing.T) {
	got, err := GenerateVectors()
	require.NoError(t, err)
	raw, err := os.ReadFile("../../testdata/vectors/odrl.json")
	require.NoError(t, err)
	var want VectorFile
	require.NoError(t, json.Unmarshal(raw, &want))
	// RawMessage compares bytes, so compare the policies as JSON values.
	require.Len(t, want.Cases, len(got.Cases))
	for i := range got.Cases {
		assert.JSONEq(t, string(want.Cases[i].ODRL), string(got.Cases[i].ODRL), got.Cases[i].Name)
		got.Cases[i].ODRL, want.Cases[i].ODRL = nil, nil
	}
	assert.Equal(t, want, got)
}

func TestODRLVectorsRoundTrip(t *testing.T) {
	f, err := GenerateVectors()
	require.NoError(t, err)
	for _, c := range f.Cases {
		rec, uid, _, err := Unmarshal(c.ODRL)
		require.NoError(t, err, c.Name)
		assert.Equal(t, c.URI, uid, c.Name)
		assert.Equal(t, c.Record, rec, c.Name)
	}
}
