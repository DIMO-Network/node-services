package control

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestControlVectorsUpToDate(t *testing.T) {
	got, err := GenerateVectors()
	require.NoError(t, err)
	raw, err := os.ReadFile("../../testdata/vectors/control.json")
	require.NoError(t, err)
	var want VectorFile
	require.NoError(t, json.Unmarshal(raw, &want))
	assert.Equal(t, want, got)
}

func TestControlVectorsCoverage(t *testing.T) {
	f, err := GenerateVectors()
	require.NoError(t, err)
	var eras []uint64
	var maxController int
	for _, c := range f.Cases {
		eras = append(eras, c.Opening.Era)
		maxController = max(maxController, len(c.Opening.Controller))
		assert.NoError(t, Verify(c.Commitment, c.Opening), c.Name)
	}
	assert.Contains(t, eras, uint64(0))
	assert.Contains(t, eras, uint64(1))
	assert.Contains(t, eras, uint64(1)<<40)
	assert.Equal(t, vectorMaxControllerLen, maxController)
}
