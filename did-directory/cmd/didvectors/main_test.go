package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Regenerating every vector file gives the committed bytes. The SDK syncs
// these files and checks its own encodings against them, so a change to a
// generator must come with the regenerated file (go run ./cmd/didvectors).
func TestVectorsGolden(t *testing.T) {
	for _, f := range files {
		t.Run(f.path, func(t *testing.T) {
			want, err := os.ReadFile(filepath.Join("..", "..", f.path))
			require.NoError(t, err)
			got, err := render(f)
			require.NoError(t, err)
			assert.Equal(t, string(want), string(got))
		})
	}
}
