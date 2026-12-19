package opbudget

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Payload bytes are a counter of their own, summed safely across the
// concurrently resolving root fields of one operation.
func TestAddPayloadBytes(t *testing.T) {
	b := From(With(context.Background()))
	require.NotNil(t, b)

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { b.AddPayloadBytes(1000) })
	}
	wg.Wait()
	require.Equal(t, int64(50_000), b.AddPayloadBytes(0))
	require.Equal(t, int64(50_000), b.PayloadBytes())

	// The other counters are untouched.
	require.Equal(t, int64(0), b.AddRows(0))
	require.Equal(t, int64(0), b.AddCells(0))
	require.Equal(t, int64(0), b.AddBytes(0))
}

func TestFromWithoutBudget(t *testing.T) {
	require.Nil(t, From(context.Background()))
}
