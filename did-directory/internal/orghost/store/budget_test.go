package store

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What requests take is counted for all, for the large ones and for their caller,
// until it is given back, in part once they are answered.
func TestMemory(t *testing.T) {
	const mib = 1 << 20
	m := &Memory{All: 10 * mib, Large: 8 * mib, Each: 5 * mib}
	request := func(caller string, n int) (*Budget, error) {
		b := &Budget{Bytes: 100 * mib, Memory: m}
		ctx := WithBudget(t.Context(), b)
		SetCaller(ctx, caller)
		return b, spend(ctx, n-recordOverhead)
	}
	a, err := request("a", 4*mib)
	require.NoError(t, err)
	a2, err := request("a", 2*mib)
	require.ErrorIs(t, err, ErrBusy, "more than one caller's part")
	require.NoError(t, a2.Close())
	b, err := request("b", 4*mib)
	require.NoError(t, err)
	c, err := request("c", mib)
	require.ErrorIs(t, err, ErrBusy, "more than large ones have")
	require.NoError(t, c.Close())
	c, err = request("c", SmallRequest)
	require.NoError(t, err)

	a.Answered(mib)
	assert.EqualValues(t, mib, m.each["a"])
	assert.EqualValues(t, 5*mib, m.large)
	a.Answered(2 * mib) // no more than it had
	assert.EqualValues(t, mib, m.each["a"])
	b.Answered(100)
	assert.EqualValues(t, mib, m.large, "it is no large one any more")
	assert.EqualValues(t, mib+100+SmallRequest, m.all)
	other := &Memory{All: mib, Large: mib}
	d, err := request("d", mib)
	require.NoError(t, err)
	ctx := WithBudget(t.Context(), d)
	SetMemory(ctx, other)
	assert.EqualValues(t, mib+100+SmallRequest, m.all, "what it held here it holds no more")
	require.NoError(t, spend(ctx, 1000-recordOverhead))
	assert.EqualValues(t, 1000, other.all)
	require.NoError(t, d.Close())
	assert.Zero(t, other.all)
	for _, b := range []*Budget{a, b, c} {
		require.NoError(t, b.Close())
	}
	assert.Zero(t, m.all)
	assert.Zero(t, m.large)
	assert.Empty(t, m.each)
}
