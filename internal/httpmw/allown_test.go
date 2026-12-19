package httpmw

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestKeyedLimiterAllowN(t *testing.T) {
	l := NewKeyedLimiter(10, 100, 1000)
	now := time.Unix(1_000_000, 0)

	require.True(t, l.AllowN("a", now, 60))
	require.False(t, l.AllowN("a", now, 60), "only 40 tokens are left")
	require.True(t, l.AllowN("a", now, 40), "a refused charge spent nothing")
	require.True(t, l.AllowN("b", now, 100), "another key has its own bucket")
	require.True(t, l.AllowN("a", now.Add(time.Second), 10), "10 tokens refill in a second")
	require.False(t, l.AllowN("a", now.Add(time.Second), 1))
	require.False(t, l.AllowN("c", now, 101), "more than the burst can never pass")
}

func TestKeyedLimiterAllowNAfter(t *testing.T) {
	l := NewKeyedLimiter(10, 100, 1000)
	now := time.Unix(1_000_000, 0)

	ok, wait := l.AllowNAfter("a", now, 100)
	require.True(t, ok)
	require.Zero(t, wait)

	ok, wait = l.AllowNAfter("a", now, 50)
	require.False(t, ok)
	require.Equal(t, 5*time.Second, wait, "50 tokens at 10/s")

	ok, wait = l.AllowNAfter("a", now.Add(2*time.Second), 50)
	require.False(t, ok)
	require.Equal(t, 3*time.Second, wait, "20 tokens refilled")

	ok, wait = l.AllowNAfter("a", now, 101)
	require.False(t, ok)
	require.Negative(t, wait, "a batch above the burst never passes")
}

// Allow keeps spending one token against the clock the limiter was built with.
func TestKeyedLimiterAllowUnchanged(t *testing.T) {
	l := NewKeyedLimiter(1, 2, 1000)
	now := time.Unix(1_000_000, 0)
	l.now = func() time.Time { return now }
	require.True(t, l.Allow("k"))
	require.True(t, l.Allow("k"))
	require.False(t, l.Allow("k"))
	now = now.Add(time.Second)
	require.True(t, l.Allow("k"))
}
