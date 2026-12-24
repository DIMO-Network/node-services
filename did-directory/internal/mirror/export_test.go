package mirror

import "time"

// ReplayBytesLeft is what the replays under way leave of their budget.
func (m *Mirror) ReplayBytesLeft() int64 { return m.bytes.left.Load() }

// LookUpWithoutAPlace is a plain read of a DID by a client that has no place left.
// It finds that out once until is closed, and other reads can join it before.
func (m *Mirror) LookUpWithoutAPlace(client, didStr string, until <-chan struct{}) {
	_, _, _ = m.lookups.Do(lookupKey(didStr, false), func() (any, error) {
		a := &answer{began: time.Now(), client: client, freed: make(chan struct{})}
		<-until
		return a, nil
	})
}
