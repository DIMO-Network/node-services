package mirror

// ReplayBytesLeft is what the replays under way leave of their budget.
func (m *Mirror) ReplayBytesLeft() int64 { return m.bytes.left.Load() }
