package mirror

// ReplayBytesLeft is what the replays under way leave of the bytes for all.
func (m *Mirror) ReplayBytesLeft() int64 {
	m.limits.mu.Lock()
	defer m.limits.mu.Unlock()
	return maxReplayBytes - m.limits.taken.bytes
}
