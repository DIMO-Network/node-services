package store

import "time"

// SetIdleTimeout replaces idleTimeout for a store that is not in use yet, so
// that a test need not wait that long.
func (s *PostgresStore) SetIdleTimeout(d time.Duration) { s.idleTimeout = d }
