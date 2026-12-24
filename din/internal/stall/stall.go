// Package stall ends the process when a call into the lake doesn't come back.
//
// DuckDB's calls into the Postgres catalog take no notice of a context's deadline. When
// the database is there but doesn't answer, or its host is gone without a word, such a
// call can hang for hours, and holds a connection that nobody else can take over. Only
// a new process gets out of it. It loses nothing: what wasn't committed is still in the
// WAL or is done again.
package stall

import (
	"sync/atomic"
	"time"

	zlog "github.com/rs/zerolog/log"
)

// Guard watches one piece of work.
type Guard struct {
	timer *time.Timer
	limit time.Duration
	last  atomic.Pointer[time.Time] // of progress
}

// Watch calls stalled, or ends the process where that is nil, unless the work reports
// Progress or is over (Stop) within limit. Set limit well over the work's own deadline.
func Watch(what string, limit time.Duration, stalled func(what string)) *Guard {
	g := &Guard{limit: limit}
	if stalled == nil {
		stalled = func(what string) {
			zlog.Fatal().Str("work", what).Str("standing_still_for", time.Since(*g.last.Load()).Round(time.Second).String()).
				Msg("din: a call into the lake hangs; exiting to restart")
		}
	}
	now := time.Now()
	g.last.Store(&now)
	g.timer = time.AfterFunc(limit, func() { stalled(what) })
	return g
}

// Progress starts the limit again.
func (g *Guard) Progress() {
	if g != nil {
		g.Allow(g.limit)
	}
}

// Allow is Progress before a piece that may take up to limit, until the next one.
func (g *Guard) Allow(limit time.Duration) {
	if g != nil {
		now := time.Now()
		g.last.Store(&now)
		g.timer.Reset(limit)
	}
}

// Stop ends the watch.
func (g *Guard) Stop() { g.timer.Stop() }
