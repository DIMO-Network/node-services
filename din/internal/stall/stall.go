// Package stall ends the process when a call into the lake doesn't come back.
//
// DuckDB's calls into the Postgres catalog take no notice of a context's deadline. When
// the database is there but doesn't answer, or its host is gone without a word, such a
// call can hang for hours, and holds a connection that nobody else can take over. Only
// a new process gets out of it. It loses nothing: what wasn't committed is still in the
// WAL or is done again.
package stall

import (
	"time"

	zlog "github.com/rs/zerolog/log"
)

// Guard watches one piece of work.
type Guard struct {
	timer *time.Timer
	limit time.Duration
}

// Watch calls stalled, or ends the process where that is nil, unless the work reports
// Progress or is over (Stop) within limit. Set limit well over the work's own deadline.
func Watch(what string, limit time.Duration, stalled func(what string)) *Guard {
	if stalled == nil {
		stalled = func(what string) {
			zlog.Fatal().Str("work", what).Str("standing_still_for", limit.String()).
				Msg("din: a call into the lake hangs; exiting to restart")
		}
	}
	return &Guard{limit: limit, timer: time.AfterFunc(limit, func() { stalled(what) })}
}

// Progress starts the limit again.
func (g *Guard) Progress() {
	if g != nil {
		g.timer.Reset(g.limit)
	}
}

// Stop ends the watch.
func (g *Guard) Stop() { g.timer.Stop() }
