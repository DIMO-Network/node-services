package httpmw

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// MaxRetryAfter is the longest wait ParseRetryAfter takes from a server.
const MaxRetryAfter = time.Minute

// ParseRetryAfter reads a Retry-After header in seconds, from 1 to
// MaxRetryAfter. Anything else, an HTTP date included, is a second.
func ParseRetryAfter(header string) time.Duration {
	seconds, err := strconv.ParseInt(strings.TrimSpace(header), 10, 64)
	switch {
	case errors.Is(err, strconv.ErrRange) && seconds > 0:
		return MaxRetryAfter
	case err != nil:
		return time.Second
	}
	// Bounded as a number first: as a duration it could overflow.
	return time.Duration(min(max(1, seconds), int64(MaxRetryAfter/time.Second))) * time.Second
}
