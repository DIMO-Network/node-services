package httpmw

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Busy is whether an org host's answer says to ask again after its Retry-After: the
// caller is over its rate (429), or other requests take its memory just now (503 with
// the code busy). Any other 503 is an outage.
func Busy(status int, body []byte) bool {
	var answer struct {
		Code string `json:"code"`
	}
	return status == http.StatusTooManyRequests ||
		status == http.StatusServiceUnavailable && json.Unmarshal(body, &answer) == nil && answer.Code == "busy"
}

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
