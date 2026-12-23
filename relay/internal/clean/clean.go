// Package clean makes text that a node, DNS or another party chose safe to log.
package clean

import "strconv"

// maxLen is how much of a foreign string is worth keeping.
const maxLen = 200

// Text caps s and escapes everything that is not printable ASCII, so it cannot
// forge a log line, reorder one, or fill the log.
func Text(s string) string {
	if len(s) > maxLen {
		s = s[:maxLen] + "..."
	}
	q := strconv.QuoteToASCII(s)
	return q[1 : len(q)-1]
}

// Error is err with its text cleaned. errors.Is and As still see err.
func Error(err error) error {
	if err == nil {
		return nil
	}
	return &cleaned{err}
}

type cleaned struct{ err error }

func (c *cleaned) Error() string { return Text(c.err.Error()) }
func (c *cleaned) Unwrap() error { return c.err }
