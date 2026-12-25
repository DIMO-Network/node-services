package store

import (
	"errors"
	"fmt"
)

// ErrTooMany is a lookup's answer when there is more than it was asked to look at.
// What is left out could be a hold, so the question can't be answered then.
var ErrTooMany = errors.New("too many records")

// bounded is the one way a lookup of an authorization stops before it has seen
// everything (lookup_postgres.go, lookup_memory.go): read returns at most the
// number it gets, which is one more than limit, and when it returns that many,
// that is an error and never a shorter answer. TestLookupsHaveOneLimit keeps any
// other limit out of those files.
func bounded[T any](limit int, what string, read func(most int) ([]T, error)) ([]T, error) {
	out, err := read(limit + 1)
	if err != nil {
		return nil, err
	}
	if len(out) > limit {
		return nil, fmt.Errorf("%w: over %d %s", ErrTooMany, limit, what)
	}
	return out, nil
}
