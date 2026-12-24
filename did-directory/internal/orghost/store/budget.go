package store

import (
	"context"
	"fmt"
	"math"
)

// Budget is what may still be read for one question. Anybody may write records
// that a question then has to look at, and all of them together must not cost more
// time and memory than there is. Past it a read is ErrTooMany: what is left out
// could decide, so the question has no answer then.
type Budget struct {
	// Bytes is the size of all records read.
	Bytes int
	// Histories is the number of roles and memberships. Each of them is judged by
	// its earlier versions too, which takes a read of its own.
	Histories int
}

type budgetKey struct{}

// WithBudget makes b the limit of what is read with the context, by one goroutine
// at a time. Without one there is no limit.
func WithBudget(ctx context.Context, b Budget) context.Context {
	return context.WithValue(ctx, budgetKey{}, &b)
}

// spend is called with the size of each record that is read.
func spend(ctx context.Context, record int) error {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil {
		return nil
	}
	if b.Bytes -= record; b.Bytes < 0 {
		return fmt.Errorf("%w: they are too large together", ErrTooMany)
	}
	return nil
}

// withHistory is bounded for records whose history is read next. Too many take
// nothing from the budget, so that others' can still be read.
func withHistory(ctx context.Context, read func(limit int) ([]Stored, error)) ([]Stored, error) {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil {
		return read(math.MaxInt32)
	}
	out, err := read(b.Histories)
	b.Histories -= len(out)
	return out, err
}

// spendAll is spend for the memory store, which has them all in memory already.
func spendAll(ctx context.Context, sts []Stored) ([]Stored, error) {
	for i := range sts {
		if err := spend(ctx, len(sts[i].Record)); err != nil {
			return nil, err
		}
	}
	return sts, nil
}
