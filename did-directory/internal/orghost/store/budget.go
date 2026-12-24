package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
)

// Anybody may write records that a request then has to look at, and all of them
// together must not cost more time and memory than there is. So a request has a
// Budget, all requests together a Memory, and a list ends its page early
// (MaxPageBytes). What is past the first two is an error, ErrTooMany or ErrBusy:
// what is left out could decide, so there is no answer without it.

// ErrBusy is for a request that needs more memory than others leave it just now.
var ErrBusy = errors.New("busy with other large requests")

// Budget is what may still be read for one request.
type Budget struct {
	// Bytes is the size of all records read, but for those of a list's page.
	Bytes int
	// Histories is the number of roles and memberships. Each of them is judged by
	// its earlier versions too, which takes a read of its own.
	Histories int
	// Memory is what the request shares with others; nil is without limit.
	Memory *Memory

	held, large, pages int
}

// Memory is how much requests may hold together of what they read, in bytes. What a
// request read counts until Close, as if it kept all of it.
type Memory struct {
	// All is for all of them, and Large for those that read more than SmallRequest,
	// so that they leave room for the others.
	All, Large int64

	all, large atomic.Int64
}

// SmallRequest is what a request may read without being a large one.
const SmallRequest = 128 << 10

// recordOverhead is what a record takes beside its own bytes, about.
const recordOverhead = 1 << 10

type budgetKey struct{}

// WithBudget makes b the limit of what is read with the context, by one goroutine
// at a time. Without one there is no limit. b has to be closed.
func WithBudget(ctx context.Context, b *Budget) context.Context {
	return context.WithValue(ctx, budgetKey{}, b)
}

// SetBudget is WithBudget for a context that values are set on, such as fasthttp's,
// which closes them once the response is sent.
func SetBudget(set func(key, value any), b *Budget) { set(budgetKey{}, b) }

// Close gives back what the request holds.
func (b *Budget) Close() error {
	if b.Memory != nil {
		b.Memory.all.Add(-int64(b.held))
		b.Memory.large.Add(-int64(b.large))
	}
	b.held, b.large = 0, 0
	return nil
}

// hold counts n more bytes that the request has in memory.
func (b *Budget) hold(n int) error {
	if b.Memory == nil {
		return nil
	}
	b.held += n
	if b.Memory.all.Add(int64(n)) > b.Memory.All {
		return ErrBusy
	}
	if b.held <= SmallRequest {
		return nil
	}
	more := b.held - b.large
	b.large = b.held
	if b.Memory.large.Add(int64(more)) > b.Memory.Large {
		return ErrBusy
	}
	return nil
}

// letGo is hold's opposite.
func (b *Budget) letGo(n int) {
	if b.Memory == nil {
		return
	}
	b.held -= n
	b.Memory.all.Add(-int64(n))
	if over := b.large - b.held; b.large > 0 && over > 0 {
		b.large -= over
		b.Memory.large.Add(-int64(over))
	}
}

// spend is called with the size of each record that is read.
func spend(ctx context.Context, record int) error {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil {
		return nil
	}
	record += recordOverhead
	if b.Bytes -= record; b.Bytes < 0 {
		return fmt.Errorf("%w: they are too large together", ErrTooMany)
	}
	return b.hold(record)
}

// spendText is spend for a value out of a record that is kept by itself.
func spendText(ctx context.Context, v string) error {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil {
		return nil
	}
	if b.Bytes -= len(v); b.Bytes < 0 {
		return fmt.Errorf("%w: they are too large together", ErrTooMany)
	}
	return b.hold(len(v))
}

// MaxPageBytes is where a page of a list ends before its limit: it has no more than
// that, or one record. So a page may be short, and only an empty one is the end.
const MaxPageBytes = 4 << 20

// maxPageRecords is the same in records, for the lists without a limit of their
// caller's.
const maxPageRecords = 1000

// Place is where a list by org and seq goes on: after the record that is there.
type Place struct {
	Org string
	Seq int64
}

// page is a list's page as it is read. It counts for Memory, and not for Bytes,
// since a list may read on for as long as it finds nothing that its reader may see.
type page struct {
	budget *Budget
	bytes  int
	full   bool
}

// newPage begins a page. Of those before it no more is kept than one answer has.
func newPage(ctx context.Context) *page {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b != nil && b.pages > MaxPageBytes {
		b.letGo(b.pages - MaxPageBytes)
		b.pages = MaxPageBytes
	}
	return &page{budget: b}
}

// add is whether a record of n bytes still belongs to the page.
func (p *page) add(n int) (bool, error) {
	n += recordOverhead
	if p.bytes > 0 && p.bytes+n > MaxPageBytes {
		p.full = true
		return false, nil
	}
	p.bytes += n
	if p.budget == nil {
		return true, nil
	}
	p.budget.pages += n
	return true, p.budget.hold(n)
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

// pageOf is a list's page for the memory store.
func pageOf[T any](ctx context.Context, all []T, size func(T) int) (out []T, more bool, err error) {
	p := newPage(ctx)
	for i := range all {
		ok, err := p.add(size(all[i]))
		if err != nil {
			return nil, false, err
		}
		if !ok {
			return all[:i], true, nil
		}
	}
	return all, false, nil
}
