package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
)

// Anybody may write records that a request then has to look at, and all of them
// together must not cost more time and memory than there is. So a request has a
// Budget, all requests together a Memory, and a list ends its page early
// (MaxPageBytes). What is past the first two is an error, ErrTooMany or ErrBusy:
// what is left out could decide, so there is no answer without it.

// ErrBusy is for a request that needs more memory than others leave it just now.
var ErrBusy = errors.New("busy with other large requests")

// Budget is what may still be read for one request, or for one part of it (Share,
// Unkept).
type Budget struct {
	// Bytes is the size of all records read, but for those of a list's page.
	Bytes int
	// Histories is the number of roles and memberships. Each of them is judged by
	// its earlier versions too, which takes a read of its own.
	Histories int
	// Memory is what the request shares with others; nil is without limit.
	Memory *Memory

	held, large, pages int
	caller             string
	pace               *Pace
	orgs               map[string]bool // that are here (onceThere)
}

// Memory is how much requests may hold together of what they read, in bytes. What a
// request read counts until it is Answered, as if it kept all of it.
type Memory struct {
	// All is for all of them, and Large for those that read more than SmallRequest,
	// so that they leave room for the others.
	All, Large int64
	// Each is for all requests of one caller (SetCaller), 0 for no limit.
	Each int64

	mu         sync.Mutex
	all, large int64
	each       map[string]int64
}

// take counts all and large more bytes, or fewer, for caller, and is whether that
// is within the limits.
func (m *Memory) take(caller string, all, large int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.all += int64(all)
	m.large += int64(large)
	var each int64
	if m.Each > 0 && caller != "" {
		if m.each == nil {
			m.each = map[string]int64{}
		}
		if each = m.each[caller] + int64(all); each == 0 {
			delete(m.each, caller)
		} else {
			m.each[caller] = each
		}
	}
	return m.all <= m.All && (large <= 0 || m.large <= m.Large) && each <= m.Each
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

// SetCaller says whose the request of ctx is, for Memory's Each. Nothing has been
// read for it yet.
func SetCaller(ctx context.Context, caller string) {
	if b, _ := ctx.Value(budgetKey{}).(*Budget); b != nil {
		b.caller = caller
	}
}

// SetMemory has the request of ctx share m with others, and no more what it did.
// Nothing that was read for it before is kept.
func SetMemory(ctx context.Context, m *Memory) {
	if b, _ := ctx.Value(budgetKey{}).(*Budget); b != nil {
		b.letGo(b.held)
		b.Memory = m
	}
}

// Pace is for a request that must not hold up others by how much it reads, which it only
// finds out as it goes. Once it has made Statements statements, or read Bytes, it waits
// for its Turn before the next one. Parts of the request, and what it reads Aside, count
// together, and what they give back to the Budget counts all the same.
type Pace struct {
	Statements, Bytes int
	// Turn is called once. Its error is that of every read from then on.
	Turn func() error

	statements, bytes int
	asked             bool
	err               error
}

// Made is what the request has read so far.
func (p *Pace) Made() (statements, bytes int) { return p.statements, p.bytes }

// SetPace has the request of ctx keep to p. It has a budget.
func SetPace(ctx context.Context, p *Pace) {
	if b, _ := ctx.Value(budgetKey{}).(*Budget); b != nil {
		b.pace = p
	}
}

// step comes before each statement.
func step(ctx context.Context) error {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil || b.pace == nil {
		return nil
	}
	p := b.pace
	if !p.asked && (p.statements >= p.Statements || p.bytes >= p.Bytes) {
		p.asked, p.err = true, p.Turn()
	}
	if p.err == nil {
		p.statements++
	}
	return p.err
}

// Share leaves the request the n-th part of what it may still read, until done, which
// returns what is left of the other parts and of this one. So who may have written
// what one part is spent on takes nothing from the others.
func Share(ctx context.Context, n int) (done func()) {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil || n <= 1 {
		return func() {}
	}
	bytes, histories := b.Bytes-b.Bytes/n, b.Histories-b.Histories/n
	b.Bytes, b.Histories = b.Bytes/n, b.Histories/n
	return func() { b.Bytes, b.Histories = bytes+max(0, b.Bytes), histories+max(0, b.Histories) }
}

// Unkept is for reads of which nothing is kept: done gives back what they took of the
// budget and of the memory. So a record of a list can be judged, and how many records
// there are doesn't decide whether there is an answer; and so a question can look in
// one place after another. Whoever uses it has to know how often that is.
func Unkept(ctx context.Context) (done func()) {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil {
		return func() {}
	}
	bytes, histories, held := b.Bytes, b.Histories, b.held
	return func() {
		b.Bytes, b.Histories = bytes, histories
		b.letGo(b.held - held)
	}
}

// Aside is ctx for reads that the answer doesn't depend on. They have as much of their
// own to read as the request has left now, and take none of it. done ends them.
func Aside(ctx context.Context) (aside context.Context, done func()) {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil {
		return ctx, func() {}
	}
	a := &Budget{Bytes: b.Bytes, Histories: b.Histories, Memory: b.Memory, caller: b.caller, pace: b.pace}
	return WithBudget(ctx, a), func() { _ = a.Close() }
}

// onceThere is look, but for an org that the request of ctx found already.
func onceThere(ctx context.Context, org string, look func() error) error {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil || !b.orgs[org] {
		if err := look(); err != nil || b == nil {
			return err
		}
		if b.orgs == nil {
			b.orgs = map[string]bool{}
		}
		b.orgs[org] = true
	}
	return nil
}

// Answered leaves the request what its answer takes, until Close.
func (b *Budget) Answered(answer int) { b.letGo(max(0, b.held-answer)) }

// Close gives back what the request holds.
func (b *Budget) Close() error { b.letGo(b.held); return nil }

// hold counts n more bytes that the request has in memory.
func (b *Budget) hold(n int) error {
	if b.Memory == nil {
		return nil
	}
	b.held += n
	if !b.Memory.take(b.caller, n, b.enlarge()) {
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
	b.Memory.take(b.caller, -n, b.enlarge())
}

// enlarge is by how much what the request has as a large one changed.
func (b *Budget) enlarge() int {
	before := b.large
	if b.large = 0; b.held > SmallRequest {
		b.large = b.held
	}
	return b.large - before
}

// spend is called with the size of each record that is read.
func spend(ctx context.Context, record int) error {
	b, _ := ctx.Value(budgetKey{}).(*Budget)
	if b == nil {
		return nil
	}
	record += recordOverhead
	if b.pace != nil {
		b.pace.bytes += record
		if err := ctx.Err(); err != nil { // the time for it is over
			return err
		}
	}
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
