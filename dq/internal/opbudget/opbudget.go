// Package opbudget carries one GraphQL operation's budget in its context.
// One operation can alias many root fields, which resolve concurrently; the
// signals data point, response cell (signals and events) and response size
// caps, and the cloud event payload cap, draw from this shared budget so
// they hold per operation, not per field. Code that finds no budget in its
// context (the fetch gRPC API, direct calls) applies its caps per call.
package opbudget

import (
	"context"
	"sync/atomic"
)

// Budget counts what one operation has spent so far.
type Budget struct {
	rows  atomic.Int64
	cells atomic.Int64
	bytes atomic.Int64
	// payload counts cloud event payload bytes, apart from the estimated
	// signals JSON in bytes: the two have different caps.
	payload atomic.Int64
}

type ctxKey struct{}

// With returns ctx carrying a new, empty budget.
func With(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKey{}, &Budget{})
}

// From returns the budget in ctx, or nil when there is none.
func From(ctx context.Context) *Budget {
	b, _ := ctx.Value(ctxKey{}).(*Budget)
	return b
}

// AddRows adds n data points and returns the operation's total.
func (b *Budget) AddRows(n int64) int64 { return b.rows.Add(n) }

// AddCells adds n response cells (time buckets × selected signal fields,
// nulls included) and returns the operation's total. Cells are counted apart
// from rows: every row fills one cell, so drawing both from one counter
// would charge a dense query twice.
func (b *Budget) AddCells(n int64) int64 { return b.cells.Add(n) }

// AddBytes adds n bytes of estimated response JSON and returns the
// operation's total.
func (b *Budget) AddBytes(n int64) int64 { return b.bytes.Add(n) }

// AddPayloadBytes adds n bytes of resolved cloud event payload (data and
// dataBase64) and returns the operation's total.
func (b *Budget) AddPayloadBytes(n int64) int64 { return b.payload.Add(n) }

// PayloadBytes returns the cloud event payload bytes the operation has
// resolved so far.
func (b *Budget) PayloadBytes() int64 { return b.payload.Load() }
