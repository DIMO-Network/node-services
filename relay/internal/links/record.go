package links

import (
	"context"
	"maps"
	"slices"
	"sync"
)

// Recorder writes down whose events were taken, in the background: the deliveries
// must not wait for the database.
type Recorder struct {
	Store *Store

	mu    sync.Mutex
	taken map[string]map[string]bool // by node, the vehicles' DIDs
}

// Delivered is for deliver.Worker.Delivered.
func (r *Recorder) Delivered(node, did string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.taken == nil {
		r.taken = map[string]map[string]bool{}
	}
	if r.taken[node] == nil {
		r.taken[node] = map[string]bool{}
	}
	r.taken[node][did] = true
}

// Flush writes what was heard since the last time. What fails is forgotten: the
// next events say it again.
func (r *Recorder) Flush(ctx context.Context) error {
	r.mu.Lock()
	taken := r.taken
	r.taken = nil
	r.mu.Unlock()
	var failed error
	for node, cars := range taken {
		if err := r.Store.Delivered(ctx, node, slices.Collect(maps.Keys(cars))); err != nil {
			failed = err
		}
	}
	return failed
}
