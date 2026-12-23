package links

import (
	"context"
	"sync"
	"time"
)

// Recorder writes down what became of vehicles' events, in the background: the
// deliveries must not wait for the database.
type Recorder struct {
	Store *Store
	// NoGrantLimit is how long a node may find no grant for a vehicle before its
	// link is stopped.
	NoGrantLimit time.Duration

	mu   sync.Mutex
	last map[vehicleAt]bool // whether its last events were taken
}

type vehicleAt struct{ node, did string }

// Delivered is for deliver.Worker.Delivered.
func (r *Recorder) Delivered(node, did string) { r.put(node, did, true) }

// Refused is for deliver.Worker.Refused.
func (r *Recorder) Refused(node, did string) { r.put(node, did, false) }

func (r *Recorder) put(node, did string, taken bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last = map[vehicleAt]bool{}
	}
	r.last[vehicleAt{node, did}] = taken
}

// Flush writes what was heard since the last time. What fails is forgotten: the
// next events say it again.
func (r *Recorder) Flush(ctx context.Context) error {
	r.mu.Lock()
	last := r.last
	r.last = nil
	r.mu.Unlock()
	taken := map[string][]string{}
	var failed error
	for v, ok := range last {
		if ok {
			taken[v.node] = append(taken[v.node], v.did)
		} else if err := r.Store.GrantRefused(ctx, v.node, v.did, r.NoGrantLimit); err != nil {
			failed = err
		}
	}
	for node, dids := range taken {
		if err := r.Store.Delivered(ctx, node, dids); err != nil {
			failed = err
		}
	}
	return failed
}
