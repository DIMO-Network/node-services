package links

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/relay/internal/deliver"
	"github.com/DIMO-Network/node-services/relay/internal/metrics"
	"github.com/DIMO-Network/node-services/relay/internal/nodes"
)

// How old what the relay knows may be before it stops sending altogether.
const (
	MaxCheckAge  = 60 * time.Minute // the last complete owner pass, address check or grant pass
	MaxReloadAge = 5 * time.Minute  // the last time this pod read the links
	// StartCheckAge is the same for a pod that starts: longer than from one check to
	// the next. After a time without any pod it sends nothing until all are done.
	StartCheckAge = 15 * time.Minute
)

// Set is the links as this pod knows them: what the deliveries ask.
type Set struct {
	Store *Store
	Nodes *nodes.List
	// Now is the clock ages are counted with; nil is time.Now.
	Now func() time.Time

	mu       sync.RWMutex
	byToken  map[uint64]Link
	byNode   map[string][]Link // linked only
	checks   Checks
	checked  bool      // checks were ever started
	started  bool      // all were as recent as StartCheckAge once
	loadedAt time.Time // zero before the first load
	// load numbers the reloads as they start, and stored is the newest one kept,
	// so that a slow one never undoes a later one.
	load, stored uint64
}

// unlisted counts, in the metrics, the links whose node is not on node-control's
// list. After a day they are stopped for good, and an alert says so before.
const unlisted = "node-unlisted"

var _ deliver.Routes = (*Set)(nil)

func (s *Set) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Reload reads the links and the checks again.
func (s *Set) Reload(ctx context.Context) error {
	s.mu.Lock()
	s.load++
	n := s.load
	s.mu.Unlock()
	// The age of what is read counts from before it was read.
	at := s.now()
	// The checks first: the links are then no older than a check that ended.
	checks, ok, err := s.Store.Checks(ctx)
	if err != nil {
		return err
	}
	all, err := s.Store.All(ctx)
	if err != nil {
		return err
	}
	byToken, byNode := make(map[uint64]Link, len(all)), map[string][]Link{}
	states := map[string]int{"sending": 0, "waiting-address": 0, "elsewhere": 0, "stopped": 0, unlisted: 0, NoGrant: 0}
	off := map[string]bool{} // the nodes that are not on the list
	for _, l := range all {
		byToken[l.TokenID] = l
		if l.State == Linked {
			byNode[l.NodeID] = append(byNode[l.NodeID], l)
		}
		node, known := s.Nodes.Get(l.NodeID)
		state, _ := Shown(l, node, known)
		if l.State == Linked && !known {
			state, off[l.NodeID] = unlisted, true
		} else if l.State == Linked && l.RefusedSince != nil {
			state = NoGrant
		}
		states[state]++
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < s.stored {
		return nil
	}
	before := s.byNode
	s.byToken, s.byNode, s.checks, s.checked, s.loadedAt, s.stored = byToken, byNode, checks, ok, at, n
	s.started = s.started || ok && max(checks.OwnerAge, checks.AddressAge, checks.GrantAge) < StartCheckAge
	if !s.Nodes.Loaded() { // which nodes there are is not known yet
		return nil
	}
	for state, n := range states {
		metrics.Links.WithLabelValues(state).Set(float64(n))
	}
	for node := range before {
		if len(byNode[node]) == 0 {
			metrics.Linked.DeleteLabelValues(node)
			metrics.Unlisted.DeleteLabelValues(node)
		}
	}
	for node, linked := range byNode {
		metrics.Linked.WithLabelValues(node).Set(float64(len(linked)))
		if off[node] {
			metrics.Unlisted.WithLabelValues(node).Set(float64(len(linked)))
		} else {
			metrics.Unlisted.DeleteLabelValues(node)
		}
	}
	return nil
}

// ReloadEvery is how often a pod reads the links. For 1,500 of them that takes about
// 10 ms.
const ReloadEvery = time.Second

// Run reloads every ReloadEvery until ctx is done, or in 5 s after a reload that
// didn't work, which failed hears of.
func (s *Set) Run(ctx context.Context, failed func(error)) {
	for {
		wait := ReloadEvery
		if err := s.reload(ctx); err != nil && ctx.Err() == nil {
			failed(err)
			wait = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (s *Set) reload(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return s.Reload(ctx)
}

// Loaded is whether the links were ever read.
func (s *Set) Loaded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.loadedAt.IsZero()
}

// ByToken implements deliver.Routes. It goes by the node as it was listed last:
// false means that the controller chose otherwise, and the records are passed over
// for good. That a node is off the list for now doesn't mean that. Its delivery is
// stopped by the manager, and goes on where it was when the node is back.
func (s *Set) ByToken(node string, token uint64) (deliver.Route, bool) {
	info, ok := s.Nodes.Last(node)
	if !ok {
		return deliver.Route{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	l, ok := s.byToken[token]
	if !ok || !Sendable(l, info) {
		return deliver.Route{}, false
	}
	return deliver.Route{VehicleDID: l.VehicleDID, Since: l.Since(), Connected: l.ConnectedAt}, true
}

// Earliest implements deliver.Routes.
func (s *Set) Earliest(node string) (first time.Time, ok bool) {
	info, known := s.Nodes.Get(node)
	if !known {
		return first, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, l := range s.byNode[node] {
		if Sendable(l, info) && (!ok || l.Since().Before(first)) {
			first, ok = l.Since(), true
		}
	}
	return first, ok
}

// CheckAges is how long ago the last complete owner pass, address check and grant
// pass ended; ok is false while this pod doesn't know.
func (s *Set) CheckAges() (owner, address, grant time.Duration, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	since := s.now().Sub(s.loadedAt)
	return s.checks.OwnerAge + since, s.checks.AddressAge + since, s.checks.GrantAge + since, s.checked && !s.loadedAt.IsZero()
}

// Why the relay can't tell what to send.
var errBlind = errors.New("the links or their checks are too old to go by")

// Fresh is nil while the relay knows enough to send. Otherwise nothing is sent
// and nothing is skipped: Kafka keeps the data.
func (s *Set) Fresh() error {
	owner, address, grant, ok := s.CheckAges()
	s.mu.RLock()
	reload, started := s.now().Sub(s.loadedAt), s.started
	s.mu.RUnlock()
	if !ok || !started || max(owner, address, grant) > MaxCheckAge || reload > MaxReloadAge || !s.Nodes.Loaded() {
		return errBlind
	}
	return nil
}

// Wait implements deliver.Routes.
func (s *Set) Wait(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.Fresh() == nil {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(waitStep):
		}
	}
}

// waitStep is how often Wait looks again. Tests shorten it.
var waitStep = time.Second
