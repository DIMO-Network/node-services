package deliver

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/DIMO-Network/node-services/internal/ingest"

	"github.com/DIMO-Network/node-services/relay/internal/metrics"
)

// What a node says of an event it refused has one of three outcomes. An event that
// is too old is dropped: it only gets older. So is one of a vehicle without a
// grant. Anything else may pass, as when the grant could not be checked, the
// node's clock is behind, or the node or this relay has a bad build: the event
// waits, and its car's later ones behind it, while the other cars' go on. The
// group's offset stays before the first that waits, so a restart loses none.
type waiting struct {
	cars   map[string]*queue
	events int
	bytes  int
	// next is when to try again, and attempt how often that was in vain.
	next    time.Time
	attempt int
}

type queue struct {
	events []Event
	bytes  int
	// since is when the car began to wait, and others when the node last took
	// another car's event.
	since, others time.Time
	tried         time.Time
}

// Bounds of what one node can have waiting in memory. At the bound nothing more
// is read, and Kafka keeps it. So that a few cars can't do that to the others, one
// car's share is a tenth, once the node is known to take others'.
const (
	maxWaiting      = 2000
	maxWaitingBytes = 8 << 20
	shares          = 10
	// maxWait is the longest between two tries.
	maxWait = time.Minute
	// proof is how long after a car began to wait another car's event must be
	// taken to show that the trouble is the car's: longer than din remembers a
	// grant, so that it was checked meanwhile.
	proof = 2 * ingest.GrantMemory
)

func (w *Worker) waits(car string) bool { return w.wait.cars[car] != nil }

// waitsBefore is whether an earlier event of e's car waits.
func (w *Worker) waitsBefore(e Event) bool {
	q := w.wait.cars[e.Subject]
	return q != nil && len(q.events) > 0 && q.events[0].seq < e.seq
}

// setAside lets ev wait, in its car's order.
func (w *Worker) setAside(ev Event) {
	if w.wait.cars == nil {
		w.wait.cars = map[string]*queue{}
	}
	q := w.wait.cars[ev.Subject]
	if q == nil {
		q = &queue{since: w.Now()}
		w.wait.cars[ev.Subject] = q
	}
	if ev.waits.IsZero() {
		ev.waits = w.Now()
	}
	at, _ := slices.BinarySearchFunc(q.events, ev, func(a, b Event) int { return cmp.Compare(a.seq, b.seq) })
	q.events = slices.Insert(q.events, at, ev)
	q.bytes += len(ev.JSON)
	w.wait.events++
	w.wait.bytes += len(ev.JSON)
	if w.wait.next.IsZero() {
		w.wait.next = w.Now().Add(min(w.Backoff(0), maxWait))
	}
	w.giveUp(ev.Subject)
}

// take removes the first n events of car's queue.
func (w *Worker) take(car string, n int) []Event {
	q := w.wait.cars[car]
	out := q.events[:n:n]
	q.events = q.events[n:]
	w.wait.events -= n
	for _, e := range out {
		q.bytes -= len(e.JSON)
		w.wait.bytes -= len(e.JSON)
	}
	return out
}

// forget drops car's queue, and with the last one the schedule.
func (w *Worker) forget(car string) []Event {
	out := w.take(car, len(w.wait.cars[car].events))
	delete(w.wait.cars, car)
	if len(w.wait.cars) == 0 {
		w.wait = waiting{}
	}
	return out
}

func (w *Worker) full() bool {
	return w.wait.events >= maxWaiting || w.wait.bytes >= maxWaitingBytes
}

// tookOthers notes that the node took events of taken.
func (w *Worker) tookOthers(taken map[string]bool) {
	for car, q := range w.wait.cars {
		if len(taken) > 1 || !taken[car] {
			q.others = w.Now()
		}
	}
}

// retry sends the first event of each waiting car again when it is time. A car
// whose first is taken gets the rest of its queue sent.
func (w *Worker) retry(ctx context.Context) error {
	// What was withdrawn, or is another member's now, doesn't wait here.
	for car, q := range w.wait.cars {
		kept := w.stillOurs(q.events)
		if len(kept) == 0 {
			w.forget(car)
		} else if len(kept) < len(q.events) {
			w.take(car, len(q.events))
			for _, e := range kept {
				w.setAside(e)
			}
		}
	}
	if len(w.wait.cars) == 0 || w.Now().Before(w.wait.next) {
		return nil
	}
	cars := make([]string, 0, len(w.wait.cars))
	for car := range w.wait.cars {
		cars = append(cars, car)
	}
	slices.SortFunc(cars, func(a, b string) int { return w.wait.cars[a].tried.Compare(w.wait.cars[b].tried) })
	cars = cars[:min(len(cars), w.Limits.MaxVehicles)]
	var heads []Event
	for _, car := range cars {
		w.wait.cars[car].tried = w.Now()
		heads = append(heads, w.take(car, 1)...)
	}
	if err := w.send(ctx, heads); err != nil {
		return err
	}
	if w.full() && w.lastTaken != nil {
		// Too much waits to go on, so no other car's event would show whether the
		// node takes any. One it took before does; it drops the repeat by its id.
		// Not if that car was withdrawn since.
		if last := w.stillOurs([]Event{*w.lastTaken}); len(last) > 0 {
			if refused, err := w.post(ctx, last); err == nil && len(refused) == 0 {
				w.tookOthers(map[string]bool{last[0].Subject: true})
			}
		}
	}
	released := false
	var free []Event
	for i, car := range cars {
		q := w.wait.cars[car]
		if q == nil { // its first was the last, or its grant is gone
			continue
		}
		if len(q.events) == 0 || q.events[0].seq != heads[i].seq {
			released = true
			free = append(free, w.forget(car)...)
		} else {
			w.giveUp(car)
		}
	}
	if released {
		w.wait.attempt = 0
	} else {
		w.wait.attempt++
	}
	if len(w.wait.cars) > 0 {
		w.wait.next = w.Now().Add(min(w.Backoff(w.wait.attempt), maxWait))
	}
	for len(free) > 0 {
		n := w.fits(free)
		if err := w.send(ctx, free[:n]); err != nil {
			return err
		}
		free = free[n:]
	}
	return nil
}

// fits is how many of events go in one request.
func (w *Worker) fits(events []Event) int {
	cars, size := map[string]bool{}, 0
	for i, e := range events {
		cars[e.Subject] = true
		size += len(e.JSON)
		if i > 0 && (i >= w.Limits.MaxEvents || size > w.Limits.MaxBytes || len(cars) > w.Limits.MaxVehicles) {
			return i
		}
	}
	return len(events)
}

// giveUp drops the oldest events of car that waited for GiveUp, by when Kafka lets
// go of them too, and what is over its share while the node takes others'. While
// it takes nobody's the trouble is the node's.
func (w *Worker) giveUp(car string) {
	q, n := w.wait.cars[car], 0
	left, bytes := len(q.events), q.bytes
	for n < len(q.events) {
		over := left > 1 && (left*shares > maxWaiting || bytes*shares > maxWaitingBytes) && q.others.Sub(q.since) >= proof
		if !over && w.Now().Sub(q.events[n].waits) < w.GiveUp {
			break
		}
		left, bytes, n = left-1, bytes-len(q.events[n].JSON), n+1
	}
	if n > 0 {
		w.take(car, n)
		w.drop(metrics.Unchecked, car, n)
	}
	if left == 0 {
		w.forget(car)
	}
}

// firstWaiting is the lowest offset of p that is set aside.
func (w *Worker) firstWaiting(p partition) (int64, bool) {
	first, ok := int64(0), false
	for _, q := range w.wait.cars {
		for _, e := range q.events {
			if e.part == p && (!ok || e.offset < first) {
				first, ok = e.offset, true
			}
		}
	}
	return first, ok
}
