package deliver

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/DIMO-Network/node-services/internal/ingest"

	"github.com/DIMO-Network/node-services/relay/internal/clean"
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
	// left is, for each car with events that the memory had no room for, the first
	// of them in each partition. They stay in Kafka, and goBack reads them again.
	left map[string]map[partition]int64
	// back is what goBack is reading again, in the same form.
	back map[string]map[partition]int64
	// wentBack is when that was.
	wentBack time.Time
	// next is when to try again, and attempt how often that was in vain.
	next    time.Time
	attempt int
	// most is maxWaiting, but for tests.
	most int
}

type queue struct {
	events []Event
	bytes  int
	// since is when the car began to wait, and others when the node last took
	// another car's event.
	since, others time.Time
	tried         time.Time
	// code is what the node says of the first event, said what was logged of it,
	// and dropped the last event that was given up.
	code    ingest.Code
	said    int
	dropped uint64
}

// Bounds of what one node can have waiting in memory. What is over them stays in
// Kafka until there is room again, and nobody else's events wait for that. One
// car's share is a tenth, once the node is known to take others'. Cars that wait
// for longWait although it does share half: they may never be taken, and what is
// left of theirs keeps the group's offset where it is.
const (
	maxWaiting      = 2000
	maxWaitingBytes = 8 << 20
	shares          = 10
	longWait        = 6 * time.Hour
	// lessRoom is how long after goBack one share free is enough to do it again:
	// each time costs reading everybody's records since.
	lessRoom = 10 * time.Minute
	// maxWait is the longest between two tries.
	maxWait = time.Minute
	// proof is how long after a car began to wait another car's event must be
	// taken to show that the trouble is the car's: longer than din remembers a
	// grant, so that it was checked meanwhile.
	proof = 2 * ingest.GrantMemory
	// lately is how long ago the node may have taken another car's event for a
	// car to lose any over its share. When it stopped taking them all, waiting is
	// nobody's fault.
	lately = 10 * time.Minute
)

// alone is whether q's trouble is its car's, as the node takes others'.
func (q *queue) alone() bool { return q.others.Sub(q.since) >= proof }

func (w *Worker) waits(car string) bool { return w.wait.cars[car] != nil || w.wait.left[car] != nil }

// waitsBefore is whether an earlier event of e's car waits.
func (w *Worker) waitsBefore(e Event) bool {
	if e.waits.IsZero() && w.wait.left[e.Subject] != nil {
		return true
	}
	q := w.wait.cars[e.Subject]
	return q != nil && len(q.events) > 0 && q.events[0].seq < e.seq
}

// setAside lets ev wait, in its car's order. code is what the node said of it, and
// empty when it waits for an earlier one.
func (w *Worker) setAside(ev Event, code ingest.Code) {
	q := w.wait.cars[ev.Subject]
	if ev.waits.IsZero() {
		// Full or not, the car's later events that are in memory don't overtake it.
		overtaken := q != nil && len(q.events) > 0 && q.events[len(q.events)-1].seq > ev.seq
		if !overtaken && (w.full() || w.wait.left[ev.Subject] != nil) {
			w.leave(ev.Subject, ev.part, ev.offset)
			return
		}
		ev.waits = w.Now()
	}
	if w.wait.cars == nil {
		w.wait.cars = map[string]*queue{}
	}
	if q == nil {
		q = &queue{since: w.Now()}
		w.wait.cars[ev.Subject] = q
	}
	if code != "" {
		q.code = code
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

// leave notes that car's record at offset of p, and every later one, is to be read
// again.
func (w *Worker) leave(car string, p partition, offset int64) {
	if w.wait.left == nil {
		w.wait.left = map[string]map[partition]int64{}
	}
	if w.wait.left[car] == nil {
		w.wait.left[car] = map[partition]int64{}
	}
	if first, ok := w.wait.left[car][p]; !ok || offset < first {
		w.wait.left[car][p] = offset
	}
}

// goBack reads again what was left in Kafka, once half of the memory is free, or
// after a while one share. The records of other cars were dealt with, and batch
// passes over them.
//
// The rule that everything here rests on: each record before a partition's done
// was delivered, or dropped, or is in memory, or is one that left names, except
// those that back still names.
func (w *Worker) goBack() error {
	most := w.most()
	parts := 2
	if w.Now().Sub(w.wait.wentBack) >= lessRoom {
		parts = shares
	}
	if len(w.wait.left) == 0 || w.wait.events > most-most/parts || w.wait.bytes > maxWaitingBytes-maxWaitingBytes/parts {
		return nil
	}
	back, first := w.wait.left, map[partition]int64{}
	for _, at := range back {
		for p, offset := range at {
			if f, ok := first[p]; !ok || offset < f {
				first[p] = offset
			}
		}
	}
	offsets, moved := map[string]map[int32]kgo.EpochOffset{}, map[partition]*position{}
	w.mu.Lock()
	// What the last time didn't get to yet.
	for car, at := range w.wait.back {
		for p, offset := range at {
			pos := w.parts[p]
			if _, ok := back[car][p]; ok || pos == nil || pos.done >= pos.again {
				continue
			}
			if back[car] == nil {
				back[car] = map[partition]int64{}
			}
			back[car][p] = max(offset, pos.done)
		}
	}
	for p, at := range first {
		pos := w.parts[p]
		if pos == nil || at >= pos.done {
			continue
		}
		pos.again, pos.done, pos.next = max(pos.again, pos.done), at, at
		moved[p] = pos
		if offsets[p.topic] == nil {
			offsets[p.topic] = map[int32]kgo.EpochOffset{}
		}
		offsets[p.topic][p.id] = kgo.EpochOffset{Epoch: -1, Offset: at}
	}
	w.mu.Unlock()
	w.wait.back, w.wait.left, w.wait.wentBack = back, nil, w.Now()
	if len(offsets) == 0 {
		return nil
	}
	w.Kafka.SetOffsets(offsets)
	w.mu.Lock()
	defer w.mu.Unlock()
	for p, pos := range moved {
		if now := w.parts[p]; now != nil && now != pos {
			return errMoved
		}
	}
	return nil
}

// errMoved has the delivery start again, from the commits: a partition went and
// came back just when goBack moved it, so it may be past what was let go.
var errMoved = errors.New("a partition was given back while it was read again")

// dealtWith is whether car's record at offset of p was dealt with before goBack.
func (w *Worker) dealtWith(car string, p partition, offset int64) bool {
	if len(w.wait.back) == 0 {
		return false
	}
	w.mu.Lock()
	pos := w.parts[p]
	again := pos != nil && offset < pos.again
	w.mu.Unlock()
	if !again {
		return false
	}
	first, ok := w.wait.back[car][p]
	return !ok || offset < first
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
		w.wait.next, w.wait.attempt = time.Time{}, 0
	}
	return out
}

func (w *Worker) most() int { return cmp.Or(w.wait.most, maxWaiting) }

func (w *Worker) full() bool {
	return w.wait.events >= w.most() || w.wait.bytes >= maxWaitingBytes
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
				w.setAside(e, "")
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
	released := false
	var free []Event
	for i, car := range cars {
		q := w.wait.cars[car]
		if q == nil { // its first was the last, or its grant is gone
			continue
		}
		if len(q.events) > 0 && q.events[0].seq == heads[i].seq {
			w.say(car, q)
			w.giveUp(car)
		} else if heads[i].seq > q.dropped { // taken, or refused for good
			released = true
			free = append(free, w.forget(car)...)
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
// it takes nobody's, or no longer does, the trouble is the node's.
func (w *Worker) giveUp(car string) {
	q, n := w.wait.cars[car], 0
	left, bytes, shares := len(q.events), q.bytes, shares
	if w.Now().Sub(q.since) > longWait {
		shares = max(shares, 2*len(w.wait.cars))
	}
	alone := q.alone() && w.Now().Sub(q.others) < lately
	for n < len(q.events) {
		over := left > 1 && (left*shares > w.most() || bytes*shares > maxWaitingBytes) && alone
		if !over && w.Now().Sub(q.events[n].waits) < w.GiveUp {
			break
		}
		left, bytes, n = left-1, bytes-len(q.events[n].JSON), n+1
	}
	if n > 0 {
		q.dropped = q.events[n-1].seq
		w.take(car, n)
		w.drop(metrics.Unchecked, car, n)
	}
	if left == 0 {
		w.forget(car)
	}
}

// say logs that car waits and why, once it has for long enough that it matters:
// when the node takes others', and, if not too often, when it takes nobody's.
func (w *Worker) say(car string, q *queue) {
	others := q.alone()
	switch {
	case w.Now().Sub(q.since) < proof, q.said == saidAlone, q.said == saidAll && !others:
		return
	case others:
		q.said = saidAlone
	case !w.said.Allow():
		return
	default:
		q.said = saidAll
	}
	w.Log.Warn("a vehicle's events wait", "node", w.NodeID, "vehicle", car, "why", clean.Text(string(q.code)), "since", q.since, "node_takes_others", others)
}

// What say said of a car.
const (
	saidAll   = 1
	saidAlone = 2
)

// firstWaiting is the lowest offset of p that is set aside, or was left.
func (w *Worker) firstWaiting(p partition) (int64, bool) {
	first, ok := int64(0), false
	for _, q := range w.wait.cars {
		for _, e := range q.events {
			if e.part == p && (!ok || e.offset < first) {
				first, ok = e.offset, true
			}
		}
	}
	for _, at := range w.wait.left {
		if offset, has := at[p]; has && (!ok || offset < first) {
			first, ok = offset, true
		}
	}
	return first, ok
}
