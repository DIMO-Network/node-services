package webhookdispatcher

import (
	"slices"
	"sync"
)

// fairQueue holds the jobs that wait for a worker, for each owner apart, and
// hands them out to the owners in turn. A receiver that takes its calls slowly
// then holds up its own owner's webhooks and nobody else's.
//
// Both what one owner may have waiting and what it may have running is up to
// ownerShare times what is free, and the last free worker is for an owner that has
// no call under way. An owner alone gets the size and the workers that were asked
// for: there is a third more of each (withRoom), and one worker more at least.
//
// So there is a worker for the next owner as long as few have endpoints that hang:
// of 32 workers and the 10 more, three such owners take 32, 8 and 1, and a fourth
// the last. Then the next waits until one of those calls ends, and is first in turn.
//
// An owner's receivers take turns as well, each with its jobs in the order they came.
// While one is being tried (Breaker) its jobs stay here and take no worker.
type fairQueue struct {
	size, workers int
	admit         func(Job) admission

	mu               sync.Mutex
	changed          *sync.Cond
	owners           map[string]*ownerQueue // those with jobs waiting or running
	turn             []*ownerQueue          // those with jobs waiting, the next first
	waiting, running int
	closed           bool
}

const ownerShare = 3

type ownerQueue struct {
	owner            string
	receivers        map[string]*receiverQueue // those with jobs waiting, by target URL
	ready            []*receiverQueue          // those that don't wait for a trial, the next first
	waiting, running int
}

type receiverQueue struct {
	jobs  []Job
	waits bool // for a call to it to end: one is being tried
}

// withRoom is how many there have to be for an owner alone to get n of them.
func withRoom(n int) int { return n + n/ownerShare }

// workersFor is how many workers there are for an owner alone to have n.
func workersFor(n int) int { return max(withRoom(n), n+1) }

func newFairQueue(size, workers int, admit func(Job) admission) *fairQueue {
	q := &fairQueue{size: withRoom(size), workers: workersFor(workers), admit: admit, owners: map[string]*ownerQueue{}}
	q.changed = sync.NewCond(&q.mu)
	return q
}

// put adds a job, or reports false when its owner has as many waiting as it may.
func (q *fairQueue) put(j Job) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	o := q.owners[j.Trigger.OwnerDid]
	if o == nil {
		o = &ownerQueue{owner: j.Trigger.OwnerDid, receivers: map[string]*receiverQueue{}}
	}
	if o.waiting >= ownerShare*(q.size-q.waiting) {
		return false
	}
	if o.waiting == 0 {
		q.turn = append(q.turn, o)
	}
	q.owners[o.owner] = o
	r := o.receivers[j.Trigger.TargetURI]
	if r == nil {
		r = &receiverQueue{}
		o.receivers[j.Trigger.TargetURI] = r
		o.ready = append(o.ready, r)
	}
	r.jobs = append(r.jobs, j)
	o.waiting++
	q.waiting++
	q.changed.Signal()
	return true
}

// take waits for a job that may run now. Its worker calls done after it. False
// means that the queue is closed and empty.
func (q *fairQueue) take() (Job, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		if j, ok := q.nextLocked(); ok {
			return j, true
		}
		if q.closed && q.waiting == 0 {
			return Job{}, false
		}
		q.changed.Wait()
	}
}

// nextLocked takes the first job in turn that may run now, if there is one.
func (q *fairQueue) nextLocked() (Job, bool) {
	free := q.workers - q.running
	for i, o := range q.turn {
		if !q.closed && o.running > 0 && (free == 1 || o.running >= ownerShare*free) {
			continue
		}
		j, ok := q.firstToGo(o)
		if !ok {
			continue
		}
		q.turn = slices.Delete(q.turn, i, i+1)
		if o.waiting > 0 {
			q.turn = append(q.turn, o)
		}
		o.running++
		q.running++
		q.waiting--
		return j, true
	}
	return Job{}, false
}

// firstToGo takes the first job of the owner's next receiver that isn't being tried. Of
// one that is, it looks at one job, and not again until a call to it is done.
func (q *fairQueue) firstToGo(o *ownerQueue) (Job, bool) {
	for len(o.ready) > 0 {
		r := o.ready[0]
		o.ready[0] = nil
		o.ready = o.ready[1:]
		j := r.jobs[0]
		if j.admission = q.admit(j); j.admission == later {
			r.waits = true
			continue
		}
		r.jobs[0] = Job{}
		r.jobs = r.jobs[1:]
		o.waiting--
		if len(r.jobs) > 0 {
			o.ready = append(o.ready, r)
		} else {
			delete(o.receivers, j.Trigger.TargetURI)
		}
		return j, true
	}
	return Job{}, false
}

// done is told of every job that take handed out, as it was then, once it is over. If
// it was the trial, the breaker knows the outcome by then. An older call that was still
// under way can end the outage as well, so any lets its receiver be looked at again.
func (q *fairQueue) done(j Job) {
	q.mu.Lock()
	defer q.mu.Unlock()
	o := q.owners[j.Trigger.OwnerDid]
	o.running--
	q.running--
	if r := o.receivers[j.Trigger.TargetURI]; r != nil && r.waits {
		r.waits = false
		o.ready = append(o.ready, r)
	}
	if o.running == 0 && o.waiting == 0 {
		delete(q.owners, o.owner)
	}
	q.changed.Broadcast()
}

// close lets the workers take what is still waiting, whoever's it is, and then
// stop.
func (q *fairQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.changed.Broadcast()
}

func (q *fairQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.waiting
}
