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
// ownerShare times what is free, so there is always room for one more owner. An
// owner alone gets the size and the workers that were asked for: there is a third
// more of each (withRoom).
type fairQueue struct {
	size, workers int

	mu               sync.Mutex
	changed          *sync.Cond
	owners           map[string]*ownerQueue // those with jobs waiting or running
	turn             []*ownerQueue          // those with jobs waiting, the next first
	waiting, running int
	closed           bool
}

const ownerShare = 3

type ownerQueue struct {
	owner   string
	jobs    []Job
	running int
}

// withRoom is how many there have to be for an owner alone to get n of them.
func withRoom(n int) int { return n + n/ownerShare }

func newFairQueue(size, workers int) *fairQueue {
	q := &fairQueue{size: withRoom(size), workers: withRoom(workers), owners: map[string]*ownerQueue{}}
	q.changed = sync.NewCond(&q.mu)
	return q
}

// put adds a job, or reports false when its owner has as many waiting as it may.
func (q *fairQueue) put(j Job) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	o := q.owners[j.Trigger.OwnerDid]
	if o == nil {
		o = &ownerQueue{owner: j.Trigger.OwnerDid}
	}
	if len(o.jobs) >= ownerShare*(q.size-q.waiting) {
		return false
	}
	if len(o.jobs) == 0 {
		q.turn = append(q.turn, o)
	}
	q.owners[o.owner] = o
	o.jobs = append(o.jobs, j)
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
		for i, o := range q.turn {
			if !q.closed && o.running >= ownerShare*(q.workers-q.running) {
				continue
			}
			j := o.jobs[0]
			o.jobs[0] = Job{}
			o.jobs = o.jobs[1:]
			q.turn = slices.Delete(q.turn, i, i+1)
			if len(o.jobs) > 0 {
				q.turn = append(q.turn, o)
			} else {
				o.jobs = nil
			}
			o.running++
			q.running++
			q.waiting--
			return j, true
		}
		if q.closed && q.waiting == 0 {
			return Job{}, false
		}
		q.changed.Wait()
	}
}

func (q *fairQueue) done(owner string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	o := q.owners[owner]
	o.running--
	q.running--
	if o.running == 0 && len(o.jobs) == 0 {
		delete(q.owners, owner)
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
