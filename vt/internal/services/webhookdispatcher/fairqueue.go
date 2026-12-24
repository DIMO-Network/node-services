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
// A job whose receiver is being tried (Breaker) stays here until that is over, and
// its owner's others go before it. So it takes no worker.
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
	owner   string
	jobs    []Job
	running int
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
		at, says := q.firstToGo(o.jobs)
		if at < 0 {
			continue
		}
		j := o.jobs[at]
		j.admission = says
		if at == 0 {
			o.jobs[0] = Job{}
			o.jobs = o.jobs[1:]
		} else {
			o.jobs = slices.Delete(o.jobs, at, at+1)
		}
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
	return Job{}, false
}

// firstToGo is the first of an owner's jobs that doesn't have to wait for a trial, or
// -1. It must be taken: it may be a trial itself.
func (q *fairQueue) firstToGo(jobs []Job) (int, admission) {
	tried := "" // the URL that the last one waits for; often all of them do
	for i, j := range jobs {
		if tried != "" && j.Trigger.TargetURI == tried {
			continue
		}
		says := q.admit(j)
		if says != later {
			return i, says
		}
		tried = j.Trigger.TargetURI
	}
	return -1, later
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
