package orghost

import (
	"context"
	"sync"
	"time"
)

// DefaultAuthorizeConcurrency is how many questions of one asker POST /authorize
// answers at once, while they are ordinary ones.
const DefaultAuthorizeConcurrency = 4

// A question that reads more than this is a costly one, and an asker has one turn for
// those. The costliest of the ordinary ones that a test has makes 82 statements and reads
// 132 KiB: by a member with ten roles, in the third org of a chain that members wrote, for
// a vehicle with bookings to come.
const (
	ordinaryStatements = 200
	ordinaryBytes      = 512 << 10
)

// costlyWaiting is how many costly questions of one asker may give their ordinary turns
// back while they wait for the costly one, so that they don't hold up its ordinary
// questions. More of them keep the turns they have. Up to where it is known to be costly
// a question has read some megabytes, and each that makes room lets the next one do that:
// without a limit two such askers would hold up everybody else.
const costlyWaiting = 3

// questionTime is how long an answer may take, waiting included. vt waits 5 s, and when it
// heard nothing by then it takes the host for hanging and asks nothing for a while.
const questionTime = 4 * time.Second

const (
	// turnWait is how long a question waits for others of its asker.
	turnWait = 2 * time.Second
	// maxTurns bounds the questions that are answered or wait, of all askers. The
	// rates keep far below it.
	maxTurns = 10_000
)

// turns has each asker's questions answered a few at a time. What a question costs
// depends on what is written about the vehicle, and a rate counts questions only: so
// one asker with costly ones waits for itself, and not everybody for it.
type turns struct {
	each int
	wait time.Duration
	most int

	mu     sync.Mutex
	all    int
	askers map[string]*asker
}

// asker is there for as long as a question of its is answered or waits.
type asker struct {
	turn  chan struct{} // holds one for each that is answered
	n     int
	aside int // so many of which stepped aside and wait
}

// newTurns takes the default for an each below one: there is no turning it off.
func newTurns(each int, wait time.Duration) *turns {
	if each < 1 {
		each = DefaultAuthorizeConcurrency
	}
	if wait <= 0 {
		wait = turnWait
	}
	return &turns{each: each, wait: wait, most: maxTurns, askers: map[string]*asker{}}
}

// take waits for who's turn, and is not ok when none came in time, or before ctx ended.
// done ends it. aside, if set, is called when the turn begins or, for costlyWaiting of who,
// before they wait for it.
func (t *turns) take(ctx context.Context, who string, aside func()) (done func(), ok bool) {
	a := t.come(who)
	if a == nil {
		return nil, false
	}
	begin := func() (func(), bool) {
		if aside != nil {
			aside()
		}
		return func() { <-a.turn; t.leave(who, a) }, true
	}
	select {
	case a.turn <- struct{}{}:
		return begin()
	default:
	}
	if aside != nil && t.stepAside(a) {
		defer t.stepBack(a)
		aside()
		aside = nil
	}
	timer := time.NewTimer(t.wait)
	defer timer.Stop()
	select {
	case a.turn <- struct{}{}:
		return begin()
	case <-timer.C:
	case <-ctx.Done():
	}
	t.leave(who, a)
	return nil, false
}

func (t *turns) stepAside(a *asker) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if a.aside >= costlyWaiting {
		return false
	}
	a.aside++
	return true
}

func (t *turns) stepBack(a *asker) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a.aside--
}

func (t *turns) come(who string) *asker {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.all >= t.most {
		return nil
	}
	a := t.askers[who]
	if a == nil {
		a = &asker{turn: make(chan struct{}, t.each)}
		t.askers[who] = a
	}
	a.n++
	t.all++
	return a
}

func (t *turns) leave(who string, a *asker) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.all--
	if a.n--; a.n == 0 {
		delete(t.askers, who)
	}
}
