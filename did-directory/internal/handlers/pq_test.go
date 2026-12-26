package handlers

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests' sunset, and the last instant before it.
var (
	sunsetAt = time.Date(2029, 7, 1, 0, 0, 0, 0, time.UTC)
	preAt    = sunsetAt.Add(-time.Microsecond)
)

func newPQKey(t *testing.T) appKey {
	t.Helper()
	k, d := optest.NewPQSigner(t)
	return appKey{k, d}
}

// ledger is a store whose clock stands around the tests' sunset, and the
// validator whose two entry points every check here goes through.
type ledger struct {
	t  *testing.T
	fx *storetest.Fixture
	st store.Store
	v  *Validator
	// late is whether the store has the sunset, and its clock is at it.
	late *atomic.Bool
	// salts are the ones the operations opened, which no rejection may repeat.
	salts []string
}

func newLedger(t *testing.T) *ledger {
	t.Helper()
	l := &ledger{t: t, fx: storetest.New(t), late: &atomic.Bool{}}
	opts := l.fx.Options()
	opts.Now = func() time.Time {
		if l.late.Load() {
			return sunsetAt
		}
		// The records before the sunset follow each other by a microsecond, and
		// none of them reaches it.
		return sunsetAt.Add(-time.Minute)
	}
	st, err := store.NewMemoryStore(opts)
	require.NoError(t, err)
	_, err = st.ApplyEntry(context.Background(), l.fx.First, false)
	require.NoError(t, err)
	l.st, l.v = st, NewValidator(st, did.NetworkProd, 0)
	return l
}

// fresh is l with a validator over the store itself.
func (l *ledger) fresh() *ledger {
	out := *l
	out.v = NewValidator(l.st, did.NetworkProd, 0)
	return &out
}

// check runs op through submission and replay, which must agree.
func (l *ledger) check(d string, op *did.Operation, at time.Time, sunset *time.Time) (*Accepted, error) {
	l.t.Helper()
	ctx := context.Background()
	acc, onSubmission := l.v.CheckSubmission(ctx, d, op, at, sunset)
	replayed, onReplay := l.v.CheckReplay(ctx, d, op, at, sunset)
	assert.Equal(l.t, acc, replayed)
	assert.Equal(l.t, onSubmission, onReplay)
	return acc, onSubmission
}

// accept checks op, appends it and returns its CID. The store judges it again,
// before the sunset or at it, as at is. Once one operation was accepted at the
// sunset, none can be before it.
func (l *ledger) accept(d string, op *did.Operation, at time.Time, sunset *time.Time) string {
	l.t.Helper()
	acc, err := l.check(d, op, at, sunset)
	require.NoError(l.t, err)
	if late := !at.Before(sunsetAt); late && !l.late.Load() {
		value := sunsetAt.Format(time.RFC3339)
		_, err := l.st.ApplyEntry(context.Background(), l.fx.Sign(did.KindSunset, &value, nil, nil), false)
		require.NoError(l.t, err)
		l.late.Store(true)
	} else {
		require.Equal(l.t, late, l.late.Load(), "the store's time does not go back")
	}
	require.NoError(l.t, errOf(l.st.AppendAfter(context.Background(), acc.Request(d, op))))
	return acc.CID
}

// refuse checks that both entry points reject op as want, with a 400 whose text
// is short and repeats neither a salt nor the controller a reveal names.
func (l *ledger) refuse(d string, op *did.Operation, at time.Time, sunset *time.Time, want error, msg ...any) {
	l.t.Helper()
	acc, err := l.check(d, op, at, sunset)
	assert.Nil(l.t, acc, msg...)
	assert.ErrorIs(l.t, err, want, msg...)
	rej, ok := IsRejection(err)
	require.True(l.t, ok, "%v %v", err, msg)
	assert.Equal(l.t, http.StatusBadRequest, rej.Status, msg...)
	text := rej.Body["error"].(string)
	assert.Contains(l.t, text, want.Error(), msg...)
	assert.Less(l.t, len(text), 200, msg...)
	for _, salt := range l.salts {
		assert.NotContains(l.t, text, salt, msg...)
	}
	if r := op.ControlReveal; r != nil {
		assert.NotContains(l.t, text, r.Controller, msg...)
	}
}

func (l *ledger) create(op *did.Operation) (d, cid string) {
	l.t.Helper()
	d, err := did.DeriveFromGenesis(op)
	require.NoError(l.t, err)
	return d, l.accept(d, op, preAt, nil)
}

// person is an unsigned state of an uncontrolled DID.
func person(rotation string, commits ...string) *did.Operation {
	return &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{rotation}, PQCommits: commits, AlsoKnownAs: []string{},
		VerificationMethods: map[string]string{"signing": rotation}, Services: map[string]did.Service{}}
}

// carState is an unsigned state of a car.
func carState(commitment string, rotation ...string) *did.Operation {
	return &did.Operation{Type: did.OpTypeCreate, RotationKeys: rotation, ControlCommitment: &commitment, AlsoKnownAs: []string{},
		Services: map[string]did.Service{}}
}

// after makes op the successor of prev, of type typ. effectiveAt is the sunset,
// which is within the skew of both test times.
func after(op *did.Operation, typ, prev string) *did.Operation {
	op.Type, op.Prev = typ, &prev
	if typ != did.OpTypeCreate {
		op.EffectiveAt = strPtr(sunsetAt.Format(time.RFC3339))
	}
	if typ == did.OpTypeRevokeSince {
		op.RevokeSince = strPtr(sunsetAt.Add(-time.Hour).Format(time.RFC3339))
	}
	return op
}

func (l *ledger) commit(k appKey) (commitment, salt string) {
	l.t.Helper()
	salt, err := pqcommit.NewSalt()
	require.NoError(l.t, err)
	commitment, err = pqcommit.Commit(k.did, salt)
	require.NoError(l.t, err)
	l.salts = append(l.salts, salt)
	return commitment, salt
}

func (l *ledger) commitControl(controller string, era uint64) (commitment, salt string) {
	l.t.Helper()
	salt, err := control.NewSalt()
	require.NoError(l.t, err)
	commitment, err = control.Commit(control.Opening{Controller: controller, Era: era, Salt: salt})
	require.NoError(l.t, err)
	l.salts = append(l.salts, salt)
	return commitment, salt
}

// world has a person and a car in every state, and the car's locked controller.
type world struct {
	*ledger
	wallet, phone, custody appKey // classical
	pq, carPQ, controller  appKey // post-quantum
	salt, controlSalt      string
	commitment             string // to pq, under salt
	controlCommitment      string // to ctrl at era 0, under controlSalt
	ctrl, ctrlHead         string
	genesis                map[string]*did.Operation // unsigned, by "person C" and so on
	dids, heads            map[string]string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{ledger: newLedger(t), wallet: newAppKey(t), phone: newAppKey(t), custody: newAppKey(t),
		pq: newPQKey(t), carPQ: newPQKey(t), controller: newPQKey(t), dids: map[string]string{}, heads: map[string]string{}}
	w.ctrl, w.ctrlHead = w.create(w.controller.sign(t, person(w.controller.did)))
	w.commitment, w.salt = w.commit(w.pq)
	w.controlCommitment, w.controlSalt = w.commitControl(w.ctrl, 0)

	locked := person(w.pq.did)
	locked.VerificationMethods["phone"] = w.phone.did
	w.genesis = map[string]*did.Operation{
		"person C": person(w.wallet.did), "person K": person(w.wallet.did, w.commitment), "person L": locked,
		"car K": carState(w.controlCommitment, w.custody.did), "car L": carState(w.controlCommitment, w.carPQ.did),
	}
	for name, op := range w.genesis {
		signed := *op
		w.dids[name], w.heads[name] = w.create(w.signer(name, "own").sign(t, &signed))
	}
	return w
}

// signer is the key that signs class on the DID name: "own" is one of its
// rotation keys, "c" a classical key and "p" a post-quantum one, which on a DID
// of the other class are not rotation keys, and "r" the key a reveal names.
func (w *world) signer(name, class string) appKey {
	isCar, locked := strings.HasPrefix(name, "car"), strings.HasSuffix(name, "L")
	if class == "own" {
		class = "c"
		if locked {
			class = "p"
		}
	}
	switch {
	case class == "c" && isCar:
		return w.custody
	case class == "c" && locked:
		return w.phone
	case class == "c":
		return w.wallet
	case class == "r" && isCar:
		return w.controller
	case class == "p" && isCar:
		return w.carPQ
	default:
		return w.pq
	}
}

// reveal puts on op the reveal of the DID name's kind.
func (w *world) reveal(name string, op *did.Operation) *did.Operation {
	if strings.HasPrefix(name, "car") {
		op.ControlReveal = &did.ControlReveal{Controller: w.ctrl, ControllerHead: w.ctrlHead, Era: 0, Salt: w.controlSalt}
	} else {
		op.PQReveal = &did.PQReveal{Key: w.pq.did, Salt: w.salt}
	}
	return op
}

// outcome is a cell of spec §4.6 in one period: the refusal, or the states the
// operation may leave.
type outcome struct {
	refused error
	states  string
}

// The whole decision matrix (spec §4.6), through both entry points, which must
// agree on every operation. A state that is missing from a cell is ErrNoPQPath.
func TestSubmissionAndReplayAgree(t *testing.T) {
	w := newWorld(t)
	next, nextPQ := newAppKey(t), newPQKey(t)
	nextCommitment, _ := w.commit(nextPQ)

	ok := func(states string) outcome { return outcome{states: states} }
	no := func(err error) outcome { return outcome{refused: err} }
	always := func(o outcome) [2]outcome { return [2]outcome{o, o} }
	noKey, onGenesis, nothing := always(no(did.ErrNoKeyForAlg)), always(no(did.ErrRevealOnGenesis)), always(no(did.ErrNothingToReveal))
	onLocked := always(no(did.ErrClassicalOnLocked))
	classical := func(states string) [2]outcome { return [2]outcome{ok(states), no(did.ErrClassicalAfterSunset)} }
	reveal := func(states string) [2]outcome { return [2]outcome{no(did.ErrRevealBeforeSunset), ok(states)} }

	const create, tombstone, profile = "create", "tombstone", "app profile"
	type row struct {
		op, head string
		c, p, r  [2]outcome // before the sunset, and at it
	}
	rows := []row{
		{create, "person C", classical("C"), noKey, onGenesis},
		{create, "person K", always(ok("K")), noKey, onGenesis},
		{create, "person L", noKey, always(ok("L")), onGenesis},
		{create, "car K", always(ok("K")), noKey, onGenesis},
		{create, "car L", noKey, always(ok("L")), onGenesis},
		{tombstone, "person C", classical("T"), noKey, nothing},
		{tombstone, "person K", classical("T"), noKey, reveal("T")},
		{tombstone, "person L", onLocked, always(ok("T")), nothing},
		{tombstone, "car K", classical("T"), noKey, reveal("T")},
		{tombstone, "car L", onLocked, always(ok("T")), reveal("T")},
	}
	for _, op := range []string{did.OpTypeCreate, profile} {
		rows = append(rows,
			row{op, "person C", classical("CKL"), noKey, nothing},
			row{op, "person K", classical("CKL"), noKey, reveal("KL")},
			row{op, "person L", onLocked, [2]outcome{ok("CKL"), ok("KL")}, nothing})
	}
	for _, op := range []string{did.OpTypeCreate, did.OpTypeTransfer, did.OpTypeRevokeSince, did.OpTypeMove} {
		rows = append(rows,
			row{op, "car K", classical("KL"), noKey, reveal("KL")},
			row{op, "car L", onLocked, always(ok("KL")), reveal("KL")})
	}

	// results are the states a row's operation is tried with.
	results := func(r row) string {
		switch {
		case r.op == create:
			return r.head[len(r.head)-1:]
		case r.op == tombstone:
			return "T"
		case strings.HasPrefix(r.head, "car"):
			return "KL"
		default:
			return "CKL"
		}
	}
	build := func(r row, state string) *did.Operation {
		isCar := strings.HasPrefix(r.head, "car")
		if r.op == create {
			op := *w.genesis[r.head]
			return &op
		}
		if r.op == tombstone {
			op := &did.Operation{Services: map[string]did.Service{}}
			if isCar {
				op.Services = deleteMarker(control.DeleteModeHard)
			}
			return after(op, did.OpTypeTombstone, w.heads[r.head])
		}
		var op *did.Operation
		key := next.did
		if state == "L" {
			key = nextPQ.did
		}
		switch {
		case !isCar && state == "K":
			op = person(key, nextCommitment)
		case !isCar:
			op = person(key)
		case r.op == did.OpTypeCreate:
			op = carState(w.controlCommitment, key)
		default:
			commitment, _ := w.commitControl("did:dimo:abcdefghijklmnopqrstuvwx", 1)
			op = carState(commitment, key)
		}
		typ := r.op
		if typ == profile {
			typ, op.Services = did.OpTypeCreate, appServices("Fleet Example", "https://fleet.example/cb")
		}
		return after(op, typ, w.heads[r.head])
	}

	triples := 0
	for _, r := range rows {
		for class, cell := range map[string][2]outcome{"c": r.c, "p": r.p, "r": r.r} {
			for i, at := range []time.Time{preAt, sunsetAt} {
				triples++
				for _, state := range strings.Split(results(r), "") {
					name := r.op + " " + r.head + " " + class + " " + []string{"pre", "post"}[i] + " -> " + state
					op := build(r, state)
					if class == "r" {
						w.reveal(r.head, op)
					}
					w.signer(r.head, class).sign(t, op)
					require.Equal(t, did.State(state), did.StateOf(op), name)
					d := w.dids[r.head]
					validator := w.v
					if r.op == create {
						// A registry that does not hold the DID yet. A reveal
						// changes the genesis, and so the DID.
						var err error
						d, err = did.DeriveFromGenesis(op)
						require.NoError(t, err)
						w.v = NewValidator(storetest.Memory(t), did.NetworkProd, 0)
					}
					want := cell[i].refused
					if want == nil && !strings.Contains(cell[i].states, state) {
						want = did.ErrNoPQPath
					}
					if want != nil {
						w.refuse(d, op, at, &sunsetAt, want, name)
						if i == 0 {
							w.refuse(d, op, at, nil, want, name+", no sunset")
						}
					} else if acc, err := w.check(d, op, at, &sunsetAt); assert.NoError(t, err, name) {
						assert.Equal(t, did.SignerClass(class), acc.Class, name)
						assert.Equal(t, r.op == create, acc.Genesis, name)
						assert.Equal(t, r.op != create && strings.HasPrefix(r.head, "car"), acc.HeadControlled, name)
						controller, controllerHead := "", ""
						if op.ControlReveal != nil {
							controller, controllerHead = w.ctrl, w.ctrlHead
						}
						assert.Equal(t, controller, acc.Controller, name)
						assert.Equal(t, controllerHead, acc.ControllerHead, name)
					}
					w.v = validator
				}
			}
		}
	}
	assert.Equal(t, 132+12, triples, "the matrix of spec §4.6 and the rows of dimo_move")
}

// A DID with post-quantum rotation keys takes no classical signature, whichever
// operation carries it and whenever, however good its key used to be.
func TestClassicalChangeToLockedDIDIsRefused(t *testing.T) {
	w := newWorld(t)
	// Both DIDs were classical, and their old keys sign.
	wallet, custody, pq := newAppKey(t), newAppKey(t), newPQKey(t)
	owner, head := w.create(wallet.sign(t, person(wallet.did)))
	ownerHead := w.accept(owner, wallet.sign(t, after(person(pq.did), did.OpTypeCreate, head)), preAt, &sunsetAt)
	car, head := w.create(custody.sign(t, carState(w.controlCommitment, custody.did)))
	carHead := w.accept(car, custody.sign(t, after(carState(w.controlCommitment, pq.did), did.OpTypeCreate, head)), preAt, &sunsetAt)

	fresh := func(era uint64) string { c, _ := w.commitControl(w.ctrl, era); return c }
	end := func(prev string) *did.Operation {
		return after(&did.Operation{Services: map[string]did.Service{}}, did.OpTypeTombstone, prev)
	}
	next := newAppKey(t).did
	for name, c := range map[string]struct {
		did string
		key appKey
		op  *did.Operation
	}{
		"a person's update":    {owner, wallet, after(person(wallet.did), did.OpTypeCreate, ownerHead)},
		"a person's tombstone": {owner, wallet, end(ownerHead)},
		"a car's update":       {car, custody, after(carState(w.controlCommitment, custody.did), did.OpTypeCreate, carHead)},
		"a car's tombstone":    {car, custody, end(carHead)},
		"a transfer":           {car, custody, after(carState(fresh(1), next), did.OpTypeTransfer, carHead)},
		"a revoke_since":       {car, custody, after(carState(fresh(1), next), did.OpTypeRevokeSince, carHead)},
		"a move":               {car, custody, after(carState(fresh(0), next), did.OpTypeMove, carHead)},
	} {
		t.Run(name, func(t *testing.T) {
			op := c.key.sign(t, c.op)
			w.refuse(c.did, op, preAt, nil, did.ErrClassicalOnLocked, "no sunset")
			w.refuse(c.did, op, preAt, &sunsetAt, did.ErrClassicalOnLocked, "before the sunset")
			w.refuse(c.did, op, sunsetAt, &sunsetAt, did.ErrClassicalOnLocked, "after it")
			// The locked key signs the same operation.
			_, err := w.check(c.did, pq.sign(t, c.op), preAt, &sunsetAt)
			assert.NoError(t, err)
		})
	}
}

// noLogStore fails every read that costs more than one row.
type noLogStore struct{ store.Store }

var errLogRead = errors.New("the log was read")

func (noLogStore) GetLog(context.Context, string) ([]store.OperationRecord, error) {
	return nil, errLogRead
}
func (noLogStore) LogSize(context.Context, string) (int, int64, error) { return 0, 0, errLogRead }

// An operation that breaks a post-quantum rule is refused from the head alone:
// it never costs its sender's victim a read of the log.
func TestPQRuleFailureNeverReadsTheLog(t *testing.T) {
	w := newWorld(t)
	w.v = NewValidator(noLogStore{w.st}, did.NetworkProd, 0)
	next, stranger := newAppKey(t), newPQKey(t)
	update := func(name string) *did.Operation {
		op := person(next.did, w.commitment)
		if strings.HasPrefix(name, "car") {
			op = carState(w.controlCommitment, next.did)
		}
		return after(op, did.OpTypeCreate, w.heads[name])
	}
	classicalController := newAppKey(t)
	cc, ccHead := w.fresh().create(classicalController.sign(t, person(classicalController.did)))
	commitment, salt := w.commitControl(cc, 0)
	car, carHead := w.fresh().create(w.custody.sign(t, carState(commitment, w.custody.did)))

	revealed := func(name string, edit func(*did.Operation)) *did.Operation {
		op := w.reveal(name, update(name))
		edit(op)
		return op
	}
	asIs := func(*did.Operation) {}
	for name, c := range map[string]struct {
		did  string
		key  appKey
		op   *did.Operation
		at   time.Time
		want error
	}{
		"classical on a locked DID":     {w.dids["person L"], w.phone, update("person L"), preAt, did.ErrClassicalOnLocked},
		"classical after the sunset":    {w.dids["person K"], w.wallet, update("person K"), sunsetAt, did.ErrClassicalAfterSunset},
		"a reveal before the sunset":    {w.dids["person K"], w.pq, revealed("person K", asIs), preAt, did.ErrRevealBeforeSunset},
		"a car's before the sunset":     {w.dids["car K"], w.controller, revealed("car K", asIs), preAt, did.ErrRevealBeforeSunset},
		"nothing to reveal":             {w.dids["person C"], w.pq, revealed("person C", asIs), sunsetAt, did.ErrNothingToReveal},
		"a pqReveal that opens nothing": {w.dids["person K"], stranger, revealed("person K", func(o *did.Operation) { o.PQReveal.Key = stranger.did }), sunsetAt, did.ErrRevealMismatch},
		"another era":                   {w.dids["car K"], w.controller, revealed("car K", func(o *did.Operation) { o.ControlReveal.Era = 1 }), sunsetAt, did.ErrRevealMismatch},
		"a stale controller head":       {w.dids["car K"], w.controller, revealed("car K", func(o *did.Operation) { o.ControlReveal.ControllerHead = w.heads["car L"] }), sunsetAt, did.ErrStaleControllerHead},
		"a classical controller": {car, w.controller, after(func() *did.Operation {
			op := carState(commitment, next.did)
			op.ControlReveal = &did.ControlReveal{Controller: cc, ControllerHead: ccHead, Salt: salt}
			return op
		}(), did.OpTypeCreate, carHead), sunsetAt, did.ErrControllerNotLocked},
		"no key of the alg": {w.dids["person K"], w.pq, update("person K"), sunsetAt, did.ErrNoKeyForAlg},
		"a stranger's key":  {w.dids["person L"], stranger, update("person L"), sunsetAt, did.ErrBadSignature},
		"no way back after the sunset": {w.dids["person L"], w.pq, after(person(next.did), did.OpTypeCreate, w.heads["person L"]),
			sunsetAt, did.ErrNoPQPath},
	} {
		t.Run(name, func(t *testing.T) {
			w.refuse(c.did, c.key.sign(t, c.op), c.at, &sunsetAt, c.want)
		})
	}

	// The same store does fail an operation that passes them.
	_, err := w.v.CheckSubmission(context.Background(), w.dids["person K"], w.wallet.sign(t, update("person K")), preAt, &sunsetAt)
	assert.ErrorIs(t, err, errLogRead)
	_, ok := IsRejection(err)
	assert.False(t, ok)
}

// A controlReveal names the controller operation whose keys sign it. Once the
// controller has moved on, those keys may be gone, and it is refused.
func TestStaleControllerHeadIsRefused(t *testing.T) {
	w := newWorld(t)
	car := w.dids["car K"]
	take := func(key appKey, head string) *did.Operation {
		op := after(carState(w.controlCommitment, w.carPQ.did), did.OpTypeCreate, w.heads["car K"])
		op.ControlReveal = &did.ControlReveal{Controller: w.ctrl, ControllerHead: head, Salt: w.controlSalt}
		return key.sign(t, op)
	}
	before := take(w.controller, w.ctrlHead)
	_, err := w.check(car, before, sunsetAt, &sunsetAt)
	require.NoError(t, err)

	rotated := newPQKey(t)
	head := w.accept(w.ctrl, w.controller.sign(t, after(person(rotated.did), did.OpTypeCreate, w.ctrlHead)), sunsetAt, &sunsetAt)
	w.refuse(car, before, sunsetAt, &sunsetAt, did.ErrStaleControllerHead)
	w.refuse(car, take(rotated, w.ctrlHead), sunsetAt, &sunsetAt, did.ErrStaleControllerHead)
	w.refuse(car, take(w.controller, head), sunsetAt, &sunsetAt, did.ErrBadSignature)
	_, err = w.check(car, take(rotated, head), sunsetAt, &sunsetAt)
	assert.NoError(t, err)

	// A tombstoned controller can take nothing.
	end := w.accept(w.ctrl, rotated.sign(t, after(&did.Operation{Services: map[string]did.Service{}}, did.OpTypeTombstone, head)), sunsetAt, &sunsetAt)
	w.refuse(car, take(rotated, head), sunsetAt, &sunsetAt, did.ErrStaleControllerHead)
	w.refuse(car, take(rotated, end), sunsetAt, &sunsetAt, did.ErrControllerNotLocked)
}

// downStore cannot read one DID's head.
type downStore struct {
	store.Store
	did string
	err error
}

func (s downStore) Head(ctx context.Context, d string) (*did.Operation, string, bool, error) {
	if d == s.did {
		return nil, "", false, s.err
	}
	return s.Store.Head(ctx, d)
}

// A store that does not answer about the controller is an outage: the registry
// answers 500 and a mirror tries again, where a rejection would halt it for
// good.
func TestControllerHeadOutageIsNoRejection(t *testing.T) {
	w := newWorld(t)
	down := errors.New("connection refused")
	op := w.controller.sign(t, w.reveal("car K", after(carState(w.controlCommitment, w.carPQ.did), did.OpTypeCreate, w.heads["car K"])))
	w.v = NewValidator(downStore{w.st, w.ctrl, down}, did.NetworkProd, 0)
	acc, err := w.check(w.dids["car K"], op, sunsetAt, &sunsetAt)
	assert.Nil(t, acc)
	assert.ErrorIs(t, err, down)
	_, ok := IsRejection(err)
	assert.False(t, ok, "%v", err)

	// Who controls a car is private until a reveal of it is stored. This one
	// was not, so neither the answer nor the log line names the controller.
	var logged bytes.Buffer
	f := &fixture{t: t, app: fiber.New(fiber.Config{DisableStartupMessage: true})}
	f.app.Post("/:did", NewSubmitHandler(downStore{w.st, w.ctrl, down}, did.NetworkProd, 0, zerolog.New(&logged)).Handle)
	status, body := f.postOp("/"+w.dids["car K"], op)
	assert.Equal(t, http.StatusInternalServerError, status)
	assert.NotContains(t, string(body), w.ctrl)
	assert.Contains(t, logged.String(), w.dids["car K"])
	assert.Contains(t, logged.String(), down.Error())
	assert.NotContains(t, logged.String(), w.ctrl)
	assert.NotContains(t, logged.String(), w.controlSalt)
}

// takeCar is the transfer by which key takes the locked car for itself, on the
// authority of the car's controller.
func (w *world) takeCar(car, carHead, ctrl, ctrlHead, salt string, key appKey) *did.Operation {
	w.t.Helper()
	commitment, _ := w.commitControl("did:dimo:abcdefghijklmnopqrstuvwx", 1)
	op := after(carState(commitment, key.did), did.OpTypeTransfer, carHead)
	op.ControlReveal = &did.ControlReveal{Controller: ctrl, ControllerHead: ctrlHead, Salt: salt}
	return key.sign(w.t, op)
}

// A known property, not a defect: a locked car is only as strong as its
// controller DID (spec §2, §14 D1). Whoever holds the controller's classical key
// before the sunset can lock the controller to a post-quantum key of its own,
// and from the sunset on that key acts for the controller's cars, locked ones
// included. The same path is how a car whose own post-quantum key is lost is
// recovered, which is why it stays. The answer is to lock the controller first:
// TestLockedControllerProtectsItsLockedCar.
func TestLockedCarIsOnlyAsStrongAsItsController(t *testing.T) {
	for _, state := range []string{"C", "K"} {
		t.Run("controller "+state, func(t *testing.T) {
			w := newWorld(t)
			ctrl, stolen, attacker := w.dids["person "+state], w.wallet, newPQKey(t)
			commitment, salt := w.commitControl(ctrl, 0)
			car, carHead := w.create(w.carPQ.sign(t, carState(commitment, w.carPQ.did)))

			// Before the sunset the stolen key does nothing to the car itself.
			w.refuse(car, stolen.sign(t, after(carState(commitment, stolen.did), did.OpTypeCreate, carHead)), preAt, &sunsetAt, did.ErrClassicalOnLocked)
			// It locks the controller to the attacker's key, which must wait.
			ctrlHead := w.accept(ctrl, stolen.sign(t, after(person(attacker.did), did.OpTypeCreate, w.heads["person "+state])), preAt, &sunsetAt)
			take := w.takeCar(car, carHead, ctrl, ctrlHead, salt, attacker)
			w.refuse(car, take, preAt, &sunsetAt, did.ErrRevealBeforeSunset)

			// At the sunset the car is the attacker's.
			carHead = w.accept(car, take, sunsetAt, &sunsetAt)
			back := after(carState(*take.ControlCommitment, w.carPQ.did), did.OpTypeCreate, carHead)
			w.refuse(car, w.carPQ.sign(t, back), sunsetAt, &sunsetAt, did.ErrBadSignature, "the owner's key is gone")
		})
	}
}

// The same attacker, with the classical key of a controller that is locked
// already, gets nowhere: not to the controller, and so not to its car.
func TestLockedControllerProtectsItsLockedCar(t *testing.T) {
	w := newWorld(t)
	ctrl, stolen, owner, attacker := w.dids["person C"], w.wallet, newPQKey(t), newPQKey(t)
	commitment, salt := w.commitControl(ctrl, 0)
	car, carHead := w.create(w.carPQ.sign(t, carState(commitment, w.carPQ.did)))
	ctrlHead := w.accept(ctrl, stolen.sign(t, after(person(owner.did), did.OpTypeCreate, w.heads["person C"])), preAt, &sunsetAt)

	capture := stolen.sign(t, after(person(attacker.did), did.OpTypeCreate, ctrlHead))
	w.refuse(ctrl, capture, preAt, &sunsetAt, did.ErrClassicalOnLocked, "before the sunset")
	w.refuse(ctrl, capture, sunsetAt, &sunsetAt, did.ErrClassicalOnLocked, "after it")
	w.refuse(car, w.takeCar(car, carHead, ctrl, ctrlHead, salt, attacker), sunsetAt, &sunsetAt, did.ErrBadSignature)

	// The controller's own key can act for the car, whose key may be lost.
	_, err := w.check(car, w.takeCar(car, carHead, ctrl, ctrlHead, salt, owner), sunsetAt, &sunsetAt)
	assert.NoError(t, err)
}

// A seller cannot leave one of its keys on the car it sells, whatever the class
// of the keys and wherever in the list it stands.
func TestTransferKeepsKeys(t *testing.T) {
	for state, newKey := range map[string]func(*testing.T) appKey{"K": newAppKey, "L": newPQKey} {
		t.Run(state, func(t *testing.T) {
			l := newLedger(t)
			first, second, buyer, buyerSecond := newKey(t), newKey(t), newKey(t), newKey(t)
			commitment, _ := l.commitControl("did:dimo:abcdefghijklmnopqrstuvwx", 0)
			car, head := l.create(first.sign(t, carState(commitment, first.did, second.did)))
			require.Equal(t, did.State(state), did.StateOf(carState(commitment, first.did)))
			sale := func(keys ...string) *did.Operation {
				c, _ := l.commitControl("did:dimo:abcdefghijklmnopqrstuvwx", 1)
				return first.sign(t, after(carState(c, keys...), did.OpTypeTransfer, head))
			}
			l.refuse(car, sale(first.did), preAt, nil, did.ErrTransferKeepsKeys, "the only key")
			l.refuse(car, sale(first.did, buyer.did), preAt, nil, did.ErrTransferKeepsKeys, "the signer's, first")
			l.refuse(car, sale(buyer.did, second.did), preAt, nil, did.ErrTransferKeepsKeys, "the other one, last")
			_, err := l.check(car, sale(buyer.did, buyerSecond.did), preAt, nil)
			assert.NoError(t, err)
		})
	}
}

// Both accounts of a move are one person's, and a revoke_since rotates the keys
// it wants to: either may keep one.
func TestMoveMayKeepItsKey(t *testing.T) {
	l := newLedger(t)
	custody := newAppKey(t)
	commitment, _ := l.commitControl("did:dimo:abcdefghijklmnopqrstuvwx", 0)
	car, head := l.create(custody.sign(t, carState(commitment, custody.did)))
	for _, typ := range []string{did.OpTypeMove, did.OpTypeRevokeSince} {
		c, _ := l.commitControl("did:dimo:abcdefghijklmnopqrstuvwx", 1)
		_, err := l.check(car, custody.sign(t, after(carState(c, custody.did), typ, head)), preAt, nil)
		assert.NoError(t, err, typ)
	}
}

// Before the sunset a classical key may hand its DID, or its car, to a
// post-quantum one. It signs nothing after that.
func TestClassicalLock(t *testing.T) {
	for _, name := range []string{"person C", "person K", "car K"} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			locked := func(key appKey) *did.Operation {
				if name == "car K" {
					return carState(w.controlCommitment, key.did)
				}
				return person(key.did)
			}
			d, old, pq, pq2 := w.dids[name], w.signer(name, "c"), newPQKey(t), newPQKey(t)
			head := w.accept(d, old.sign(t, after(locked(pq), did.OpTypeCreate, w.heads[name])), preAt, &sunsetAt)
			w.refuse(d, old.sign(t, after(locked(pq2), did.OpTypeCreate, head)), preAt, &sunsetAt, did.ErrClassicalOnLocked)
			head = w.accept(d, pq.sign(t, after(locked(pq2), did.OpTypeCreate, head)), sunsetAt, &sunsetAt)
			w.refuse(d, pq.sign(t, after(locked(pq), did.OpTypeCreate, head)), sunsetAt, &sunsetAt, did.ErrBadSignature)
			if name == "person K" {
				// Locking removed the commitment.
				w.refuse(d, w.pq.sign(t, w.reveal(name, after(locked(w.pq), did.OpTypeCreate, head))), sunsetAt, &sunsetAt, did.ErrNothingToReveal)
			}
		})
	}
}

// A post-quantum key may go back to classical keys until the sunset. From then
// on it may only leave a state that a post-quantum key can still change.
func TestUnlockBeforeSunset(t *testing.T) {
	w := newWorld(t)
	d, wallet := w.dids["person L"], newAppKey(t)
	unlock := func(commits ...string) *did.Operation {
		return w.pq.sign(t, after(person(wallet.did, commits...), did.OpTypeCreate, w.heads["person L"]))
	}
	w.refuse(d, unlock(), sunsetAt, &sunsetAt, did.ErrNoPQPath)
	_, err := w.check(d, unlock(w.commitment), sunsetAt, &sunsetAt)
	require.NoError(t, err)

	head := w.accept(d, unlock(), preAt, &sunsetAt)
	head = w.accept(d, wallet.sign(t, after(person(wallet.did, w.commitment), did.OpTypeCreate, head)), preAt, &sunsetAt)
	// The commitment made in time still takes the DID over.
	op := w.reveal("person K", after(person(w.pq.did), did.OpTypeCreate, head))
	w.accept(d, w.pq.sign(t, op), sunsetAt, &sunsetAt)
}

// What POST /:did answers: a 400 with the reason, and no salt.
func TestSubmitPQRefusals(t *testing.T) {
	f := newFixture(t)
	wallet, pq := newAppKey(t), newPQKey(t)
	commitment, salt := newLedger(t).commit(pq)
	genesis := wallet.sign(t, person(wallet.did, commitment))
	d, err := did.DeriveFromGenesis(genesis)
	require.NoError(t, err)
	status, body := f.postOp("/"+d, genesis)
	require.Equal(t, http.StatusOK, status, string(body))
	head := cidOf(t, body)

	op := after(person(pq.did), did.OpTypeCreate, head)
	op.PQReveal = &did.PQReveal{Key: pq.did, Salt: salt}
	status, body = f.postOp("/"+d, pq.sign(t, op))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.JSONEq(t, `{"error":"`+did.ErrRevealBeforeSunset.Error()+`"}`, string(body))

	status, body = f.postOp("/"+d, wallet.sign(t, after(person(pq.did), did.OpTypeCreate, head)))
	require.Equal(t, http.StatusOK, status, string(body))
	head = cidOf(t, body)
	status, body = f.postOp("/"+d, wallet.sign(t, after(person(wallet.did), did.OpTypeCreate, head)))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.JSONEq(t, `{"error":"`+did.ErrClassicalOnLocked.Error()+`"}`, string(body))
	status, body = f.postOp("/"+d, pq.sign(t, after(person(pq.did), did.OpTypeCreate, head)))
	assert.Equal(t, http.StatusOK, status, string(body))

	log, err := f.st.GetLog(context.Background(), d)
	require.NoError(t, err)
	states := make([]did.State, len(log))
	for i := range log {
		states[i] = did.StateOf(&log[i].Operation)
	}
	assert.True(t, slices.Equal([]did.State{did.StateCommitted, did.StateLocked, did.StateLocked}, states), "%v", states)
}
