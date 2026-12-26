package did

import (
	"context"
	"crypto/mldsa"
	"errors"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// heads is a HeadReader over the head of each DID.
type heads map[string]*Operation

func (h heads) Head(_ context.Context, d string) (*Operation, string, bool, error) {
	op, ok := h[d]
	if !ok {
		return nil, "", false, nil
	}
	cid, err := ComputeCID(op)
	return op, cid, true, err
}

// brokenHeads is a store that does not answer.
type brokenHeads struct{ err error }

func (h brokenHeads) Head(context.Context, string) (*Operation, string, bool, error) {
	return nil, "", false, h.err
}

func TestStateOf(t *testing.T) {
	_, p256 := generateTestKey(t)
	k1priv, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	k1 := didkey.NewSecp256k1Signer(k1priv).DIDKey()
	pq65, pq87 := pqSigner(t, mldsa.MLDSA65(), 0).DIDKey(), pqSigner(t, mldsa.MLDSA87(), 0).DIDKey()
	commitment := ptr(testCommitment(t, "did:dimo:avis", 0))

	for name, c := range map[string]struct {
		op   Operation
		want State
	}{
		"P-256":     {Operation{Type: OpTypeCreate, RotationKeys: []string{p256}}, StateClassical},
		"secp256k1": {Operation{Type: OpTypeCreate, RotationKeys: []string{k1, p256}}, StateClassical},
		// A verification method signs no operation, so its class is not the DID's.
		"classical, with a post-quantum verification method": {Operation{Type: OpTypeCreate, RotationKeys: []string{p256},
			VerificationMethods: map[string]string{"pq": pq65}}, StateClassical},
		"pqCommits":              {Operation{Type: OpTypeCreate, RotationKeys: []string{p256}, PQCommits: []string{"zQm"}}, StateCommitted},
		"a car":                  {Operation{Type: OpTypeCreate, RotationKeys: []string{k1}, ControlCommitment: commitment}, StateCommitted},
		"a car after a transfer": {Operation{Type: OpTypeTransfer, RotationKeys: []string{p256}, ControlCommitment: commitment}, StateCommitted},
		"ML-DSA-65":              {Operation{Type: OpTypeCreate, RotationKeys: []string{pq65}}, StateLocked},
		"ML-DSA-87":              {Operation{Type: OpTypeCreate, RotationKeys: []string{pq87, pq65}}, StateLocked},
		"a car on a post-quantum key": {Operation{Type: OpTypeMove, RotationKeys: []string{pq65},
			ControlCommitment: commitment}, StateLocked},
		"a tombstone":               {Operation{Type: OpTypeTombstone}, StateTombstone},
		"a tombstone with a reveal": {Operation{Type: OpTypeTombstone, PQReveal: &PQReveal{Key: pq65}}, StateTombstone},
	} {
		assert.Equal(t, c.want, StateOf(&c.op), name)
	}
}

// Every signer class, result state and kind of operation, against no sunset,
// one microsecond before it, and the sunset itself, which counts as after.
func TestCheckPQ(t *testing.T) {
	_, k := generateTestKey(t)
	pq := pqSigner(t, mldsa.MLDSA65(), 0).DIDKey()
	commitment := ptr(testCommitment(t, "did:dimo:avis", 0))
	states := map[string]Operation{
		"C":     {Type: OpTypeCreate, RotationKeys: []string{k}},
		"K":     {Type: OpTypeCreate, RotationKeys: []string{k}, PQCommits: testCommits(t, 0)},
		"K car": {Type: OpTypeCreate, RotationKeys: []string{k}, ControlCommitment: commitment},
		"L":     {Type: OpTypeCreate, RotationKeys: []string{pq}},
		"L car": {Type: OpTypeCreate, RotationKeys: []string{pq}, ControlCommitment: commitment},
	}
	op := func(kind, state string) *Operation {
		if kind == "tombstone" {
			return &Operation{Type: OpTypeTombstone, Prev: ptr("cid")}
		}
		o := states[state]
		if kind != "genesis" {
			o.Prev = ptr("cid")
		}
		if kind != "genesis" && kind != "update" {
			o.Type = kind
		}
		return &o
	}

	algOf := map[SignerClass]string{SignerClassical: didkey.AlgES256, SignerPQ: didkey.AlgMLDSA65, SignerReveal: didkey.AlgMLDSA87}
	sunset := time.Date(2029, 7, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		signer            SignerClass
		kind, state       string
		preSunset, onward error
	}{
		{SignerClassical, "genesis", "C", nil, ErrClassicalAfterSunset},
		{SignerClassical, "genesis", "K", nil, nil},
		{SignerClassical, "genesis", "K car", nil, nil},
		{SignerClassical, "genesis", "L", nil, ErrClassicalAfterSunset},
		{SignerClassical, "genesis", "L car", nil, ErrClassicalAfterSunset},
		{SignerClassical, "update", "C", nil, ErrClassicalAfterSunset},
		{SignerClassical, "update", "K", nil, ErrClassicalAfterSunset},
		{SignerClassical, "update", "K car", nil, ErrClassicalAfterSunset},
		{SignerClassical, "update", "L", nil, ErrClassicalAfterSunset},
		{SignerClassical, OpTypeTransfer, "K car", nil, ErrClassicalAfterSunset},
		{SignerClassical, OpTypeRevokeSince, "L car", nil, ErrClassicalAfterSunset},
		{SignerClassical, OpTypeMove, "K car", nil, ErrClassicalAfterSunset},
		{SignerClassical, "tombstone", "T", nil, ErrClassicalAfterSunset},

		{SignerPQ, "genesis", "C", nil, ErrNoPQPath},
		{SignerPQ, "genesis", "K", nil, nil},
		{SignerPQ, "genesis", "L", nil, nil},
		{SignerPQ, "genesis", "L car", nil, nil},
		{SignerPQ, "update", "C", nil, ErrNoPQPath},
		{SignerPQ, "update", "K", nil, nil},
		{SignerPQ, "update", "L", nil, nil},
		{SignerPQ, OpTypeTransfer, "K car", nil, nil},
		{SignerPQ, OpTypeMove, "L car", nil, nil},
		{SignerPQ, "tombstone", "T", nil, nil},

		{SignerReveal, "update", "C", ErrRevealBeforeSunset, ErrNoPQPath},
		{SignerReveal, "update", "K", ErrRevealBeforeSunset, nil},
		{SignerReveal, "update", "L", ErrRevealBeforeSunset, nil},
		{SignerReveal, OpTypeTransfer, "K car", ErrRevealBeforeSunset, nil},
		{SignerReveal, OpTypeRevokeSince, "K car", ErrRevealBeforeSunset, nil},
		{SignerReveal, OpTypeMove, "L car", ErrRevealBeforeSunset, nil},
		{SignerReveal, "tombstone", "T", ErrRevealBeforeSunset, nil},
	} {
		name := string(c.signer) + " " + c.kind + " " + c.state
		o := op(c.kind, c.state)
		o.Alg = algOf[c.signer]
		assert.Equal(t, c.preSunset, CheckPQ(o, c.signer, sunset, nil), "%s, no sunset", name)
		assert.Equal(t, c.preSunset, CheckPQ(o, c.signer, sunset.Add(-time.Microsecond), &sunset), "%s, S - 1 µs", name)
		assert.Equal(t, c.onward, CheckPQ(o, c.signer, sunset, &sunset), "%s, S", name)
		assert.Equal(t, c.onward, CheckPQ(o, c.signer, sunset.Add(time.Hour), &sunset), "%s, S + 1 h", name)
	}

	// An operation that carries a reveal is held to rule 3 whatever class its
	// caller says. The class travels to the store apart from the operation, and
	// a wrong one must not open a commitment early.
	reveals := map[string]func(*Operation){
		"pqReveal":      func(o *Operation) { o.PQReveal = &PQReveal{Key: pq, Salt: testSalt(0)} },
		"controlReveal": func(o *Operation) { o.ControlReveal = &ControlReveal{Controller: "did:dimo:avis"} },
	}
	for name, reveal := range reveals {
		for _, kind := range []string{"update", OpTypeTransfer, "tombstone"} {
			o := op(kind, "L car")
			reveal(o)
			for signer, onward := range map[SignerClass]error{
				SignerClassical: ErrClassicalAfterSunset, SignerPQ: nil, SignerReveal: nil,
			} {
				o.Alg = algOf[signer]
				msg := name + " as " + string(signer) + " on " + kind
				assert.Equal(t, ErrRevealBeforeSunset, CheckPQ(o, signer, sunset, nil), "%s, no sunset", msg)
				assert.Equal(t, ErrRevealBeforeSunset, CheckPQ(o, signer, sunset.Add(-time.Microsecond), &sunset), "%s, S - 1 µs", msg)
				assert.Equal(t, onward, CheckPQ(o, signer, sunset, &sunset), "%s, S", msg)
			}
		}
	}

	// A class that is none of the three is the caller's mistake, at any time:
	// even on an operation that every real class may sign.
	noVerdict := func(o *Operation, signer SignerClass) {
		t.Helper()
		assert.ErrorContains(t, CheckPQ(o, signer, sunset, nil), "signer class", "%q %q, no sunset", signer, o.Alg)
		assert.ErrorContains(t, CheckPQ(o, signer, sunset.Add(-time.Microsecond), &sunset), "signer class", "%q %q, S - 1 µs", signer, o.Alg)
		assert.ErrorContains(t, CheckPQ(o, signer, sunset, &sunset), "signer class", "%q %q, S", signer, o.Alg)
	}
	for _, o := range []*Operation{op("update", "L"), op("genesis", "K"), op("tombstone", "T")} {
		for _, signer := range []SignerClass{"", "x", "C"} {
			o.Alg = didkey.AlgMLDSA65
			noVerdict(o, signer)
		}
		// So is one that cannot have made a signature of the operation's alg:
		// a class that says "p" for a classical signature would let it in after
		// the sunset, and past a freeze.
		for signer, algs := range map[SignerClass][]string{
			SignerClassical: {didkey.AlgMLDSA65, didkey.AlgMLDSA87, "", "ML-DSA-44"},
			SignerPQ:        {didkey.AlgES256, didkey.AlgES256K, "", "ML-DSA-44"},
			SignerReveal:    {didkey.AlgES256, didkey.AlgES256K, "", "ML-DSA-44"},
		} {
			for _, o.Alg = range algs {
				noVerdict(o, signer)
			}
		}
	}
	for signer, algs := range map[SignerClass][]string{
		SignerClassical: {didkey.AlgES256, didkey.AlgES256K}, SignerPQ: {didkey.AlgMLDSA65, didkey.AlgMLDSA87},
	} {
		for _, alg := range algs {
			o := op("genesis", "K")
			o.Alg = alg
			assert.NoError(t, CheckPQ(o, signer, sunset, &sunset), "%q %q", signer, alg)
		}
	}
}

// What the store runs again at the time it stamps: the post-quantum rules, and
// the skew of a signed effectiveAt.
func TestCheckAtTime(t *testing.T) {
	at := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	dated := func(typ string, d time.Duration) *Operation {
		op := updateOfType(t, typ)
		op.EffectiveAt = ptr(at.Add(d).Format(time.RFC3339))
		return op
	}
	for _, typ := range []string{OpTypeTransfer, OpTypeRevokeSince, OpTypeMove, OpTypeTombstone} {
		for _, d := range []time.Duration{0, MaxClockSkew, -MaxClockSkew} {
			assert.NoError(t, CheckAtTime(dated(typ, d), SignerClassical, true, at, nil), "%s %s", typ, d)
		}
		for _, d := range []time.Duration{MaxClockSkew + time.Second, -MaxClockSkew - time.Second} {
			assert.ErrorContains(t, CheckAtTime(dated(typ, d), SignerClassical, true, at, nil), "effectiveAt must be within", "%s %s", typ, d)
		}
		undated := dated(typ, 0)
		undated.EffectiveAt = nil
		assert.ErrorContains(t, CheckAtTime(undated, SignerClassical, true, at, nil), "effectiveAt is required", typ)
	}

	// Only a car's tombstone closes an era, and a plain update has no time.
	assert.NoError(t, CheckAtTime(dated(OpTypeTombstone, -time.Hour), SignerClassical, false, at, nil))
	assert.NoError(t, CheckAtTime(updateOfType(t, OpTypeTombstone), SignerClassical, false, at, nil))
	assert.NoError(t, CheckAtTime(updateOfType(t, OpTypeCreate), SignerClassical, true, at, nil))

	// The sunset is judged at the same time, and first.
	late := dated(OpTypeTransfer, -time.Hour)
	assert.ErrorIs(t, CheckAtTime(late, SignerClassical, true, at, &at), ErrClassicalAfterSunset)
	revealed := *late
	revealed.Alg = didkey.AlgMLDSA65
	assert.ErrorIs(t, CheckAtTime(&revealed, SignerReveal, true, at, nil), ErrRevealBeforeSunset)
	assert.ErrorIs(t, CheckAtTime(dated(OpTypeTombstone, 0), SignerClassical, false, at, &at), ErrClassicalAfterSunset)
}

// revealFixture is a person and a car in each state, and the car's controller.
type revealFixture struct {
	heads                         heads
	person, committed, locked     *Operation // C, K (commits to key and salt) and L
	car, lockedCar                *Operation // K and L, both opening to the controller at era 0
	key                           didkey.Signer
	salt                          string
	controller                    string
	controllerOp                  *Operation // L
	controllerCID                 string
	opening                       ControlReveal
	controllerKey, controllerKey2 didkey.Signer
}

func newRevealFixture(t *testing.T) *revealFixture {
	t.Helper()
	f := &revealFixture{key: pqSigner(t, mldsa.MLDSA65(), 0x20), salt: testSalt(0x20),
		controllerKey: pqSigner(t, mldsa.MLDSA65(), 0x40), controllerKey2: pqSigner(t, mldsa.MLDSA87(), 0x60)}
	_, k := generateTestKey(t)
	person := Operation{Type: OpTypeCreate, RotationKeys: []string{k}, VerificationMethods: map[string]string{"signing": k}}
	with := func(edit func(*Operation)) *Operation { o := person; edit(&o); return &o }
	f.person = with(func(*Operation) {})
	f.committed = with(func(o *Operation) { o.PQCommits = testCommits(t, 0x00, 0x20) })
	f.locked = with(func(o *Operation) { o.RotationKeys = []string{f.key.DIDKey()} })

	f.controllerOp = with(func(o *Operation) {
		o.RotationKeys = []string{f.controllerKey.DIDKey(), f.controllerKey2.DIDKey()}
	})
	var err error
	f.controller, err = DeriveFromGenesis(f.controllerOp)
	require.NoError(t, err)
	f.controllerCID, err = ComputeCID(f.controllerOp)
	require.NoError(t, err)
	f.heads = heads{f.controller: f.controllerOp}

	f.opening = ControlReveal{Controller: f.controller, ControllerHead: f.controllerCID, Era: 0, Salt: testSalt(0x80)}
	c, err := control.Commit(control.Opening{Controller: f.controller, Era: 0, Salt: f.opening.Salt})
	require.NoError(t, err)
	f.car = &Operation{Type: OpTypeCreate, RotationKeys: []string{k}, ControlCommitment: &c}
	f.lockedCar = &Operation{Type: OpTypeCreate, RotationKeys: []string{f.key.DIDKey()}, ControlCommitment: &c}
	return f
}

func (f *revealFixture) pqReveal(key, salt string) *Operation {
	return &Operation{Type: OpTypeCreate, Prev: ptr("cid"), PQReveal: &PQReveal{Key: key, Salt: salt}}
}

func (f *revealFixture) controlReveal(edit func(*ControlReveal)) *Operation {
	r := f.opening
	edit(&r)
	return &Operation{Type: OpTypeCreate, Prev: ptr("cid"), ControlReveal: &r}
}

func TestAuthorizedKeys(t *testing.T) {
	f := newRevealFixture(t)
	asIs := func(*ControlReveal) {}
	plain := &Operation{Type: OpTypeCreate, Prev: ptr("cid"), RotationKeys: []string{"new"}}
	good := f.pqReveal(f.key.DIDKey(), f.salt)
	stranger := pqSigner(t, mldsa.MLDSA65(), 0x90).DIDKey()
	first := pqSigner(t, mldsa.MLDSA65(), 0x00).DIDKey()

	for name, c := range map[string]struct {
		head, op *Operation
		keys     []string
		revealed bool
		want     error
	}{
		"a genesis signs with its own keys":  {nil, f.person, f.person.RotationKeys, false, nil},
		"a genesis with a pqReveal":          {nil, good, nil, false, ErrRevealOnGenesis},
		"a genesis with a controlReveal":     {nil, f.controlReveal(asIs), nil, false, ErrRevealOnGenesis},
		"an update signs with the head's":    {f.person, plain, f.person.RotationKeys, false, nil},
		"on a committed DID too":             {f.committed, plain, f.committed.RotationKeys, false, nil},
		"on a locked DID too":                {f.locked, plain, f.locked.RotationKeys, false, nil},
		"on a car too, not its controller's": {f.car, plain, f.car.RotationKeys, false, nil},

		"pqReveal of the second commitment": {f.committed, good, []string{f.key.DIDKey()}, true, nil},
		"pqReveal of the first":             {f.committed, f.pqReveal(first, testSalt(0)), []string{first}, true, nil},
		"pqReveal on a car":                 {f.car, good, nil, false, ErrNothingToReveal},
		"pqReveal on a locked car":          {f.lockedCar, good, nil, false, ErrNothingToReveal},
		"pqReveal without commitments":      {f.person, good, nil, false, ErrNothingToReveal},
		"pqReveal on a locked DID":          {f.locked, good, nil, false, ErrNothingToReveal},
		"pqReveal, another salt":            {f.committed, f.pqReveal(f.key.DIDKey(), testSalt(0)), nil, false, ErrRevealMismatch},
		"pqReveal, another key":             {f.committed, f.pqReveal(stranger, f.salt), nil, false, ErrRevealMismatch},

		"controlReveal":                    {f.car, f.controlReveal(asIs), f.controllerOp.RotationKeys, true, nil},
		"controlReveal on a locked car":    {f.lockedCar, f.controlReveal(asIs), f.controllerOp.RotationKeys, true, nil},
		"controlReveal on a person":        {f.person, f.controlReveal(asIs), nil, false, ErrNothingToReveal},
		"controlReveal on a committed one": {f.committed, f.controlReveal(asIs), nil, false, ErrNothingToReveal},
		"controlReveal, another era":       {f.car, f.controlReveal(func(r *ControlReveal) { r.Era = 1 }), nil, false, ErrRevealMismatch},
		"controlReveal, another salt":      {f.car, f.controlReveal(func(r *ControlReveal) { r.Salt = testSalt(1) }), nil, false, ErrRevealMismatch},
		"controlReveal, another controller": {f.car, f.controlReveal(func(r *ControlReveal) {
			r.Controller = "did:dimo:abcdefghijklmnopqrstuvwx"
		}), nil, false, ErrRevealMismatch},
		"controlReveal, another head of the controller": {f.car, f.controlReveal(func(r *ControlReveal) {
			r.ControllerHead = "QmOld"
		}), nil, false, ErrStaleControllerHead},
	} {
		t.Run(name, func(t *testing.T) {
			keys, revealed, err := AuthorizedKeys(context.Background(), f.heads, c.head, c.op)
			assert.ErrorIs(t, err, c.want)
			assert.Equal(t, c.keys, keys)
			assert.Equal(t, c.revealed, revealed)
		})
	}

	// The controller's own head decides whether its keys may sign.
	cidOf := func(op *Operation) string { cid, err := ComputeCID(op); require.NoError(t, err); return cid }
	tombstone := &Operation{Type: OpTypeTombstone, Prev: &f.controllerCID}
	for name, c := range map[string]struct {
		heads  heads
		names  string
		reason error
	}{
		"an unknown controller":                  {heads{}, f.controllerCID, ErrStaleControllerHead},
		"a classical controller":                 {heads{f.controller: f.person}, cidOf(f.person), ErrControllerNotLocked},
		"a committed controller":                 {heads{f.controller: f.committed}, cidOf(f.committed), ErrControllerNotLocked},
		"a controller that is a car":             {heads{f.controller: f.car}, cidOf(f.car), ErrControllerNotLocked},
		"a controller that is a locked car":      {heads{f.controller: f.lockedCar}, cidOf(f.lockedCar), ErrControllerNotLocked},
		"a tombstoned controller":                {heads{f.controller: tombstone}, cidOf(tombstone), ErrControllerNotLocked},
		"a tombstoned one, by its former head":   {heads{f.controller: tombstone}, f.controllerCID, ErrStaleControllerHead},
		"a controller that left its locked head": {heads{f.controller: f.committed}, f.controllerCID, ErrStaleControllerHead},
	} {
		t.Run(name, func(t *testing.T) {
			op := f.controlReveal(func(r *ControlReveal) { r.ControllerHead = c.names })
			keys, revealed, err := AuthorizedKeys(context.Background(), c.heads, f.car, op)
			assert.ErrorIs(t, err, c.reason)
			assert.Nil(t, keys)
			assert.False(t, revealed)
		})
	}

	// A store that does not answer says nothing about the operation, and the
	// opening is checked before it is asked.
	down := errors.New("connection refused")
	_, _, err := AuthorizedKeys(context.Background(), brokenHeads{down}, f.car, f.controlReveal(asIs))
	var unread *HeadError
	require.ErrorAs(t, err, &unread)
	assert.ErrorIs(t, err, down)
	// The field is for code. The text is logged beside the car's DID, and who
	// controls a car is not public.
	assert.Equal(t, f.controller, unread.DID)
	assert.NotContains(t, err.Error(), f.controller)
	_, _, err = AuthorizedKeys(context.Background(), brokenHeads{down}, f.car, f.controlReveal(func(r *ControlReveal) { r.Era = 1 }))
	assert.ErrorIs(t, err, ErrRevealMismatch)
	assert.False(t, errors.As(err, &unread))
}

func TestAuthorize(t *testing.T) {
	f := newRevealFixture(t)
	classical, k := generateTestKey(t)
	other, _ := generateTestKey(t)
	for _, op := range []*Operation{f.person, f.committed, f.car} {
		op.RotationKeys = []string{k}
	}
	pq87 := pqSigner(t, mldsa.MLDSA87(), 0)
	update := func() *Operation {
		return &Operation{Type: OpTypeCreate, RotationKeys: []string{k}, Prev: ptr("cid")}
	}
	reveal := func() *Operation { return f.pqReveal(f.key.DIDKey(), f.salt) }
	controlled := func() *Operation { return f.controlReveal(func(*ControlReveal) {}) }

	for name, c := range map[string]struct {
		head   *Operation
		op     *Operation
		signer didkey.Signer
		class  SignerClass
		want   error
	}{
		"a classical genesis":         {nil, &Operation{RotationKeys: []string{k}}, classical, SignerClassical, nil},
		"a locked genesis":            {nil, &Operation{RotationKeys: []string{f.key.DIDKey()}}, f.key, SignerPQ, nil},
		"a locked genesis, classical": {nil, &Operation{RotationKeys: []string{f.key.DIDKey()}}, classical, "", ErrNoKeyForAlg},
		"a head's classical key":      {f.person, update(), classical, SignerClassical, nil},
		"a committed head's":          {f.committed, update(), classical, SignerClassical, nil},
		"a stranger's classical key":  {f.person, update(), other, "", ErrBadSignature},
		"a locked head's key":         {f.locked, update(), f.key, SignerPQ, nil},
		"a stranger's ML-DSA-65 key":  {f.locked, update(), f.controllerKey, "", ErrBadSignature},
		"the other parameter set":     {f.locked, update(), pq87, "", ErrNoKeyForAlg},
		// The committed key signs only through a reveal.
		"a committed key without a reveal": {f.committed, update(), f.key, "", ErrNoKeyForAlg},
		"a reveal":                         {f.committed, reveal(), f.key, SignerReveal, nil},
		"a reveal signed by the head":      {f.committed, reveal(), classical, "", ErrNoKeyForAlg},
		"a reveal signed by a stranger":    {f.committed, reveal(), f.controllerKey, "", ErrBadSignature},
		"a controller's key":               {f.car, controlled(), f.controllerKey, SignerReveal, nil},
		"a controller's other key":         {f.car, controlled(), f.controllerKey2, SignerReveal, nil},
		"a controller reveal by the car":   {f.car, controlled(), classical, "", ErrNoKeyForAlg},
		"a controller reveal, stranger":    {f.car, controlled(), f.key, "", ErrBadSignature},
		"a controller without a reveal":    {f.car, update(), f.controllerKey, "", ErrNoKeyForAlg},
		// A locked head refuses a classical signature before it looks for a key.
		"a classical key on a locked DID": {f.locked, update(), classical, "", ErrClassicalOnLocked},
		"a classical key on a locked car": {f.lockedCar, update(), classical, "", ErrClassicalOnLocked},
		// A reveal is judged as one, on a locked car too.
		"a classical reveal on a locked car": {f.lockedCar, controlled(), classical, "", ErrNoKeyForAlg},
		"a classical reveal, locked DID":     {f.locked, reveal(), classical, "", ErrNothingToReveal},
	} {
		t.Run(name, func(t *testing.T) {
			auth, err := Authorize(context.Background(), f.heads, c.head, sign(t, c.signer, c.op))
			if c.want != nil {
				assert.ErrorIs(t, err, c.want)
				assert.Nil(t, auth)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.class, auth.Class)
			assert.Equal(t, c.signer.DIDKey(), auth.Key.DIDKey())
		})
	}
}
