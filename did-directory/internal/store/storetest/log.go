package storetest

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/require"
)

// Log writes the lines of a registry's log. Every receipt is a true one, and
// nothing else is checked: it can write what a registry never would, as whoever
// steals its receipt key can.
type Log struct {
	Key    didkey.Signer // signs the receipts
	Sunset *string       // the sunset that the receipts of operations name
	Lines  []did.Line

	fx *Fixture
	tb testing.TB
	at time.Time
}

// Log returns a log that starts with entry 1 at the time given.
func (f *Fixture) Log(tb testing.TB, start time.Time) *Log {
	tb.Helper()
	l := &Log{Key: f.Receipt, fx: f, tb: tb, at: start.UTC().Truncate(time.Microsecond).Add(-time.Second)}
	l.Entry(f.First)
	return l
}

// next is the place of the next line: one seq and one second after the last.
func (l *Log) next() (int64, string) {
	l.at = l.at.Add(time.Second)
	return int64(len(l.Lines)) + 1, did.FormatCreatedAt(l.at)
}

// Branch returns a copy of the log that goes on by itself.
func (l *Log) Branch() *Log {
	branch := *l
	branch.Lines = slices.Clone(l.Lines)
	return &branch
}

// At is the createdAt of the last line.
func (l *Log) At() time.Time { return l.at }

// Wait makes the next line come d later than it would.
func (l *Log) Wait(d time.Duration) { l.at = l.at.Add(d) }

// Entry adds an entry. A sunset is in force from the next line on.
func (l *Log) Entry(e did.SignedEntry) did.EntryLine {
	l.tb.Helper()
	line := did.EntryLine{Entry: e.Entry, Sigs: e.Sigs}
	line.Seq, line.CreatedAt = l.next()
	l.Lines = append(l.Lines, Seal(l.tb, l.Key, did.Line{Entry: &line}))
	if e.Entry.Kind == did.KindSunset {
		l.Sunset = e.Entry.Value
	}
	return *l.Lines[len(l.Lines)-1].Entry
}

// Op adds a signed operation of d, or of the DID it makes if d is "".
func (l *Log) Op(d string, op *did.Operation) did.OpLine {
	l.tb.Helper()
	var err error
	if d == "" {
		d, err = did.DeriveFromGenesis(op)
		require.NoError(l.tb, err)
	}
	line := did.OpLine{DID: d, Operation: *op, PQSunset: l.Sunset}
	line.CID, err = did.ComputeCID(op)
	require.NoError(l.tb, err)
	line.Seq, line.CreatedAt = l.next()
	l.Lines = append(l.Lines, Seal(l.tb, l.Key, did.Line{Op: &line}))
	return *l.Lines[len(l.Lines)-1].Op
}

// Person adds an operation that leaves a person's DID with one rotation key,
// after prev, or that makes the DID if prev is nil.
func (l *Log) Person(signer didkey.Signer, rotation string, prev *did.OpLine) did.OpLine {
	l.tb.Helper()
	op := &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{rotation}, AlsoKnownAs: []string{},
		VerificationMethods: map[string]string{"signing": rotation}, Services: map[string]did.Service{}}
	d := ""
	if prev != nil {
		d, op.Prev = prev.DID, Ptr(prev.CID)
	}
	return l.Op(d, optest.Sign(l.tb, signer, op))
}

// SunsetNow adds an entry that puts the sunset at the time of the last line.
func (l *Log) SunsetNow() did.EntryLine {
	l.tb.Helper()
	return l.Entry(l.fx.Sign(did.KindSunset, Ptr(l.at.Format("2006-01-02T15:04:05Z")), nil, nil))
}

// Controller is a person with a post-quantum key, for cars.
type Controller struct {
	Key  didkey.Signer
	Head did.OpLine // its newest operation, for the test to keep
}

// Controller adds a controller.
func (l *Log) Controller() *Controller {
	l.tb.Helper()
	key, dk := optest.NewPQSigner(l.tb)
	return &Controller{Key: key, Head: l.Person(key, dk, nil)}
}

// Car is a car that is committed to a controller.
type Car struct {
	Head did.OpLine

	of   *Controller
	era  uint64
	salt string
}

// commit makes of the controller of car in an era, and returns the commitment.
func (l *Log) commit(car *Car, of *Controller, era uint64) *string {
	l.tb.Helper()
	salt, err := control.NewSalt()
	require.NoError(l.tb, err)
	commitment, err := control.Commit(control.Opening{Controller: of.Head.DID, Era: era, Salt: salt})
	require.NoError(l.tb, err)
	car.of, car.era, car.salt = of, era, salt
	return &commitment
}

// Car adds a car of a controller. A custody key signs for it until the first Reveal.
func (l *Log) Car(of *Controller) *Car {
	l.tb.Helper()
	custody, dk := optest.NewSigner(l.tb)
	car := &Car{}
	op := did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{dk}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{}, ControlCommitment: l.commit(car, of, 0)}
	car.Head = l.Op("", optest.Sign(l.tb, custody, &op))
	return car
}

// Reveal adds an operation of car that its controller signs, which shows who that
// is by a controlReveal. It transfers the car to another controller, unless that is
// nil.
func (l *Log) Reveal(car *Car, to *Controller) did.OpLine {
	l.tb.Helper()
	of := car.of
	op := did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{of.Key.DIDKey()}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{}, ControlCommitment: car.Head.Operation.ControlCommitment, Prev: Ptr(car.Head.CID),
		ControlReveal: &did.ControlReveal{Controller: of.Head.DID, ControllerHead: of.Head.CID, Era: car.era, Salt: car.salt}}
	if to != nil {
		op.Type, op.RotationKeys, op.EffectiveAt = did.OpTypeTransfer, []string{to.Key.DIDKey()}, Ptr(l.at.Add(time.Second).Format("2006-01-02T15:04:05Z"))
		op.ControlCommitment = l.commit(car, to, car.era+1)
	}
	car.Head = l.Op(car.Head.DID, optest.Sign(l.tb, of.Key, &op))
	return car.Head
}

// RevealedCar adds a controller, a car of its, the sunset, and an operation of the
// car that the controller signs, which shows who it is. It returns that operation
// and the controller's DID.
func (l *Log) RevealedCar() (op did.OpLine, controller string) {
	l.tb.Helper()
	of := l.Controller()
	car := l.Car(of)
	l.SunsetNow()
	return l.Reveal(car, nil), of.Head.DID
}

// Entries returns the entries' lines.
func (l *Log) Entries() []did.EntryLine {
	var out []did.EntryLine
	for _, line := range l.Lines {
		if line.Entry != nil {
			out = append(out, *line.Entry)
		}
	}
	return out
}

// Of returns the lines of d's operations.
func (l *Log) Of(d string) []did.OpLine {
	var out []did.OpLine
	for _, line := range l.Lines {
		if line.Op != nil && line.Op.DID == d {
			out = append(out, *line.Op)
		}
	}
	return out
}

// Seal returns a copy of l with key's receipt for what it says now.
func Seal(tb testing.TB, key didkey.Signer, l did.Line) did.Line {
	tb.Helper()
	sign := func(msg []byte, err error) string {
		tb.Helper()
		require.NoError(tb, err)
		receipt, err := key.SignDomain(context.Background(), didkey.DomainReceipt, msg)
		require.NoError(tb, err)
		return receipt
	}
	if l.Entry != nil {
		e := *l.Entry
		e.Receipt = sign(did.EntryReceiptMessage(&e))
		return did.Line{Entry: &e}
	}
	op := *l.Op
	op.Receipt = sign(did.OperationReceiptMessage(op.Seq, op.DID, op.CID, op.Operation.Sig, op.CreatedAt, op.PQSunset))
	return did.Line{Op: &op}
}
