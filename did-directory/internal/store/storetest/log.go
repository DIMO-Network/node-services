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

// RevealedCar adds a controller with a post-quantum key, a car of its, the
// sunset, and an operation of the car that the controller signs, which shows who
// it is by a controlReveal. It returns that operation and the controller's DID.
func (l *Log) RevealedCar() (car did.OpLine, controller string) {
	l.tb.Helper()
	key, dk := optest.NewPQSigner(l.tb)
	custody, custodyDK := optest.NewSigner(l.tb)
	head := l.Person(key, dk, nil)
	salt, err := control.NewSalt()
	require.NoError(l.tb, err)
	commitment, err := control.Commit(control.Opening{Controller: head.DID, Salt: salt})
	require.NoError(l.tb, err)
	op := did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{custodyDK}, AlsoKnownAs: []string{},
		Services: map[string]did.Service{}, ControlCommitment: &commitment}
	genesis := l.Op("", optest.Sign(l.tb, custody, &op))
	l.SunsetNow()
	op.Prev, op.RotationKeys = &genesis.CID, []string{dk}
	op.ControlReveal = &did.ControlReveal{Controller: head.DID, ControllerHead: head.CID, Salt: salt}
	return l.Op(genesis.DID, optest.Sign(l.tb, key, &op)), head.DID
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
