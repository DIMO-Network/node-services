package did

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// The golden vectors of replay, for every other mirror and verifier to be tested
// against: the lines of a registry's export, and whether a mirror takes them all,
// halts at the last one or waits with it. As in pq_vectors.go, what a case expects
// is written here by hand, from spec §8.5, and nothing asks the rules.

// ReplayVectorFile is the content of testdata/vectors/pq-replay.json.
type ReplayVectorFile struct {
	Version int                  `json:"version"`
	Network string               `json:"network"` // the mirror's, for every case
	Keys    map[string]VectorKey `json:"keys"`
	Cases   []ReplayVector       `json:"cases"`
}

// ReplayVector is a stream that a mirror with an empty store is sent, and what
// becomes of its last line. Every line before that is accepted.
//
// A line is the text of a JSON object, byte for byte as GET /export serves it but
// for the line break. An entry's receipt covers that text.
type ReplayVector struct {
	Name  string    `json:"name"`
	Clock string    `json:"clock"` // the mirror's time, for the whole stream
	Pins  []RootPin `json:"pins"`  // the mirror's REGISTRY_ROOT_KEYS

	Lines []string `json:"lines,omitempty"`

	// In place of Lines, what a verifier has that holds nothing and is asked about
	// a car: the registry's entries, and the audit logs of the car and of its
	// controller. It puts them together by createdAt, which gives the order of seq.
	// The registry has other records between them.
	Entries    []string `json:"entries,omitempty"`
	Car        []string `json:"car,omitempty"`
	Controller []string `json:"controller,omitempty"`

	Expect ReplayExpectation `json:"expect"`
}

// ReplayExpectation is what becomes of the last line. One field is set.
type ReplayExpectation struct {
	Accept bool `json:"accept,omitempty"`
	// Halt is the name of the error that refuses the line for good. The mirror
	// applies nothing from there on.
	Halt string `json:"halt,omitempty"`
	// Pause is the name of the error that the line waits with. The mirror takes it
	// once its clock has come closer.
	Pause string `json:"pause,omitempty"`
}

// replayVectorFormat is the version of pq-replay.json.
const replayVectorFormat = 1

// GenerateReplayVectors builds pq-replay.json. It is the same file every time and
// everywhere.
func GenerateReplayVectors() (f ReplayVectorFile, err error) {
	defer pqCatch(&f, &err)
	g := newPQGenerator()
	f = ReplayVectorFile{Version: replayVectorFormat, Network: NetworkProd, Keys: g.keys}
	for _, c := range replayCases {
		f.Cases = append(f.Cases, g.replayVector(c))
	}
	return f, nil
}

// replayCase is a case as it is written below. want is "accept", or "halt" or
// "pause" and the name of the error. stream adds the lines after the first two,
// which set the receipt key and the sunset.
type replayCase struct {
	name, want string
	stream     func(l *replayLog)
}

func (g *pqGenerator) replayVector(c replayCase) ReplayVector {
	l := &replayLog{pqGenerator: g, receiptKey: "PQ-R", pins: []RootPin{{Key: g.key("ROOT"), FromN: 1}, {Key: g.key("ROOT2"), FromN: 1}}}
	for _, e := range g.entriesOf(NetworkProd) {
		l.addEntry(&e)
	}
	l.at = pqFixturesAt.Add(time.Duration(len(l.lines)) * time.Microsecond)
	c.stream(l)
	if l.clock.IsZero() {
		l.clock = l.at.Add(-time.Microsecond)
	}

	v := ReplayVector{Name: c.name, Clock: FormatCreatedAt(l.clock), Pins: l.pins}
	for _, line := range l.lines {
		to := &v.Lines
		if l.car != "" {
			switch {
			case line.Entry != nil:
				to = &v.Entries
			case line.Op.DID == l.car:
				to = &v.Car
			case line.Op.DID == l.controller:
				to = &v.Controller
			default:
				continue
			}
		}
		*to = append(*to, string(pqMust(json.Marshal(line))))
	}
	switch outcome, name, _ := strings.Cut(c.want, " "); outcome {
	case "halt":
		v.Expect.Halt = name
	case "pause":
		v.Expect.Pause = name
	default:
		v.Expect.Accept = true
	}
	return v
}

// replayLog is the log of a case as it grows. Each line has a true receipt for
// what it says, by receiptKey, and says what is right at its place. A case that
// needs something else changes it here or in the line.
type replayLog struct {
	*pqGenerator
	lines []Line
	at    time.Time // createdAt of the next line. Each is a microsecond after the last.

	receiptKey string  // the name of the key that signs the next receipt
	sunset     *string // the pqSunset of the next operation
	last       *RegistryEntry

	pins            []RootPin
	clock           time.Time // zero for the time of the last line
	car, controller string    // set where the case has the logs of these DIDs
}

func (l *replayLog) add(line Line) {
	l.lines = append(l.lines, line)
	l.at = l.at.Add(time.Microsecond)
}

func (l *replayLog) nextSeq() int64 { return int64(len(l.lines)) + 1 }

// op adds an operation that follows of, or a genesis if of is nil.
func (l *replayLog) op(of *pqHead, op *Operation, signer string) *pqHead {
	signed, by := *op, l.signers[signer]
	signed.Alg = by.Algorithm()
	signed.Sig = pqMust(by.SignDomain(context.Background(), didkey.DomainOp, pqMust(signed.SigningBytes())))
	head := of.then(&signed)
	line := &OpLine{Seq: l.nextSeq(), DID: head.did, CID: head.cid, Operation: signed, CreatedAt: FormatCreatedAt(l.at), PQSunset: l.sunset}
	line.Receipt = l.receipt(l.receiptKey, pqMust(opReceiptMessage(line)))
	l.add(Line{Op: line})
	return head
}

func opReceiptMessage(line *OpLine) ([]byte, error) {
	return OperationReceiptMessage(line.Seq, line.DID, line.CID, line.Operation.Sig, line.CreatedAt, line.PQSunset)
}

// signEntry signs e as the entry after the last one. A number or a prev that e has
// already stays.
func (l *replayLog) signEntry(e RegistryEntry, roots ...string) *SignedEntry {
	e.Network = NetworkProd
	if e.N == 0 {
		e.N = l.last.N + 1
	}
	if e.Prev == "" {
		e.Prev = l.last.Hash()
	}
	var signers []didkey.Signer
	for _, name := range roots {
		signers = append(signers, l.signers[name])
	}
	return pqMust(SignEntry(context.Background(), e, signers...))
}

// entry adds a signed entry.
func (l *replayLog) entry(e *SignedEntry) {
	line := &EntryLine{Seq: l.nextSeq(), Entry: e.Entry, Sigs: e.Sigs, CreatedAt: FormatCreatedAt(l.at)}
	line.Receipt = l.receipt(l.receiptKey, pqMust(EntryReceiptMessage(line)))
	l.addEntry(line)
}

func (l *replayLog) addEntry(line *EntryLine) {
	l.add(Line{Entry: line})
	l.last = &line.Entry
	if line.Entry.Kind == KindSunset {
		l.sunset = line.Entry.Value
	}
}

func sunsetEntry(value string) RegistryEntry { return RegistryEntry{Kind: KindSunset, Value: &value} }

// addKey authorizes a named key, and retireKey ends it at a seq.
func (g *pqGenerator) addKey(kind, name string) RegistryEntry {
	return RegistryEntry{Kind: kind, Key: new(g.key(name))}
}

func (g *pqGenerator) retireKey(kind, name string, lastSeq int64) RegistryEntry {
	return RegistryEntry{Kind: kind, Key: new(g.key(name)), LastSeq: &lastSeq}
}

// The sunsets that the entries of the cases set after the first one, which is
// pqSunsetAt. Each is earlier.
const (
	replaySunset      = "2028-07-01T00:00:00Z"
	replayOtherSunset = "2028-01-01T00:00:00Z"
)

// goodStream is the wallet's DID and an update of it, and returns the update's
// line. It is the stream of receipt-valid. The other cases about an operation's
// line spoil that one.
func (l *replayLog) goodStream() *OpLine {
	head := l.op(nil, l.personIn(StateClassical), "wallet")
	l.at = pqPreAt
	l.op(head, head.update(), "wallet")
	return l.lines[len(l.lines)-1].Op
}

// spoiled is a case of goodStream with something wrong in its last line.
func spoiled(name, want string, spoil func(l *replayLog, line *OpLine)) replayCase {
	return replayCase{name, want, func(l *replayLog) { spoil(l, l.goodStream()) }}
}

// oneEntry is a case of a single entry after the first two, before the sunset.
func oneEntry(name, want string, e func(l *replayLog) *SignedEntry) replayCase {
	return replayCase{name, want, func(l *replayLog) {
		l.at = pqPreAt
		l.entry(e(l))
	}}
}

// replayCases are the cases of spec §8.5, and after them those of its count note.
// Each stream that is not taken has a single defect, in its last line: with that
// repaired, it is accepted. Only x/entry-rule-and-receipt-bad has two, to show which
// of them a mirror names.
var replayCases = []replayCase{
	{"receipt-valid", "accept", func(l *replayLog) { l.goodStream() }},
	// By a microsecond. A reader that keeps milliseconds makes the old text of it
	// again, and finds the receipt good.
	spoiled("receipt-tampered-createdAt", "halt ErrReceipt", func(_ *replayLog, line *OpLine) {
		line.CreatedAt = FormatCreatedAt(pqPreAt.Add(time.Microsecond))
	}),
	// The encoding of an operation's line without a receipt. Were the key left out,
	// the line would not be the registry's text either.
	spoiled("receipt-missing", "halt ErrReceipt", func(_ *replayLog, line *OpLine) { line.Receipt = "" }),
	spoiled("receipt-sig-swapped", "halt ErrReceipt", func(_ *replayLog, line *OpLine) {
		line.Operation.Sig = b64(secondWalletSig(pqMust(line.Operation.SigningBytes())))
	}),
	{"receipt-pqsunset-not-in-force", "halt ErrReceipt", func(l *replayLog) {
		// Entry 2 set a sunset, and the receipt vouches for a line that says there is
		// none.
		head := l.op(nil, l.personIn(StateClassical), "wallet")
		l.at, l.sunset = pqPreAt, nil
		l.op(head, head.update(), "wallet")
	}},
	{"createdAt-equal", "halt ErrCreatedAtOrder", func(l *replayLog) {
		before := l.at
		head := l.op(nil, l.personIn(StateClassical), "wallet")
		l.at = before
		l.op(head, head.update(), "wallet")
		l.clock = pqPreAt
	}},
	// Milliseconds, as JavaScript's toISOString has them. The receipt is for that
	// very text.
	spoiled("createdAt-noncanonical", "halt ErrCreatedAtFormat", func(l *replayLog, line *OpLine) {
		canonical := line.CreatedAt
		msg := pqMust(opReceiptMessage(line))
		line.CreatedAt = pqPreAt.Format("2006-01-02T15:04:05.000Z")
		line.Receipt = l.receipt("PQ-R", bytes.Replace(msg, []byte(canonical), []byte(line.CreatedAt), 1))
	}),
	spoiled("createdAt-future", "pause ErrCreatedAtFuture", func(l *replayLog, _ *OpLine) { l.clock = pqPreAt.Add(-10 * time.Minute) }),
	{"entry-tighten-to-passed-value", "accept", func(l *replayLog) {
		// The wallet's operation is later than the new sunset, and before it in the
		// log. The one after the entry opens a commitment, which only a sunset that
		// is in force and has passed allows.
		head := l.op(nil, l.personIn(StateCommitted), "wallet")
		l.at = pqPreAt
		l.entry(l.signEntry(sunsetEntry(pqFixturesAt.Format(valueLayout)), "ROOT"))
		op := l.become(head, "PQ-A")
		op.PQReveal = l.reveal("PQ-A", pqSalt1)
		l.op(head, op, "PQ-A")
	}},
	// At the sunset itself. It clears it: a verifier that only looks for a later
	// value would miss that.
	{"entry-loosen-after-passing", "halt ErrSunsetChange", func(l *replayLog) {
		l.at = pqSunsetAt
		l.entry(l.signEntry(RegistryEntry{Kind: KindSunset}, "ROOT"))
	}},
	// Number 4 after entry 2, whose hash is its prev.
	oneEntry("entry-number-gap", "halt ErrRegistryEntry", func(l *replayLog) *SignedEntry {
		e := sunsetEntry(replaySunset)
		e.N = l.last.N + 2
		return l.signEntry(e, "ROOT")
	}),
	// The value was changed after ROOT had signed it, and the receipt is for the
	// changed one.
	oneEntry("entry-bad-root-signature", "halt ErrRegistryEntry", func(l *replayLog) *SignedEntry {
		signed := l.signEntry(sunsetEntry(replaySunset), "ROOT")
		signed.Entry.Value = new(replayOtherSunset)
		return signed
	}),
	{"receipt-after-revocation", "halt ErrReceiptRevoked", func(l *replayLog) {
		head := l.op(nil, l.personIn(StateClassical), "wallet")
		l.entry(l.signEntry(l.addKey(KindReceiptKey, "PQ-R2"), "ROOT"))
		signedUpTo := l.nextSeq() - 1
		l.receiptKey = "PQ-R2"
		l.entry(l.signEntry(l.retireKey(KindReceiptKey, "PQ-R", signedUpTo), "ROOT"))
		l.at, l.receiptKey = pqPreAt, "PQ-R"
		l.op(head, head.update(), "wallet")
	}},
	{"control-reveal-two-logs", "accept", func(l *replayLog) {
		// The controller's key when it signs for the car is neither its first nor its
		// last. So the car's operation is good at its own place among the
		// controller's, and nowhere else.
		ctrl := l.op(nil, l.person("PQ-B"), "PQ-B")
		car := l.op(nil, l.carIn(StateCommitted, ctrl), "custody")
		l.op(nil, l.personIn(StateClassical), "wallet") // of neither log
		l.car, l.controller = car.did, ctrl.did
		ctrl = l.op(ctrl, l.become(ctrl, "PQ-A"), "PQ-B")
		l.at = pqSunsetAt
		op := car.update()
		op.RotationKeys, op.ControlReveal = []string{l.key("PQ-C")}, pqControlReveal(ctrl)
		l.op(car, op, "PQ-A")
		l.op(ctrl, l.become(ctrl, "PQ-D"), "PQ-A")
	}},

	{"x/retire-strands-record", "halt ErrRegistryEntry", func(l *replayLog) { l.strandRecord("PQ-R2") }},
	// Its prev is the hash of entry 1.
	oneEntry("x/entry-prev-mismatch", "halt ErrRegistryEntry", func(l *replayLog) *SignedEntry {
		e := sunsetEntry(replaySunset)
		e.Prev = l.lines[0].Entry.Entry.Hash()
		return l.signEntry(e, "ROOT")
	}),
	// PQ-C, the one other ML-DSA-87 key of the vectors, is the new root here and has
	// no part in any operation.
	oneEntry("x/root-change-one-signature", "halt ErrRegistryEntry", func(l *replayLog) *SignedEntry {
		return l.signEntry(l.addKey(KindRootKey, "PQ-C"), "ROOT")
	}),
	// ROOT was stolen, and is pinned up to the last entry that DIMO signed with it.
	// This is another one, by the thief.
	oneEntry("x/pinned-hash-mismatch", "halt ErrRegistryEntry", func(l *replayLog) *SignedEntry {
		honest := l.signEntry(sunsetEntry(replaySunset), "ROOT").Entry
		l.pins[0].ToN, l.pins[0].HashAtToN = honest.N, honest.Hash()
		return l.signEntry(sunsetEntry(replayOtherSunset), "ROOT")
	}),
	{"x/recovery-moved-back", "halt ErrRegistryEntry", func(l *replayLog) {
		// Two roots signed it at the sunset. Whoever has the new key dates it a
		// microsecond earlier, and could then vouch for classical operations there.
		l.op(nil, l.personIn(StateClassical), "wallet")
		l.at = pqBoundaryAt
		l.addRecovery(pqSunsetAt, l.nextSeq()-1)
	}},
	{"x/root-rotation", "accept", func(l *replayLog) { l.rotateRoot("PQ-C") }},
	{"x/receipt-recovery", "accept", func(l *replayLog) { l.goOnAfterRecovery("PQ-R2") }},

	// Each of the rest is for a mistake that the cases above let pass. Here it is to
	// look at an entry's receipt before its rules.
	{"x/entry-rule-and-receipt-bad", "halt ErrRegistryEntry", func(l *replayLog) { l.strandRecord("PQ-D") }},
	{"x/recovery-moved-in-log", "halt ErrRegistryEntry", func(l *replayLog) {
		// The roots signed it for a log that ended with the record at this very seq.
		// Whoever has the new key hides that one and puts the entry in its place.
		l.op(nil, l.personIn(StateClassical), "wallet")
		l.at = pqPreAt
		l.addRecovery(pqPreAt, l.nextSeq())
	}},
	// Its pin has no end, and yet the log has retired it.
	{"x/retired-root-signs", "halt ErrRegistryEntry", func(l *replayLog) { l.rotateRoot("ROOT") }},
	{"x/entry-postpone-after-passing", "halt ErrSunsetChange", func(l *replayLog) {
		l.at = pqSunsetAt
		l.entry(l.signEntry(sunsetEntry("2030-01-01T00:00:00Z"), "ROOT"))
	}},
	{"x/old-key-after-recovery", "halt ErrReceiptRevoked", func(l *replayLog) { l.goOnAfterRecovery("PQ-R") }},
	spoiled("x/createdAt-five-minutes-ahead", "accept", func(l *replayLog, _ *OpLine) { l.clock = pqPreAt.Add(-5 * time.Minute) }),
	// The state of every record until a sunset is set. The line says null, and what
	// the receipt key signs says none.
	{"x/no-sunset", "accept", func(l *replayLog) {
		l.lines, l.last, l.sunset = l.lines[:1], &l.lines[0].Entry.Entry, nil // entry 1 alone
		l.at = pqPreAt
		l.op(nil, l.personIn(StateClassical), "wallet")
	}},
}

// strandRecord retires PQ-R at a seq below the last one that it signed. The
// entry's receipt is by the key given.
func (l *replayLog) strandRecord(receiptKey string) {
	l.entry(l.signEntry(l.addKey(KindReceiptKey, "PQ-R2"), "ROOT"))
	added := l.nextSeq() - 1
	// The old key signs one more record, which the retirement does not reach.
	l.op(nil, l.personIn(StateClassical), "wallet")
	l.at, l.receiptKey = pqPreAt, receiptKey
	l.entry(l.signEntry(l.retireKey(KindReceiptKey, "PQ-R", added), "ROOT"))
}

// rotateRoot puts PQ-C in the place of ROOT, and adds an entry that the root given
// signs.
func (l *replayLog) rotateRoot(signer string) {
	l.entry(l.signEntry(l.addKey(KindRootKey, "PQ-C"), "ROOT", "ROOT2"))
	l.entry(l.signEntry(l.retireKey(KindRootKey, "ROOT", l.nextSeq()-1), "ROOT", "ROOT2"))
	l.at = pqPreAt
	l.entry(l.signEntry(sunsetEntry(replaySunset), signer))
}

// goOnAfterRecovery replaces PQ-R by PQ-R2 with a recovery, and adds an operation
// whose receipt is by the key given.
func (l *replayLog) goOnAfterRecovery(receiptKey string) {
	head := l.op(nil, l.personIn(StateClassical), "wallet")
	l.at = pqPreAt
	l.addRecovery(pqPreAt, l.nextSeq()-1)
	l.receiptKey = receiptKey
	l.op(head, head.update(), "wallet")
}

// addRecovery adds a receiptRecovery to PQ-R2 that the roots signed at a time, for a
// log that ends at lastSeq.
func (l *replayLog) addRecovery(signedAt time.Time, lastSeq int64) {
	e := l.retireKey(KindReceiptRecovery, "PQ-R2", lastSeq)
	e.Value = new(signedAt.Format(valueLayout))
	l.receiptKey = "PQ-R2"
	l.entry(l.signEntry(e, "ROOT", "ROOT2"))
}

// secondWalletSig is a signature of the wallet over an operation that is as good as
// the one vectorSigner makes, and another one. ECDSA has one for each nonce: this is
// for the next that RFC 6979 gives.
func secondWalletSig(m []byte) []byte {
	key := secp256k1.PrivKeyFromBytes(pqMust(hex.DecodeString(vectorWalletKeyHex)))
	digest := ecdsaDigest(didkey.DomainOp, m)
	k := secp256k1.NonceRFC6979(key.Serialize(), digest, nil, nil, 1)
	var point secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(k, &point)
	point.ToAffine()

	// s = (digest + r·key) / k
	var r, s, e secp256k1.ModNScalar
	r.SetBytes(point.X.Bytes())
	e.SetByteSlice(digest)
	s.Mul2(&r, &key.Key).Add(&e).Mul(k.InverseNonConst())
	rs, ss := r.Bytes(), s.Bytes()
	return pqMust(didkey.NormalizeLowS(didkey.AlgES256K, slices.Concat(rs[:], ss[:])))
}
