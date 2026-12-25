package did

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/app"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/multiformats/go-multibase"
	"github.com/multiformats/go-multihash"
)

// The golden vectors of the post-quantum rules for operations, for every other
// implementation of them to be tested against. What a case expects is written
// here by hand, from the spec's decision matrix and its lists of named cases.
// Nothing in this file asks the rules what they make of an operation: a test
// gives the finished cases to a registry and to a mirror.

// PQVectorFile is the content of testdata/vectors/pq-ops.json.
type PQVectorFile struct {
	Version    int      `json:"version"`
	Network    string   `json:"network"`
	RootKeys   []string `json:"rootKeys"` // pinned from entry 1 on, with no end
	ReceiptKey string   `json:"receiptKey"`
	// Entries come before every case's log, at seq 1 and 2: the receipt key and
	// the sunset.
	Entries []EntryLine          `json:"entries"`
	Keys    map[string]VectorKey `json:"keys"`
	Cases   []PQVector           `json:"cases"`
}

// PQVector is a log and what becomes of its last operation, on a registry that
// is sent it and on a mirror that replays it, at that record's createdAt. Every
// operation before the last is accepted.
type PQVector struct {
	Name string `json:"name"`
	// Network and Entries stand in place of the file's, on a case for another
	// network. Its root and receipt keys are the file's.
	Network string           `json:"network,omitempty"`
	Entries []EntryLine      `json:"entries,omitempty"`
	Log     []PQVectorRecord `json:"log"`
	Expect  PQExpectation    `json:"expect"`
}

// PQExpectation is the state an accepted operation leaves its DID in, or the
// name of the error that refuses it.
type PQExpectation struct {
	Accept bool   `json:"accept,omitempty"`
	State  State  `json:"state,omitempty"`
	Error  string `json:"error,omitempty"`
}

// PQVectorRecord is an operation of a log, with what the registry adds to it.
// Receipt is a true one even on an operation that no registry stores: a mirror
// must refuse it by the rules.
//
// The three encodings are on the last record alone. PayloadHex is the message M
// (Operation.SigningBytes) and FramedHex the framed message of an ECDSA
// signature, which an ML-DSA library builds for itself. Of an operation that
// does not decode, they are those of the operation it was made from, as are its
// DID, its CID and its signature.
type PQVectorRecord struct {
	Op         PQVectorOp `json:"op"`
	Seq        int64      `json:"seq"`
	CreatedAt  string     `json:"createdAt"`
	PQSunset   *string    `json:"pqSunset"`
	Receipt    string     `json:"receipt"`
	Signer     string     `json:"signer"` // a name in keys
	PayloadHex string     `json:"payloadHex,omitempty"`
	FramedHex  string     `json:"framedHex,omitempty"`
	CBORHex    string     `json:"cborHex,omitempty"`
	CID        string     `json:"cid"`
	DID        string     `json:"did"`
}

// PQVectorOp is an operation, or in Raw the JSON text of one that cannot be
// decoded.
type PQVectorOp struct {
	*Operation
	Raw string `json:"raw,omitempty"`
}

const (
	// pqVectorFormat is the version of pq-ops.json.
	pqVectorFormat = 1
	// pqVectorConst1 is the network of the case that is not on prod.
	pqVectorConst1 = "const1"
)

// The first bytes of the salts S1, S2 and S3, which count up from there.
const (
	pqSalt1 = 0x80
	pqSalt2 = 0xa0
	pqSalt3 = 0xc0
)

// The times. A record takes the fixture time and a microsecond for each record
// before it, entries included. Only the last operation of a log has one of the
// others.
var (
	pqFixturesAt = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	pqPreAt      = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	pqSunsetAt   = time.Date(2029, 7, 1, 0, 0, 0, 0, time.UTC) // an operation at the sunset itself is after it
	pqBoundaryAt = pqSunsetAt.Add(-time.Microsecond)
)

// GeneratePQVectors builds pq-ops.json: the decision matrix, the accepted cases,
// the refused ones, and the matrix's rows for dimo_move. It is the same file
// every time and everywhere.
func GeneratePQVectors() (f PQVectorFile, err error) {
	defer pqCatch(&f, &err)
	g := newPQGenerator()
	f = PQVectorFile{Version: pqVectorFormat, Network: NetworkProd, Keys: g.keys}
	f.RootKeys = []string{g.key("ROOT"), g.key("ROOT2")}
	f.ReceiptKey = g.key("PQ-R")
	f.Entries = g.entriesOf(NetworkProd)

	var cases []pqCase
	for _, row := range pqMatrix {
		cases = append(cases, row.cases("m/")...)
	}
	cases = append(cases, pqAccepted...)
	cases = append(cases, pqRefused...)
	for _, row := range pqMoveMatrix {
		cases = append(cases, row.cases("x/")...)
	}
	for _, c := range cases {
		f.Cases = append(f.Cases, g.vector(c))
	}
	return f, nil
}

// pqFailure carries an error out of the generator. Everything it encodes is
// fixed, so an error is a mistake in this file, and checking for one at every
// step would hide the cases.
type pqFailure struct{ error }

// pqCatch, deferred, makes that error the generator's, and its file empty.
func pqCatch[T any](f *T, err *error) {
	switch r := recover().(type) {
	case nil:
	case pqFailure:
		var empty T
		*f, *err = empty, r.error
	default:
		panic(r)
	}
}

func pqMust[T any](v T, err error) T {
	if err != nil {
		panic(pqFailure{fmt.Errorf("pq vectors: %w", err)})
	}
	return v
}

// pqCase is a case as it is written below. last adds the records before the
// last operation to l, and returns that one. want is the state it leaves or the
// name of its error.
type pqCase struct {
	name, want string
	last       func(l *pqLog) pqStep
	network    string // "" for prod
}

type pqGenerator struct {
	signers map[string]*vectorSigner
	keys    map[string]VectorKey   // the same ones, as a file has them
	entries map[string][]EntryLine // by network
}

func newPQGenerator() *pqGenerator {
	g := &pqGenerator{signers: map[string]*vectorSigner{}, keys: map[string]VectorKey{}, entries: map[string][]EntryLine{}}
	for _, k := range pqVectorKeys {
		s := pqMust(newVectorSigner(k.alg, k.private))
		g.signers[k.name] = s
		g.keys[k.name] = VectorKey{Alg: k.alg, Private: k.private, DIDKey: s.DIDKey()}
	}
	return g
}

// key returns the did:key of a named key.
func (g *pqGenerator) key(name string) string {
	s, ok := g.signers[name]
	if !ok {
		panic(pqFailure{fmt.Errorf("pq vectors: no key %q", name)})
	}
	return s.DIDKey()
}

func (g *pqGenerator) vector(c pqCase) PQVector {
	v := PQVector{Name: c.name}
	network := NetworkProd
	if c.network != "" {
		network = c.network
		v.Network, v.Entries = network, g.entriesOf(network)
	}
	l := &pqLog{pqGenerator: g, entries: g.entriesOf(network)}
	l.add(c.last(l))
	for i := range l.records[:len(l.records)-1] {
		r := &l.records[i]
		r.PayloadHex, r.FramedHex, r.CBORHex = "", "", ""
	}
	v.Log = l.records
	if strings.HasPrefix(c.want, "Err") {
		v.Expect = PQExpectation{Error: c.want}
	} else {
		v.Expect = PQExpectation{Accept: true, State: State(c.want)}
	}
	return v
}

// entriesOf returns the entries that every log of a network starts with: PQ-R
// signs the receipts, and the sunset is at pqSunsetAt.
func (g *pqGenerator) entriesOf(network string) []EntryLine {
	if lines, ok := g.entries[network]; ok {
		return lines
	}
	receiptKey, sunset := g.key("PQ-R"), pqSunsetAt.Format(valueLayout)
	var lines []EntryLine
	prev := ""
	for i, e := range []RegistryEntry{{Kind: KindReceiptKey, Key: &receiptKey}, {Kind: KindSunset, Value: &sunset}} {
		e.N, e.Network, e.Prev = int64(i+1), network, prev
		signed := pqMust(SignEntry(context.Background(), e, g.signers["ROOT"]))
		line := EntryLine{Seq: e.N, Entry: signed.Entry, Sigs: signed.Sigs, CreatedAt: pqFixtureTime(e.N)}
		line.Receipt = g.receipt("PQ-R", pqMust(EntryReceiptMessage(&line)))
		lines = append(lines, line)
		prev = signed.Entry.Hash()
	}
	g.entries[network] = lines
	return lines
}

// receipt signs what a receipt covers, with a named key.
func (g *pqGenerator) receipt(key string, msg []byte) string {
	return pqMust(g.signers[key].SignDomain(context.Background(), didkey.DomainReceipt, msg))
}

// pqFixtureTime is the createdAt of the record at seq, unless it is the last
// operation of its log.
func pqFixtureTime(seq int64) string {
	return FormatCreatedAt(pqFixturesAt.Add(time.Duration(seq-1) * time.Microsecond))
}

// pqLog is the log of a case as it grows.
type pqLog struct {
	*pqGenerator
	entries []EntryLine
	records []PQVectorRecord
}

// pqHead is the latest operation of a DID.
type pqHead struct {
	did, cid string
	op       *Operation
}

// then is the head after op, a signed operation that follows h, or a genesis if h
// is nil.
func (h *pqHead) then(op *Operation) *pqHead {
	next := &pqHead{cid: pqMust(ComputeCID(op)), op: op}
	if h != nil {
		next.did = h.did
	} else {
		next.did = pqMust(DeriveFromGenesis(op))
	}
	return next
}

// pqStep is an operation to add to a log.
type pqStep struct {
	of     *pqHead // the operation before it, nil for a genesis
	op     *Operation
	signer string
	at     time.Time // zero for a fixture

	// What is wrong with a record that is refused for its signature or its text.
	alg    *string             // what alg says, if not the signer's
	domain *string             // what it is signed under, if not DomainOp
	sig    func(string) string // makes the sig it carries of the true one
	raw    func(string) string // makes the text it is sent as of its JSON
}

// add signs an operation and adds it with its receipt.
func (l *pqLog) add(s pqStep) *pqHead {
	signer := l.signers[s.signer]
	op, domain := *s.op, didkey.DomainOp
	op.Alg = signer.Algorithm()
	if s.alg != nil {
		op.Alg = *s.alg
	}
	if s.domain != nil {
		domain = *s.domain
	}
	m := pqMust(op.SigningBytes())
	op.Sig = b64(pqMust(signer.sign(domain, m)))
	if s.sig != nil {
		op.Sig = s.sig(op.Sig)
	}

	head := s.of.then(&op)
	seq, sunset := int64(len(l.entries)+len(l.records)+1), pqSunsetAt.Format(valueLayout)
	r := PQVectorRecord{Op: PQVectorOp{Operation: &op}, Seq: seq, CreatedAt: pqFixtureTime(seq), PQSunset: &sunset, Signer: s.signer,
		PayloadHex: hex.EncodeToString(m), CBORHex: hex.EncodeToString(pqMust(MarshalDAGCBOR(op.ToUnsigned()))), CID: head.cid, DID: head.did}
	if !signer.pub.IsPostQuantum() {
		r.FramedHex = hex.EncodeToString(didkey.Frame(didkey.DomainOp, m))
	}
	if !s.at.IsZero() {
		r.CreatedAt = FormatCreatedAt(s.at)
	}
	if s.raw != nil {
		r.Op = PQVectorOp{Raw: s.raw(string(pqMust(json.Marshal(&op))))}
	}
	// A receipt covers the bytes of the signature. A sig that is a second
	// spelling of them gets the receipt of the first, as from a registry that
	// did not notice.
	sig := b64(pqMust(base64.RawURLEncoding.DecodeString(op.Sig)))
	r.Receipt = l.receipt("PQ-R", pqMust(OperationReceiptMessage(seq, r.DID, r.CID, sig, r.CreatedAt, r.PQSunset)))
	l.records = append(l.records, r)
	return head
}

func b64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// The states of the fixtures. A person's DID has the phone's key as a
// verification method, which signs in and changes nothing.

// person is a genesis with one rotation key.
func (g *pqGenerator) person(rotation string, commits ...string) *Operation {
	return &Operation{Type: OpTypeCreate, RotationKeys: []string{g.key(rotation)}, PQCommits: commits,
		VerificationMethods: map[string]string{"phone": g.key("phone")}, AlsoKnownAs: []string{}, Services: map[string]Service{}}
}

// personIn is the uncontrolled fixture of a state: the wallet's, alone or with
// a commitment to PQ-A, or PQ-A's.
func (g *pqGenerator) personIn(state State) *Operation {
	switch state {
	case StateClassical:
		return g.person("wallet")
	case StateCommitted:
		return g.person("wallet", g.commit("PQ-A", pqSalt1))
	default:
		op := g.person("PQ-A")
		op.VerificationMethods["pq"] = g.key("PQ-A")
		return op
	}
}

// carIn is the car fixture of a state, with a classical custody key or PQ-C. Its
// controller is ctrl.
func (g *pqGenerator) carIn(state State, ctrl *pqHead) *Operation {
	custody := "custody"
	if state == StateLocked {
		custody = "PQ-C"
	}
	return &Operation{Type: OpTypeCreate, RotationKeys: []string{g.key(custody)}, VerificationMethods: map[string]string{},
		AlsoKnownAs: []string{}, Services: map[string]Service{}, ControlCommitment: pqControlCommitment(ctrl, 0, pqSalt2)}
}

// controller adds CTRL, the controller of every car, which PQ-B locks, and buyer
// adds BUY, the one that a car goes to, which PQ-D locks.
func (l *pqLog) controller() *pqHead { return l.add(pqStep{op: l.person("PQ-B"), signer: "PQ-B"}) }
func (l *pqLog) buyer() *pqHead      { return l.add(pqStep{op: l.person("PQ-D"), signer: "PQ-D"}) }

// signedBy is the key that signs for a fixture.
func (g *pqGenerator) signedBy(op *Operation) string {
	for name, s := range g.signers {
		if s.DIDKey() == op.RotationKeys[0] {
			return name
		}
	}
	panic(pqFailure{fmt.Errorf("pq vectors: no key signs for %s", op.RotationKeys[0])})
}

func (l *pqLog) personFixture(state State) *pqHead {
	op := l.personIn(state)
	return l.add(pqStep{op: op, signer: l.signedBy(op)})
}

func (l *pqLog) carFixture(state State, ctrl *pqHead) *pqHead {
	op := l.carIn(state, ctrl)
	return l.add(pqStep{op: op, signer: l.signedBy(op)})
}

func pqSalt(first byte) string { return b64(countUp(first)) }

// commit is the commitment to a post-quantum key.
func (g *pqGenerator) commit(key string, salt byte) string {
	return pqMust(pqcommit.Commit(g.key(key), pqSalt(salt)))
}

// sortedCommits are commitments in the order a DID lists them.
func sortedCommits(c ...string) []string {
	slices.Sort(c)
	return c
}

// pqControlCommitment is a car's commitment to its controller in an era.
func pqControlCommitment(controller *pqHead, era uint64, salt byte) *string {
	c := pqMust(control.Commit(control.Opening{Controller: controller.did, Era: era, Salt: pqSalt(salt)}))
	return &c
}

func (g *pqGenerator) reveal(key string, salt byte) *PQReveal {
	return &PQReveal{Key: g.key(key), Salt: pqSalt(salt)}
}

// pqControlReveal opens the commitment of a car fixture to the controller, whose
// head it names.
func pqControlReveal(ctrl *pqHead) *ControlReveal {
	return &ControlReveal{Controller: ctrl.did, ControllerHead: ctrl.cid, Era: 0, Salt: pqSalt(pqSalt2)}
}

// The changes. Each returns the unsigned operation that follows h.

// next is an update that leaves everything as it is. It shares its maps and
// slices with h, so a change replaces them.
func (h *pqHead) next() *Operation {
	op := *h.op
	op.Network, op.PQReveal, op.ControlReveal, op.EffectiveAt, op.RevokeSince = "", nil, nil, nil, nil
	op.Type, op.Prev = OpTypeCreate, &h.cid
	return &op
}

func (h *pqHead) update() *Operation {
	op := h.next()
	op.AlsoKnownAs = []string{"at://updated.example"}
	return op
}

func (h *pqHead) appProfile() *Operation {
	op := h.next()
	op.Services = map[string]Service{app.ServiceID: {Type: app.ServiceType, Endpoint: "Fleet Example"},
		app.RedirectServiceID(1): {Type: app.RedirectServiceType, Endpoint: "https://fleet.example/callback"}}
	return op
}

// dated sets a type that takes effect at a time: that of the record, in whole
// seconds.
func (h *pqHead) dated(typ string, at time.Time) *Operation {
	op := h.next()
	effectiveAt := at.Truncate(time.Second).Format(valueLayout)
	op.Type, op.EffectiveAt = typ, &effectiveAt
	return op
}

// transfer sells the car to buyer, which starts era 1.
func (h *pqHead) transfer(buyer *pqHead, custody string, at time.Time) *Operation {
	op := h.dated(OpTypeTransfer, at)
	op.RotationKeys, op.ControlCommitment = []string{custody}, pqControlCommitment(buyer, 1, pqSalt3)
	return op
}

// revokeSince ends the era a day after the custody key was stolen, and commits
// the same controller to era 1.
func (h *pqHead) revokeSince(ctrl *pqHead, custody string, at time.Time) *Operation {
	op := h.dated(OpTypeRevokeSince, at)
	since := at.Truncate(time.Second).Add(-24 * time.Hour).Format(valueLayout)
	op.RevokeSince, op.RotationKeys, op.ControlCommitment = &since, []string{custody}, pqControlCommitment(ctrl, 1, pqSalt3)
	return op
}

// move hands the car to another account of the same person, and stays in era 0.
func (h *pqHead) move(account *pqHead, custody string, at time.Time) *Operation {
	op := h.dated(OpTypeMove, at)
	op.RotationKeys, op.ControlCommitment = []string{custody}, pqControlCommitment(account, 0, pqSalt3)
	return op
}

func (h *pqHead) tombstone() *Operation {
	return &Operation{Type: OpTypeTombstone, RotationKeys: []string{}, VerificationMethods: map[string]string{},
		AlsoKnownAs: []string{}, Services: map[string]Service{}, Prev: &h.cid}
}

// hardDelete is a car's tombstone with the delete marker.
func (h *pqHead) hardDelete(at time.Time) *Operation {
	op := h.tombstone()
	op.EffectiveAt = h.dated(OpTypeTombstone, at).EffectiveAt
	op.Services = map[string]Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: control.DeleteModeHard}}
	return op
}

// pqRow is a row of the decision matrix: what becomes of one operation on a DID
// in one state, by who signs it, before the sunset and at it. An outcome is the
// state that the vector's operation carries, or an error.
//
// c is a classical signature, p a post-quantum one, and r one that a reveal
// authorizes. Where the DID has no key of the class, a stranger's of that class
// signs.
type pqRow struct {
	name    string
	head    State // on a create, the genesis's own
	c, p, r [2]string
}

func pqAlways(outcome string) [2]string { return [2]string{outcome, outcome} }

// pqUntilSunset is what a classical signature can do, and pqFromSunset what a
// reveal can.
func pqUntilSunset(state string) [2]string { return [2]string{state, "ErrClassicalAfterSunset"} }
func pqFromSunset(state string) [2]string  { return [2]string{"ErrRevealBeforeSunset", state} }

var (
	pqNoKey     = pqAlways("ErrNoKeyForAlg")
	pqOnGenesis = pqAlways("ErrRevealOnGenesis")
	pqNothing   = pqAlways("ErrNothingToReveal")
	pqOnLocked  = pqAlways("ErrClassicalOnLocked")
)

// pqMatrix is the decision matrix, spec §4.6.
var pqMatrix = []pqRow{
	{"create-uncontrolled", "C", pqUntilSunset("C"), pqNoKey, pqOnGenesis},
	{"create-uncontrolled", "K", pqAlways("K"), pqNoKey, pqOnGenesis},
	{"create-uncontrolled", "L", pqNoKey, pqAlways("L"), pqOnGenesis},
	{"create-car", "K", pqAlways("K"), pqNoKey, pqOnGenesis},
	{"create-car", "L", pqNoKey, pqAlways("L"), pqOnGenesis},
	{"update-uncontrolled", "C", pqUntilSunset("C"), pqNoKey, pqNothing},
	{"update-uncontrolled", "K", pqUntilSunset("K"), pqNoKey, pqFromSunset("L")},
	{"update-uncontrolled", "L", pqOnLocked, pqAlways("L"), pqNothing},
	{"update-car", "K", pqUntilSunset("K"), pqNoKey, pqFromSunset("L")},
	{"update-car", "L", pqOnLocked, pqAlways("L"), pqFromSunset("L")},
	{"transfer-car", "K", pqUntilSunset("K"), pqNoKey, pqFromSunset("L")},
	{"transfer-car", "L", pqOnLocked, pqAlways("K"), pqFromSunset("L")},
	{"revokeSince-car", "K", pqUntilSunset("K"), pqNoKey, pqFromSunset("L")},
	{"revokeSince-car", "L", pqOnLocked, pqAlways("K"), pqFromSunset("L")},
	{"tombstone-uncontrolled", "C", pqUntilSunset("T"), pqNoKey, pqNothing},
	{"tombstone-uncontrolled", "K", pqUntilSunset("T"), pqNoKey, pqFromSunset("T")},
	{"tombstone-uncontrolled", "L", pqOnLocked, pqAlways("T"), pqNothing},
	{"car-tombstone", "K", pqUntilSunset("T"), pqNoKey, pqFromSunset("T")},
	{"car-tombstone", "L", pqOnLocked, pqAlways("T"), pqFromSunset("T")},
	{"app-profile", "C", pqUntilSunset("C"), pqNoKey, pqNothing},
	{"app-profile", "K", pqUntilSunset("K"), pqNoKey, pqFromSunset("L")},
	{"app-profile", "L", pqOnLocked, pqAlways("L"), pqNothing},
}

// pqMoveMatrix has the rows of dimo_move, which are those of a revoke_since. The
// matrix does not count them.
var pqMoveMatrix = []pqRow{
	{"move-car", "K", pqUntilSunset("K"), pqNoKey, pqFromSunset("L")},
	{"move-car", "L", pqOnLocked, pqAlways("K"), pqFromSunset("L")},
}

// cases are the row's six vectors, <prefix><row>/<head>/<signer>/<period>.
func (r pqRow) cases(prefix string) []pqCase {
	var out []pqCase
	for _, by := range []struct {
		signer   string
		outcomes [2]string
	}{{"c", r.c}, {"p", r.p}, {"r", r.r}} {
		for i, period := range []struct {
			name string
			at   time.Time
		}{{"pre", pqPreAt}, {"post", pqSunsetAt}} {
			out = append(out, pqCase{name: prefix + r.name + "/" + string(r.head) + "/" + by.signer + "/" + period.name,
				want: by.outcomes[i], last: func(l *pqLog) pqStep { return r.step(l, by.signer, period.at) }})
		}
	}
	return out
}

// step is the row's operation, signed by a class.
func (r pqRow) step(l *pqLog, signer string, at time.Time) pqStep {
	car := strings.Contains(r.name, "car")
	var ctrl, to *pqHead
	var genesis *Operation
	if car {
		ctrl = l.controller()
		genesis = l.carIn(r.head, ctrl)
	} else {
		genesis = l.personIn(r.head)
	}
	if r.name == "transfer-car" || r.name == "move-car" {
		to = l.buyer()
	}

	s := pqStep{op: genesis, at: at}
	if !strings.HasPrefix(r.name, "create-") {
		s.of = l.add(pqStep{op: genesis, signer: l.signedBy(genesis)})
		switch r.name {
		case "update-uncontrolled", "update-car":
			s.op = s.of.update()
		case "transfer-car":
			s.op = s.of.transfer(to, l.key("buyer"), at)
		case "revokeSince-car":
			s.op = s.of.revokeSince(ctrl, l.key("rotated"), at)
		case "move-car":
			s.op = s.of.move(to, l.key("rotated"), at)
		case "tombstone-uncontrolled":
			s.op = s.of.tombstone()
		case "car-tombstone":
			s.op = s.of.hardDelete(at)
		case "app-profile":
			s.op = s.of.appProfile()
		default:
			panic(pqFailure{fmt.Errorf("pq vectors: no operation for %s", r.name)})
		}
	}

	switch {
	case signer == "c" && car:
		s.signer = "custody"
	case signer == "c" && r.head == StateLocked:
		s.signer = "phone"
	case signer == "c":
		s.signer = "wallet"
	case signer == "p" && car && r.head == StateLocked:
		s.signer = "PQ-C"
	case signer == "p":
		s.signer = "PQ-A"
	default:
		// A reveal leaves the DID locked: a person's to the key it shows, a car to
		// PQ-D.
		next := "PQ-A"
		if car {
			s.signer, s.op.ControlReveal, next = "PQ-B", pqControlReveal(ctrl), "PQ-D"
		} else {
			s.signer, s.op.PQReveal = "PQ-A", l.reveal("PQ-A", pqSalt1)
		}
		if s.of != nil && !s.op.IsTombstone() {
			s.op.RotationKeys, s.op.PQCommits = []string{l.key(next)}, nil
		}
	}
	return s
}

// become is an update that hands an uncontrolled DID to one rotation key, with
// these commitments and no other.
func (g *pqGenerator) become(of *pqHead, rotation string, commits ...string) *Operation {
	op := of.next()
	op.RotationKeys, op.PQCommits = []string{g.key(rotation)}, commits
	return op
}

// personCase is a change of the uncontrolled fixture of a state.
func personCase(name, want string, from State, signer string, at time.Time, change func(l *pqLog, of *pqHead) *Operation) pqCase {
	return pqCase{name: name, want: want, last: func(l *pqLog) pqStep {
		of := l.personFixture(from)
		return pqStep{of: of, op: change(l, of), signer: signer, at: at}
	}}
}

// pqAccepted are the accepted cases, spec §8.3.
var pqAccepted = []pqCase{
	personCase("update-c-to-k-pre", "K", StateClassical, "wallet", pqPreAt, func(l *pqLog, of *pqHead) *Operation {
		return l.become(of, "wallet", l.commit("PQ-A", pqSalt1))
	}),
	personCase("update-c-to-l-pre", "L", StateClassical, "wallet", pqPreAt, func(l *pqLog, of *pqHead) *Operation {
		return l.become(of, "PQ-A")
	}),
	personCase("update-k-replace-pre", "K", StateCommitted, "wallet", pqPreAt, func(l *pqLog, of *pqHead) *Operation {
		return l.become(of, "wallet", l.commit("PQ-B", pqSalt2))
	}),
	personCase("update-k-to-c-pre", "C", StateCommitted, "wallet", pqPreAt, func(l *pqLog, of *pqHead) *Operation {
		return l.become(of, "wallet")
	}),
	personCase("update-l-to-c-pre", "C", StateLocked, "PQ-A", pqPreAt, func(l *pqLog, of *pqHead) *Operation {
		return l.become(of, "wallet")
	}),
	personCase("update-l-to-k-post", "K", StateLocked, "PQ-A", pqSunsetAt, func(l *pqLog, of *pqHead) *Operation {
		return l.become(of, "wallet", l.commit("PQ-B", pqSalt2))
	}),
	personCase("update-reveal-recommit-post", "K", StateCommitted, "PQ-A", pqSunsetAt, func(l *pqLog, of *pqHead) *Operation {
		op := l.become(of, "wallet", l.commit("PQ-D", pqSalt2))
		op.PQReveal = l.reveal("PQ-A", pqSalt1)
		return op
	}),
	{name: "three-commitments-reveal-third", want: "L", last: func(l *pqLog) pqStep {
		opens := map[string]*PQReveal{}
		signers := map[string]string{}
		var all []string
		for key, salt := range map[string]byte{"PQ-A": pqSalt1, "PQ-B": pqSalt2, "PQ-D": pqSalt3} {
			c := l.commit(key, salt)
			opens[c], signers[c] = l.reveal(key, salt), key
			all = append(all, c)
		}
		all = sortedCommits(all...)
		of := l.add(pqStep{op: l.person("wallet", all...), signer: "wallet"})
		op := l.become(of, signers[all[2]])
		op.PQReveal = opens[all[2]]
		return pqStep{of: of, op: op, signer: signers[all[2]], at: pqSunsetAt}
	}},
	{name: "car-lock-pre", want: "L", last: func(l *pqLog) pqStep {
		car := l.carFixture(StateCommitted, l.controller())
		op := car.next()
		op.RotationKeys = []string{l.key("PQ-C")}
		return pqStep{of: car, op: op, signer: "custody", at: pqPreAt}
	}},
	{name: "car-transfer-reveal-to-l-post", want: "L", last: func(l *pqLog) pqStep {
		// PQ-C is a key for this car alone. The buyer's DID has PQ-D.
		ctrl, buy := l.controller(), l.buyer()
		car := l.carFixture(StateCommitted, ctrl)
		op := car.transfer(buy, l.key("PQ-C"), pqSunsetAt)
		op.ControlReveal = pqControlReveal(ctrl)
		return pqStep{of: car, op: op, signer: "PQ-B", at: pqSunsetAt}
	}},
	personCase("boundary-c-pre", "C", StateClassical, "wallet", pqBoundaryAt, func(_ *pqLog, of *pqHead) *Operation {
		return of.update()
	}),
	{name: "mldsa87-signer", want: "L", last: func(l *pqLog) pqStep {
		of := l.add(pqStep{op: l.person("PQ-C"), signer: "PQ-C"})
		return pqStep{of: of, op: of.update(), signer: "PQ-C", at: pqPreAt}
	}},
	{name: "network-const1", want: "C", network: pqVectorConst1, last: const1Genesis},
	{name: "es256-low-s", want: "C", last: func(l *pqLog) pqStep {
		// Per RFC 6979 the message alone decides which s comes out, so this counts
		// up a name in the operation until the signature has a high one. The signer
		// has turned that into the low s that the case carries.
		key := pqMust(ecdsa.ParseRawPrivateKey(elliptic.P256(), pqMust(hex.DecodeString(vectorPhoneKeyHex))))
		op := l.person("phone")
		op.Alg = didkey.AlgES256
		for n := 0; ; n++ {
			op.AlsoKnownAs = []string{fmt.Sprintf("at://high-s-%d.example", n)}
			raw := pqMust(signP256(key, ecdsaDigest(didkey.DomainOp, pqMust(op.SigningBytes()))))
			if !bytes.Equal(raw, pqMust(didkey.NormalizeLowS(didkey.AlgES256, raw))) {
				return pqStep{op: op, signer: "phone", at: pqPreAt}
			}
		}
	}},
}

// const1Genesis is accepted on const1 and refused on prod.
func const1Genesis(l *pqLog) pqStep {
	op := l.person("wallet")
	op.Network = pqVectorConst1
	return pqStep{op: op, signer: "wallet", at: pqPreAt}
}

// revealCase changes the uncontrolled K fixture at the sunset, by a reveal that
// opens it until spoil has changed the operation. The DID goes to PQ-A, whatever
// key signs.
func revealCase(name, want, key string, spoil func(l *pqLog, op *Operation)) pqCase {
	return personCase(name, want, StateCommitted, key, pqSunsetAt, func(l *pqLog, of *pqHead) *Operation {
		op := l.become(of, "PQ-A")
		op.PQReveal = l.reveal("PQ-A", pqSalt1)
		spoil(l, op)
		return op
	})
}

// controlRevealCase changes the car K fixture at the sunset, by a controlReveal
// that opens it until spoil has changed the operation. The car goes to PQ-D.
// What the controller does after the car is made is up to later, which can be nil.
func controlRevealCase(name, want, signer string, later func(l *pqLog, ctrl *pqHead) *pqHead, spoil func(l *pqLog, op *Operation)) pqCase {
	return pqCase{name: name, want: want, last: func(l *pqLog) pqStep {
		ctrl := l.controller()
		car := l.carFixture(StateCommitted, ctrl)
		if later != nil {
			ctrl = later(l, ctrl)
		}
		op := car.update()
		op.RotationKeys, op.ControlReveal = []string{l.key("PQ-D")}, pqControlReveal(ctrl)
		if spoil != nil {
			spoil(l, op)
		}
		return pqStep{of: car, op: op, signer: signer, at: pqSunsetAt}
	}}
}

// signatureCase is an update of the uncontrolled fixture of a state before the
// sunset, with something wrong about its signature.
func signatureCase(name, want string, state State, signer string, wrong pqStep) pqCase {
	return pqCase{name: name, want: want, last: func(l *pqLog) pqStep {
		s := wrong
		s.of = l.personFixture(state)
		s.op, s.signer, s.at = s.of.update(), signer, pqPreAt
		return s
	}}
}

// genesisCase is a genesis before the sunset.
func genesisCase(name, want, signer string, op func(l *pqLog) *Operation) pqCase {
	return pqCase{name: name, want: want, last: func(l *pqLog) pqStep {
		return pqStep{op: op(l), signer: signer, at: pqPreAt}
	}}
}

// textCase is a genesis of the wallet's, with the commitment to PQ-A or without,
// in whose JSON old is replaced by text. COMMITMENT in text stands for that
// commitment. What is signed is the genesis before that.
func textCase(name string, commit bool, old, text string) pqCase {
	return pqCase{name: name, want: "ErrUnknownField", last: func(l *pqLog) pqStep {
		op := l.personIn(StateClassical)
		if commit {
			op = l.personIn(StateCommitted)
		}
		return pqStep{op: op, signer: "wallet", at: pqPreAt, raw: func(s string) string {
			if strings.Count(s, old) != 1 {
				panic(pqFailure{fmt.Errorf("pq vectors: %s: %s is not in the operation once", name, old)})
			}
			return strings.Replace(s, old, strings.ReplaceAll(text, "COMMITMENT", l.commit("PQ-A", pqSalt1)), 1)
		}}
	}}
}

// pqRefused are the refused cases, spec §8.4. Each one has a single defect: with
// that repaired, the operation is accepted. Where a check is missing the case is
// then accepted too, or fails with another error.
var pqRefused = []pqCase{
	revealCase("reveal-wrong-salt", "ErrRevealMismatch", "PQ-A", func(_ *pqLog, op *Operation) { op.PQReveal.Salt = pqSalt(pqSalt2) }),
	revealCase("reveal-wrong-key", "ErrRevealMismatch", "PQ-D", func(l *pqLog, op *Operation) {
		op.PQReveal, op.RotationKeys = l.reveal("PQ-D", pqSalt1), []string{l.key("PQ-D")}
	}),
	revealCase("reveal-signed-classical", "ErrNoKeyForAlg", "wallet", func(*pqLog, *Operation) {}),
	controlRevealCase("control-reveal-wrong-era", "ErrRevealMismatch", "PQ-B", nil, func(_ *pqLog, op *Operation) { op.ControlReveal.Era = 1 }),
	// The controller went back to its wallet and committed to PQ-B. The wallet is
	// its rotation key and signs, so a verifier without this rule would let a
	// classical key take the car after the sunset.
	controlRevealCase("control-reveal-controller-committed", "ErrControllerNotLocked", "wallet", func(l *pqLog, ctrl *pqHead) *pqHead {
		return l.add(pqStep{of: ctrl, op: l.become(ctrl, "wallet", l.commit("PQ-B", pqSalt3)), signer: "PQ-B"})
	}, nil),
	controlRevealCase("control-reveal-controller-tombstoned", "ErrControllerNotLocked", "PQ-B", func(l *pqLog, ctrl *pqHead) *pqHead {
		return l.add(pqStep{of: ctrl, op: ctrl.tombstone(), signer: "PQ-B"})
	}, nil),
	controlRevealCase("control-reveal-wrong-signer", "ErrBadSignature", "PQ-D", nil, nil),
	controlRevealCase("pq-reveal-on-car", "ErrNothingToReveal", "PQ-A", nil, func(l *pqLog, op *Operation) {
		op.ControlReveal, op.PQReveal = nil, l.reveal("PQ-A", pqSalt1)
	}),
	{name: "control-reveal-on-uncontrolled", want: "ErrNothingToReveal", last: func(l *pqLog) pqStep {
		ctrl, of := l.controller(), l.personFixture(StateCommitted)
		op := l.become(of, "PQ-A")
		op.ControlReveal = pqControlReveal(ctrl)
		return pqStep{of: of, op: op, signer: "PQ-B", at: pqSunsetAt}
	}},
	{name: "reveal-both", want: "ErrBadPQReveal", last: func(l *pqLog) pqStep {
		ctrl, of := l.controller(), l.personFixture(StateCommitted)
		op := l.become(of, "PQ-A")
		op.PQReveal, op.ControlReveal = l.reveal("PQ-A", pqSalt1), pqControlReveal(ctrl)
		return pqStep{of: of, op: op, signer: "PQ-A", at: pqSunsetAt}
	}},
	{name: "reveal-key-classical", want: "ErrBadPQReveal", last: func(l *pqLog) pqStep {
		// The DID holds a commitment to the phone's P-256 key, which no client
		// makes and the registry cannot see. The reveal does open it, so without
		// the rule a classical key takes the DID after the sunset.
		digest := sha256.Sum256(l.commitmentInput("phone", pqSalt1))
		phone := multihashCommit(multibase.Base58BTC, multihash.SHA2_256, digest[:])
		of := l.add(pqStep{op: l.person("wallet", sortedCommits(l.commit("PQ-A", pqSalt1), phone)...), signer: "wallet"})
		op := l.become(of, "PQ-A")
		op.PQReveal = l.reveal("phone", pqSalt1)
		return pqStep{of: of, op: op, signer: "phone", at: pqSunsetAt}
	}},
	revealCase("reveal-salt-short", "ErrBadPQReveal", "PQ-A", func(_ *pqLog, op *Operation) { op.PQReveal.Salt = b64(countUp(pqSalt1)[:31]) }),
	// PQ-C has the seed of PQ-A, the DID's key.
	signatureCase("pq-alg-wrong-param", "ErrNoKeyForAlg", StateLocked, "PQ-C", pqStep{}),
	signatureCase("alg-unknown", "ErrUnknownAlg", StateClassical, "wallet", pqStep{alg: new("ML-DSA-44")}),
	// The encoding of an operation without an alg. A client can leave the key out
	// as well, but a line of the log cannot: it has every field.
	signatureCase("alg-missing", "ErrUnknownAlg", StateClassical, "wallet", pqStep{alg: new("")}),
	signatureCase("ecdsa-unframed", "ErrBadSignature", StateClassical, "wallet", pqStep{domain: new("")}),
	signatureCase("mldsa-signin-context", "ErrBadSignature", StateLocked, "PQ-A", pqStep{domain: new(didkey.DomainSignIn)}),
	signatureCase("mldsa-empty-context", "ErrBadSignature", StateLocked, "PQ-A", pqStep{domain: new("")}),
	// The true signature and one byte more, which a reader of the first 64 bytes
	// would not see.
	signatureCase("sig-length-wrong", "ErrBadSignature", StateClassical, "wallet", pqStep{sig: func(sig string) string {
		return b64(append(pqMust(base64.RawURLEncoding.DecodeString(sig)), 0))
	}}),
	signatureCase("ecdsa-high-s", "ErrNonCanonical", StateClassical, "wallet", pqStep{sig: func(sig string) string {
		rs := pqMust(base64.RawURLEncoding.DecodeString(sig))
		n := secp256k1.Params().N
		new(big.Int).Sub(n, new(big.Int).SetBytes(rs[32:])).FillBytes(rs[32:])
		return b64(rs)
	}}),
	signatureCase("sig-padding-bits", "ErrNonCanonical", StateClassical, "wallet", pqStep{sig: withPaddingBit}),
	// Where MIME breaks a line.
	signatureCase("sig-crlf", "ErrNonCanonical", StateClassical, "wallet", pqStep{sig: func(sig string) string {
		return sig[:76] + "\r\n" + sig[76:]
	}}),
	genesisCase("control-commitment-noncanonical", "ErrNonCanonical", "custody", func(l *pqLog) *Operation {
		op := l.carIn(StateCommitted, l.controller())
		op.ControlCommitment = new(withPaddingBit(*op.ControlCommitment))
		return op
	}),
	genesisCase("mixed-rotation-keys", "ErrMixedRotationKeys", "wallet", func(l *pqLog) *Operation {
		op := l.person("wallet")
		op.RotationKeys = append(op.RotationKeys, l.key("PQ-A"))
		return op
	}),
	genesisCase("commit-on-locked", "ErrCommitOnLockedDID", "PQ-A", func(l *pqLog) *Operation {
		return l.person("PQ-A", l.commit("PQ-B", pqSalt2))
	}),
	genesisCase("commit-on-car", "ErrPQCommitOnControlled", "custody", func(l *pqLog) *Operation {
		op := l.carIn(StateCommitted, l.controller())
		op.PQCommits = []string{l.commit("PQ-A", pqSalt1)}
		return op
	}),
	genesisCase("four-commitments", "ErrBadPQCommit", "wallet", func(l *pqLog) *Operation {
		return l.person("wallet", sortedCommits(l.commit("PQ-A", pqSalt1), l.commit("PQ-B", pqSalt2), l.commit("PQ-C", pqSalt3), l.commit("PQ-D", pqSalt3))...)
	}),
	genesisCase("commitments-unsorted", "ErrBadPQCommit", "wallet", func(l *pqLog) *Operation {
		c := sortedCommits(l.commit("PQ-A", pqSalt1), l.commit("PQ-B", pqSalt2))
		return l.person("wallet", c[1], c[0])
	}),
	genesisCase("commitments-duplicate", "ErrBadPQCommit", "wallet", func(l *pqLog) *Operation {
		c := l.commit("PQ-A", pqSalt1)
		return l.person("wallet", c, c)
	}),
	// SHA-512 cut to 32 bytes, so that the string has the length of a good one.
	genesisCase("pqcommit-sha512", "ErrBadPQCommit", "wallet", func(l *pqLog) *Operation {
		digest := sha512.Sum512(l.commitmentInput("PQ-A", pqSalt1))
		return l.person("wallet", multihashCommit(multibase.Base58BTC, multihash.SHA2_512, digest[:32]))
	}),
	// The right multihash in base64url, which is as long as in base58btc.
	genesisCase("pqcommit-prefix-u", "ErrBadPQCommit", "wallet", func(l *pqLog) *Operation {
		digest := sha256.Sum256(l.commitmentInput("PQ-A", pqSalt1))
		return l.person("wallet", multihashCommit(multibase.Base64url, multihash.SHA2_256, digest[:]))
	}),
	personCase("tombstone-with-state", "ErrTombstoneState", StateCommitted, "wallet", pqPreAt, func(_ *pqLog, of *pqHead) *Operation {
		op := of.tombstone()
		op.RotationKeys, op.PQCommits = of.op.RotationKeys, of.op.PQCommits
		return op
	}),
	genesisCase("bad-vm-id", "ErrBadID", "wallet", func(l *pqLog) *Operation {
		op := l.person("wallet")
		op.VerificationMethods = map[string]string{"my phone": l.key("phone")}
		return op
	}),
	genesisCase("too-many-pq-vms", "ErrTooManyPQKeys", "wallet", func(l *pqLog) *Operation {
		op := l.person("wallet")
		for i := range MaxPQVerificationMethods + 1 {
			op.VerificationMethods[fmt.Sprintf("pq-%d", i+1)] = strings.Repeat(string(rune('a'+i)), 3000)
		}
		return op
	}),
	genesisCase("op-too-large", "ErrOperationTooLarge", "wallet", func(l *pqLog) *Operation {
		// One byte more than an operation may have, with its alg and an ECDSA sig.
		op := l.person("wallet")
		op.AlsoKnownAs = []string{""}
		op.Alg, op.Sig = didkey.AlgES256K, strings.Repeat("A", 86)
		op.AlsoKnownAs[0] = strings.Repeat("a", MaxOperationBytes+1-len(pqMust(json.Marshal(op))))
		return op
	}),
	personCase("mldsa44-key", "ErrInvalidKey", StateClassical, "wallet", pqPreAt, func(_ *pqLog, of *pqHead) *Operation {
		key := pqMust(mldsa.NewPrivateKey(mldsa.MLDSA44(), countUp(0x00)))
		multikey := append(binary.AppendUvarint(nil, 0x1210), key.PublicKey().Bytes()...)
		op := of.next()
		op.RotationKeys = []string{"did:key:" + pqMust(multibase.Encode(multibase.Base58BTC, multikey))}
		return op
	}),
	// A decoder that drops the key makes a DID without the commitment its owner
	// believes in.
	textCase("unknown-field", false, `"prev":`, `"pqcommitments":["COMMITMENT"],"prev":`),
	textCase("wrong-case-field", true, `"pqCommits":`, `"PQCommits":`),
	textCase("duplicate-key", false, `"alg":"ES256K"`, `"alg":"ES256K","alg":"ES256K"`),
	{name: "network-mismatch", want: "ErrNetwork", last: const1Genesis},
	personCase("l-to-c-post", "ErrNoPQPath", StateLocked, "PQ-A", pqSunsetAt, func(l *pqLog, of *pqHead) *Operation {
		return l.become(of, "wallet")
	}),
	revealCase("reveal-to-c-post", "ErrNoPQPath", "PQ-A", func(l *pqLog, op *Operation) { op.RotationKeys = []string{l.key("wallet")} }),
	{name: "transfer-keeps-rotation-key", want: "ErrTransferKeepsKeys", last: func(l *pqLog) pqStep {
		ctrl, buy := l.controller(), l.buyer()
		car := l.carFixture(StateCommitted, ctrl)
		return pqStep{of: car, op: car.transfer(buy, l.key("custody"), pqPreAt), signer: "custody", at: pqPreAt}
	}},
	// The controller has taken in a second key since the head that the reveal
	// names, and PQ-B is still one of its keys. So the head is all that is wrong.
	controlRevealCase("control-reveal-stale-controller-head", "ErrStaleControllerHead", "PQ-B", func(l *pqLog, ctrl *pqHead) *pqHead {
		op := ctrl.next()
		op.RotationKeys = []string{l.key("PQ-B"), l.key("PQ-A")}
		l.add(pqStep{of: ctrl, op: op, signer: "PQ-B"})
		return ctrl
	}, nil),
}

// withPaddingBit sets the lowest bit of the last character of canonical
// base64url whose length leaves some bits unused. A lenient decoder reads the
// same bytes.
func withPaddingBit(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := len(s) - 1
	return s[:last] + string(alphabet[strings.IndexByte(alphabet, s[last])|1])
}

// commitmentInput is what the hash of a commitment to a key covers, whatever the
// key: package pqcommit makes none to a classical one.
func (g *pqGenerator) commitmentInput(key string, salt byte) []byte {
	pub := g.signers[key].pub
	in := binary.AppendUvarint([]byte(pqcommit.Tag), uint64(pub.Codec()))
	in = append(in, pub.Compressed()...)
	return append(in, countUp(salt)...)
}

// multihashCommit writes a digest as a commitment is written, with a base and a
// hash that need not be the right ones.
func multihashCommit(base multibase.Encoding, code byte, digest []byte) string {
	return pqMust(multibase.Encode(base, append([]byte{code, byte(len(digest))}, digest...)))
}
