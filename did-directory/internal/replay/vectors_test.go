package replay_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/replay"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const replayVectorsPath = "../../testdata/vectors/pq-replay.json"

// The times of the vectors (spec §8.1).
const (
	atFixtures = "2027-01-01T00:00:00.000000Z"
	atPre      = "2027-03-01T12:00:00.000000Z"
	atBoundary = "2029-06-30T23:59:59.999999Z"
	atSunset   = "2029-07-01T00:00:00.000000Z"
)

// replayVectors is testdata/vectors/pq-replay.json as another implementation
// reads it: from the text alone, with none of the generator's types.
type replayVectors struct {
	Version int    `json:"version"`
	Network string `json:"network"`
	Keys    map[string]struct {
		Alg     string `json:"alg"`
		Private string `json:"private"`
		DIDKey  string `json:"didKey"`
	} `json:"keys"`
	Cases []replayVector `json:"cases"`

	signers map[string]didkey.Signer
}

type replayVector struct {
	Name       string          `json:"name"`
	Clock      string          `json:"clock"`
	Pins       json.RawMessage `json:"pins"`
	Lines      []string        `json:"lines"`
	Entries    []string        `json:"entries"`
	Car        []string        `json:"car"`
	Controller []string        `json:"controller"`
	Expect     struct {
		Accept bool   `json:"accept"`
		Halt   string `json:"halt"`
		Pause  string `json:"pause"`
	} `json:"expect"`
}

func readReplayVectors(t *testing.T) *replayVectors {
	t.Helper()
	raw, err := os.ReadFile(replayVectorsPath)
	require.NoError(t, err)
	f := &replayVectors{signers: map[string]didkey.Signer{}}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(f))
	for name, k := range f.Keys {
		f.signers[name] = optest.VectorSigner(t, k.Alg, k.Private)
		require.Equal(t, k.DIDKey, f.signers[name].DIDKey(), name)
	}
	return f
}

// expected is the outcome that the file states: accept, or halt or pause and the
// name of the error.
func (v *replayVector) expected(t *testing.T) string {
	t.Helper()
	var all []string
	if v.Expect.Accept {
		all = append(all, "accept")
	}
	if v.Expect.Halt != "" {
		all = append(all, "halt: "+v.Expect.Halt)
	}
	if v.Expect.Pause != "" {
		all = append(all, "pause: "+v.Expect.Pause)
	}
	require.Len(t, all, 1, v.Name)
	return all[0]
}

// stream returns the lines of the case in the order of the log. The logs of a
// car and its controller go together by createdAt, whose one form sorts as text.
func (f *replayVectors) stream(t *testing.T, v *replayVector) *stream {
	t.Helper()
	s := &stream{t: t, f: f}
	var err error
	s.pins, err = did.ParseRootPins(v.Pins)
	require.NoError(t, err)
	s.clock, err = did.ParseCreatedAt(v.Clock)
	require.NoError(t, err)
	for _, text := range slices.Concat(v.Lines, v.Entries, v.Car, v.Controller) {
		line, err := did.DecodeLine([]byte(text))
		require.NoError(t, err)
		s.lines = append(s.lines, line)
	}
	if v.Lines == nil {
		slices.SortStableFunc(s.lines, func(a, b did.Line) int { return cmp.Compare(a.CreatedAt(), b.CreatedAt()) })
	}
	return s
}

// stream is what a mirror is sent, for the test to change the last line of.
type stream struct {
	t     *testing.T
	f     *replayVectors
	lines []did.Line
	pins  []did.RootPin
	clock time.Time
}

func (s *stream) last() did.Line { return s.lines[len(s.lines)-1] }

// op and entry are the last line, which must be of that kind.
func (s *stream) op() *did.OpLine {
	s.t.Helper()
	require.NotNil(s.t, s.last().Op)
	return s.last().Op
}

func (s *stream) entry() *did.EntryLine {
	s.t.Helper()
	require.NotNil(s.t, s.last().Entry)
	return s.last().Entry
}

func (s *stream) key(name string) string { return s.f.Keys[name].DIDKey }

func (s *stream) texts() []string {
	s.t.Helper()
	var out []string
	for _, l := range s.lines {
		text, err := json.Marshal(l)
		require.NoError(s.t, err)
		out = append(out, string(text))
	}
	return out
}

// seal gives the last line a new receipt, by a key.
func (s *stream) seal(key string) {
	s.t.Helper()
	s.sealLine(s.last(), key)
}

func (s *stream) sealLine(l did.Line, key string) {
	s.t.Helper()
	text, err := json.Marshal(l)
	require.NoError(s.t, err)
	receipt, err := s.f.signers[key].SignDomain(ctx, "did:dimo/receipt/v1", []byte(receiptText(s.t, string(text))))
	require.NoError(s.t, err)
	if l.Entry != nil {
		l.Entry.Receipt = receipt
	} else {
		l.Op.Receipt = receipt
	}
}

// sign gives the last line, an entry's, new signatures by these roots, and then a
// new receipt.
func (s *stream) sign(receipt string, roots ...string) {
	s.t.Helper()
	body, err := json.Marshal(s.entry().Entry)
	require.NoError(s.t, err)
	s.entry().Sigs = nil
	for _, root := range roots {
		sig, err := s.f.signers[root].SignDomain(ctx, "did:dimo/registry/v1", body)
		require.NoError(s.t, err)
		s.entry().Sigs = append(s.entry().Sigs, did.RootSig{Root: s.key(root), Sig: sig})
	}
	s.seal(receipt)
}

// hashOf is the hash of a registry entry (spec §5.4), which a prev and a pin
// have.
func hashOf(t *testing.T, e did.RegistryEntry) string {
	t.Helper()
	body, err := json.Marshal(e)
	require.NoError(t, err)
	return sum64(body)
}

func sum64(data []byte) string {
	h := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// receiptText is R of spec §5.3, what a receipt key signs, for a line. It is made
// from the line's text, with its receipt or without.
func receiptText(t *testing.T, line string) string {
	t.Helper()
	var l struct {
		Seq       int64
		DID, CID  string
		Operation struct{ Sig string }
		Entry     *struct{ N int64 }
		CreatedAt string
		PQSunset  *string
	}
	require.NoError(t, json.Unmarshal([]byte(line), &l))
	if l.Entry != nil {
		if bare, _, ok := strings.Cut(line, `,"receipt":`); ok {
			line = bare + "}"
		}
		return fmt.Sprintf("seq=%d\nentry=%d\nhash=%s\ncreatedAt=%s\n", l.Seq, l.Entry.N, sum64([]byte(line)), l.CreatedAt)
	}
	sig, err := base64.RawURLEncoding.DecodeString(l.Operation.Sig)
	require.NoError(t, err)
	sunset := "none"
	if l.PQSunset != nil {
		sunset = *l.PQSunset
	}
	return fmt.Sprintf("seq=%d\ndid=%s\ncid=%s\nsig=%s\ncreatedAt=%s\npqSunset=%s\n", l.Seq, l.DID, l.CID, sum64(sig), l.CreatedAt, sunset)
}

// signerOf is the name of the key that made sig over msg under a domain, "-" if
// it is none of the file's.
func (f *replayVectors) signerOf(t *testing.T, domain, msg, sig string) string {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(f.Keys)) {
		pub, err := didkey.Decode(f.Keys[name].DIDKey)
		require.NoError(t, err)
		if pub.VerifyDomain(domain, []byte(msg), sig) == nil {
			return name
		}
	}
	return "-"
}

// describe says what a line is, who signed it and whose receipt it has, by the
// signatures alone: "op(wallet):PQ-R", or "rootKey(ROOT,ROOT2):PQ-R". A signature
// that is nobody's is "-".
func (s *stream) describe(l did.Line) string {
	s.t.Helper()
	text, err := json.Marshal(l)
	require.NoError(s.t, err)
	by := func(receipt string) string {
		return ":" + s.f.signerOf(s.t, "did:dimo/receipt/v1", receiptText(s.t, string(text)), receipt)
	}
	if l.Op != nil {
		m, err := l.Op.Operation.SigningBytes()
		require.NoError(s.t, err)
		return "op(" + s.f.signerOf(s.t, "did:dimo/op/v1", string(m), l.Op.Operation.Sig) + ")" + by(l.Op.Receipt)
	}
	body, err := json.Marshal(l.Entry.Entry)
	require.NoError(s.t, err)
	var roots []string
	for _, sig := range l.Entry.Sigs {
		root := s.f.signerOf(s.t, "did:dimo/registry/v1", string(body), sig.Sig)
		if root != "-" {
			assert.Equal(s.t, s.key(root), sig.Root)
		}
		roots = append(roots, root)
	}
	return l.Entry.Entry.Kind + "(" + strings.Join(roots, ",") + ")" + by(l.Entry.Receipt)
}

// replayErrors are the errors a mirror stops or waits with, by their names in
// spec §7.
var replayErrors = map[string]error{
	"ErrReceipt": did.ErrReceipt, "ErrReceiptRevoked": did.ErrReceiptRevoked, "ErrCreatedAtOrder": did.ErrCreatedAtOrder,
	"ErrCreatedAtFormat": did.ErrCreatedAtFormat, "ErrCreatedAtFuture": did.ErrCreatedAtFuture,
	"ErrRegistryEntry": did.ErrRegistryEntry, "ErrSunsetChange": did.ErrSunsetChange,
}

// outcome is what became of a line, in the words of the file. An error in whose
// chain is not just one of replayErrors names all that are.
func outcome(err error) string {
	if err == nil {
		return "accept"
	}
	var names []string
	for name, rule := range replayErrors {
		if errors.Is(err, rule) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var refusal *replay.Refusal
	switch {
	case errors.As(err, &refusal):
		return "halt: " + strings.Join(names, "+")
	case errors.Is(err, did.ErrCreatedAtFuture):
		return "pause: " + strings.Join(names, "+")
	default:
		return "error: " + err.Error()
	}
}

// mirror is an empty store that takes lines, on the stream's clock.
type mirror struct {
	*store.MemoryStore
	*replay.Applier
	s *stream
}

func (s *stream) mirror() *mirror {
	s.t.Helper()
	st, err := store.NewMemoryStore(store.Options{Network: s.f.Network, RootPins: s.pins})
	require.NoError(s.t, err)
	return &mirror{st, replay.New(st, s.f.Network, 0, func() time.Time { return s.clock }), s}
}

// next gives the mirror a line as the text that an export has.
func (m *mirror) next(text string) error {
	m.s.t.Helper()
	line, err := did.DecodeLine([]byte(text))
	require.NoError(m.s.t, err)
	return m.Apply(ctx, m.head(), line)
}

func (m *mirror) head() int64 {
	m.s.t.Helper()
	seq, err := m.HeadSeq(ctx)
	require.NoError(m.s.t, err)
	return seq
}

// holds checks that the store serves just these lines, byte for byte.
func (m *mirror) holds(texts []string) {
	m.s.t.Helper()
	requireExport(m.s.t, m.MemoryStore, texts)
}

func requireExport(t *testing.T, st *store.MemoryStore, texts []string) {
	t.Helper()
	lines, err := st.Export(ctx, 0, len(texts)+1)
	require.NoError(t, err)
	got := make([]string, len(lines))
	for i, l := range lines {
		text, err := json.Marshal(l)
		require.NoError(t, err)
		got[i] = string(text)
	}
	require.Equal(t, texts, got)
}

// replayed sends the whole stream to an empty mirror and returns its answer to the
// last line. The mirror must take every line before that, and must hold after it
// just what it took.
func (s *stream) replayed() (*mirror, error) {
	s.t.Helper()
	m, texts := s.mirror(), s.texts()
	n := len(texts) - 1
	for i, text := range texts[:n] {
		require.NoError(s.t, m.next(text), "line %d", i+1)
	}
	err := m.next(texts[n])
	if err == nil {
		n++
	}
	m.holds(texts[:n])
	return m, err
}

// requireOutcome replays the whole stream and checks what becomes of its last
// line.
func (s *stream) requireOutcome(want string) *mirror {
	s.t.Helper()
	m, err := s.replayed()
	require.Equal(s.t, want, outcome(err), "%v", err)
	return m
}

// specReplay are the replay vectors of spec §8.5, in its order, and then those of
// its count note, with the outcomes that the spec gives them.
//
// records are the lines after the two that set the receipt key and the sunset, as
// describe puts them, and clock is the mirror's. For a stream that is not taken, defect says whether its last line
// has what the spec refuses it for, since most of the errors have other causes
// too, and repair undoes that and nothing else. The repaired stream must be
// accepted. One case has a second defect, its receipt, by design: after repair it
// is ErrReceipt, and accepted once repairReceipt has undone that as well.
var specReplay = []struct {
	name, expect  string
	records       string
	clock         string
	defect        func(*stream) bool
	repair        func(*stream)
	repairReceipt func(*stream)
	twin          string // the case whose stream the repaired one is, byte for byte
}{
	{name: "receipt-valid", expect: "accept", clock: atPre,
		records: "op(wallet):PQ-R op(wallet):PQ-R"},
	// Only the last digit of the time is another one, which a reader that keeps
	// milliseconds does not see.
	{name: "receipt-tampered-createdAt", expect: "halt: ErrReceipt", clock: atPre, twin: "receipt-valid",
		records: "op(wallet):PQ-R op(wallet):-",
		defect:  func(s *stream) bool { return s.op().CreatedAt == "2027-03-01T12:00:00.000001Z" },
		repair:  func(s *stream) { s.op().CreatedAt = atPre }},
	{name: "receipt-missing", expect: "halt: ErrReceipt", clock: atPre, twin: "receipt-valid",
		records: "op(wallet):PQ-R op(wallet):-",
		defect:  func(s *stream) bool { return s.op().Receipt == "" },
		repair:  func(s *stream) { s.seal("PQ-R") }},
	// The wallet signed the operation twice. records says that the sig is good, and
	// the receipt is for the other one, or the repaired line would not be.
	{name: "receipt-sig-swapped", expect: "halt: ErrReceipt", clock: atPre, twin: "receipt-valid",
		records: "op(wallet):PQ-R op(wallet):-",
		defect:  func(s *stream) bool { return s.op().Operation.Sig != s.walletSig() },
		repair:  func(s *stream) { s.op().Operation.Sig = s.walletSig() }},
	// The receipt vouches for a line that says no sunset is set.
	{name: "receipt-pqsunset-not-in-force", expect: "halt: ErrReceipt", clock: atPre, twin: "receipt-valid",
		records: "op(wallet):PQ-R op(wallet):PQ-R",
		defect:  func(s *stream) bool { return s.op().PQSunset == nil },
		repair:  func(s *stream) { s.op().PQSunset = ptr("2029-07-01T00:00:00Z"); s.seal("PQ-R") }},
	{name: "createdAt-equal", expect: "halt: ErrCreatedAtOrder", clock: atPre, twin: "receipt-valid",
		records: "op(wallet):PQ-R op(wallet):PQ-R",
		defect:  func(s *stream) bool { return s.op().CreatedAt == s.lines[len(s.lines)-2].CreatedAt() },
		repair:  func(s *stream) { s.op().CreatedAt = atPre; s.seal("PQ-R") }},
	// The form of Date.prototype.toISOString.
	{name: "createdAt-noncanonical", expect: "halt: ErrCreatedAtFormat", clock: atPre, twin: "receipt-valid",
		records: "op(wallet):PQ-R op(wallet):PQ-R",
		defect:  func(s *stream) bool { return s.op().CreatedAt == "2027-03-01T12:00:00.000Z" },
		repair:  func(s *stream) { s.op().CreatedAt = atPre; s.seal("PQ-R") }},
	{name: "createdAt-future", expect: "pause: ErrCreatedAtFuture", clock: "2027-03-01T11:50:00.000000Z", twin: "receipt-valid",
		records: "op(wallet):PQ-R op(wallet):PQ-R",
		defect:  func(s *stream) bool { return s.op().CreatedAt == atPre },
		repair:  func(s *stream) { s.clock = s.clock.Add(5 * time.Minute) }},
	{name: "entry-tighten-to-passed-value", expect: "accept", clock: "2027-03-01T12:00:00.000001Z",
		records: "op(wallet):PQ-R pqSunset(ROOT):PQ-R op(PQ-A):PQ-R"},
	// At the very time of the sunset it has passed.
	{name: "entry-loosen-after-passing", expect: "halt: ErrSunsetChange", clock: atSunset,
		records: "pqSunset(ROOT):PQ-R",
		defect:  func(s *stream) bool { return s.entry().Entry.Value == nil && s.entry().CreatedAt == atSunset },
		repair:  func(s *stream) { s.entry().CreatedAt = atBoundary; s.seal("PQ-R") }},
	// Its prev is the entry before it, so that the number is all that is wrong.
	{name: "entry-number-gap", expect: "halt: ErrRegistryEntry", clock: atPre,
		records: "pqSunset(ROOT):PQ-R",
		defect:  func(s *stream) bool { e := s.entry().Entry; return e.N == 4 && e.Prev == s.hash(2) },
		repair:  func(s *stream) { s.entry().Entry.N = 3; s.sign("PQ-R", "ROOT") }},
	// ROOT signed another value.
	{name: "entry-bad-root-signature", expect: "halt: ErrRegistryEntry", clock: atPre,
		records: "pqSunset(-):PQ-R",
		defect:  func(s *stream) bool { return *s.entry().Entry.Value == "2028-01-01T00:00:00Z" },
		repair:  func(s *stream) { s.entry().Entry.Value = ptr("2028-07-01T00:00:00Z"); s.seal("PQ-R") }},
	{name: "receipt-after-revocation", expect: "halt: ErrReceiptRevoked", clock: atPre,
		records: "op(wallet):PQ-R receiptKey(ROOT):PQ-R receiptKey(ROOT):PQ-R2 op(wallet):PQ-R",
		defect: func(s *stream) bool {
			add, retire := s.lines[3].Entry.Entry, s.lines[4].Entry.Entry
			return *add.Key == s.key("PQ-R2") && add.LastSeq == nil &&
				*retire.Key == s.key("PQ-R") && *retire.LastSeq == 4 && s.op().Seq == 6
		},
		repair: func(s *stream) { s.seal("PQ-R2") }},
	{name: "control-reveal-two-logs", expect: "accept", clock: "2029-07-01T00:00:00.000001Z",
		records: "op(PQ-B):PQ-R op(custody):PQ-R op(PQ-B):PQ-R op(PQ-A):PQ-R op(PQ-A):PQ-R"},

	// PQ-R signed the operation at seq 4.
	{name: "x/retire-strands-record", expect: "halt: ErrRegistryEntry", clock: atPre,
		records: "receiptKey(ROOT):PQ-R op(wallet):PQ-R receiptKey(ROOT):PQ-R2",
		defect: func(s *stream) bool {
			e := s.entry().Entry
			return *e.Key == s.key("PQ-R") && *e.LastSeq == 3 && s.lines[3].Op != nil && s.lines[3].Seq() == 4
		},
		repair: func(s *stream) { s.entry().Entry.LastSeq = ptr(int64(4)); s.sign("PQ-R2", "ROOT") }},
	{name: "x/entry-prev-mismatch", expect: "halt: ErrRegistryEntry", clock: atPre,
		records: "pqSunset(ROOT):PQ-R",
		defect:  func(s *stream) bool { e := s.entry().Entry; return e.N == 3 && e.Prev == s.hash(1) },
		repair:  func(s *stream) { s.entry().Entry.Prev = s.hash(2); s.sign("PQ-R", "ROOT") }},
	{name: "x/root-change-one-signature", expect: "halt: ErrRegistryEntry", clock: atPre,
		records: "rootKey(ROOT):PQ-R",
		defect:  func(s *stream) bool { e := s.entry().Entry; return *e.Key == s.key("PQ-C") && e.LastSeq == nil },
		repair:  func(s *stream) { s.sign("PQ-R", "ROOT", "ROOT2") }},
	// The pin has the hash of the entry with the sunset that DIMO signed.
	{name: "x/pinned-hash-mismatch", expect: "halt: ErrRegistryEntry", clock: atPre,
		records: "pqSunset(ROOT):PQ-R",
		defect: func(s *stream) bool {
			e := s.entry().Entry
			another := *e.Value == "2028-01-01T00:00:00Z"
			e.Value = ptr("2028-07-01T00:00:00Z")
			return another && e.N == 3 && s.pins[0].HashAtToN == hashOf(s.t, e)
		},
		repair: func(s *stream) { s.entry().Entry.Value = ptr("2028-07-01T00:00:00Z"); s.sign("PQ-R", "ROOT") }},
	// It was signed at the sunset, for the log as it is, and is dated to before it.
	{name: "x/recovery-moved-back", expect: "halt: ErrRegistryEntry", clock: atBoundary,
		records: "op(wallet):PQ-R receiptRecovery(ROOT,ROOT2):PQ-R2",
		defect: func(s *stream) bool {
			e := s.entry().Entry
			return *e.Key == s.key("PQ-R2") && *e.LastSeq == 3 && s.entry().Seq == 4 &&
				*e.Value == "2029-07-01T00:00:00Z" && s.entry().CreatedAt == atBoundary
		},
		repair: func(s *stream) { s.entry().CreatedAt = atSunset; s.seal("PQ-R2") }},
	{name: "x/root-rotation", expect: "accept", clock: atPre,
		records: "rootKey(ROOT,ROOT2):PQ-R rootKey(ROOT,ROOT2):PQ-R pqSunset(PQ-C):PQ-R"},
	{name: "x/receipt-recovery", expect: "accept", clock: "2027-03-01T12:00:00.000001Z",
		records: "op(wallet):PQ-R receiptRecovery(ROOT,ROOT2):PQ-R2 op(wallet):PQ-R2"},

	// The entry of x/retire-strands-record with a stranger's receipt. The rules come
	// first (spec §5.4).
	{name: "x/entry-rule-and-receipt-bad", expect: "halt: ErrRegistryEntry", clock: atPre,
		records: "receiptKey(ROOT):PQ-R op(wallet):PQ-R receiptKey(ROOT):PQ-D",
		defect: func(s *stream) bool {
			e := s.entry().Entry
			return *e.Key == s.key("PQ-R") && *e.LastSeq == 3 && s.lines[3].Op != nil && s.lines[3].Seq() == 4
		},
		repair:        func(s *stream) { s.entry().Entry.LastSeq = ptr(int64(4)); s.sign("PQ-D", "ROOT") },
		repairReceipt: func(s *stream) { s.seal("PQ-R2") }},
	// It was signed for a log that ends at seq 4, and stands there itself: the record
	// that was there is hidden. A seq may be skipped, so the place after it is good.
	{name: "x/recovery-moved-in-log", expect: "halt: ErrRegistryEntry", clock: atPre,
		records: "op(wallet):PQ-R receiptRecovery(ROOT,ROOT2):PQ-R2",
		defect: func(s *stream) bool {
			e := s.entry().Entry
			return *e.Key == s.key("PQ-R2") && *e.LastSeq == 4 && s.entry().Seq == 4 &&
				*e.Value == "2027-03-01T12:00:00Z" && s.entry().CreatedAt == atPre
		},
		repair: func(s *stream) { s.entry().Seq = 5; s.seal("PQ-R2") }},
	{name: "x/retired-root-signs", expect: "halt: ErrRegistryEntry", clock: atPre, twin: "x/root-rotation",
		records: "rootKey(ROOT,ROOT2):PQ-R rootKey(ROOT,ROOT2):PQ-R pqSunset(ROOT):PQ-R",
		defect: func(s *stream) bool {
			retire := s.lines[3].Entry.Entry
			return *retire.Key == s.key("ROOT") && *retire.LastSeq == 3
		},
		repair: func(s *stream) { s.sign("PQ-R", "PQ-C") }},
	// At the very time of the sunset, to a time that is still to come.
	{name: "x/entry-postpone-after-passing", expect: "halt: ErrSunsetChange", clock: atSunset,
		records: "pqSunset(ROOT):PQ-R",
		defect: func(s *stream) bool {
			return *s.entry().Entry.Value == "2030-01-01T00:00:00Z" && s.entry().CreatedAt == atSunset
		},
		repair: func(s *stream) { s.entry().CreatedAt = atBoundary; s.seal("PQ-R") }},
	{name: "x/old-key-after-recovery", expect: "halt: ErrReceiptRevoked", clock: "2027-03-01T12:00:00.000001Z", twin: "x/receipt-recovery",
		records: "op(wallet):PQ-R receiptRecovery(ROOT,ROOT2):PQ-R2 op(wallet):PQ-R",
		defect:  func(s *stream) bool { return *s.lines[3].Entry.Entry.LastSeq == 3 && s.op().Seq == 5 },
		repair:  func(s *stream) { s.seal("PQ-R2") }},
	{name: "x/createdAt-five-minutes-ahead", expect: "accept", clock: "2027-03-01T11:55:00.000000Z",
		records: "op(wallet):PQ-R op(wallet):PQ-R"},
	// The one stream without entry 2.
	{name: noSunset, expect: "accept", clock: atPre, records: "op(wallet):PQ-R"},
}

const noSunset = "x/no-sunset"

func ptr[T any](v T) *T { return &v }

// hash is that of entry n, where the stream starts with entries 1 and 2.
func (s *stream) hash(n int) string {
	s.t.Helper()
	require.NotNil(s.t, s.lines[n-1].Entry)
	return hashOf(s.t, s.lines[n-1].Entry.Entry)
}

// walletSig is the wallet's signature over the last operation as RFC 6979 gives
// it, the one that every other vector has.
func (s *stream) walletSig() string {
	s.t.Helper()
	m, err := s.op().Operation.SigningBytes()
	require.NoError(s.t, err)
	sig, err := s.f.signers["wallet"].SignDomain(ctx, "did:dimo/op/v1", m)
	require.NoError(s.t, err)
	return sig
}

// The file has the cases of the spec, in its order and with its outcomes. A
// mirror comes to them, and stores nothing of a line it does not take.
func TestReplayVectors(t *testing.T) {
	f := readReplayVectors(t)
	assert.Equal(t, 1, f.Version)
	assert.Equal(t, "prod", f.Network)
	extra := 0
	for _, v := range f.Cases {
		if strings.HasPrefix(v.Name, "x/") {
			extra++
		}
	}
	assert.Equal(t, 14, len(f.Cases)-extra)
	assert.Equal(t, 14, extra)
	require.Equal(t, len(specReplay), len(f.Cases))

	for i := range f.Cases {
		v, want := &f.Cases[i], specReplay[i]
		require.Equal(t, want.name, v.Name)
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want.expect, v.expected(t))
			assert.Equal(t, want.clock, v.Clock)
			s := f.stream(t, v)
			s.checkLines(v, want.records)

			m := s.requireOutcome(want.expect)
			if want.expect == "accept" {
				return
			}
			// It stays so for as long as the clock says the same.
			texts := s.texts()
			assert.Equal(t, want.expect, outcome(m.next(texts[len(texts)-1])))
			m.holds(texts[:len(texts)-1])
		})
	}
}

// checkLines checks what the lines are before anyone judges them: the exact text
// of a registry, numbered and dated as spec §8.1 says, and signed as records
// says.
func (s *stream) checkLines(v *replayVector, records string) {
	t := s.t
	t.Helper()
	texts := s.texts()
	if v.Lines != nil {
		assert.Empty(t, slices.Concat(v.Entries, v.Car, v.Controller))
		assert.Equal(t, v.Lines, texts)
	} else {
		assert.ElementsMatch(t, slices.Concat(v.Entries, v.Car, v.Controller), texts)
	}

	fixtures, err := did.ParseCreatedAt(atFixtures)
	require.NoError(t, err)
	for i, l := range s.lines {
		if v.Lines != nil {
			assert.Equal(t, int64(i+1), l.Seq())
		}
		// Past the fixtures come at most two lines, and the last one's defect can be
		// its time.
		if l.CreatedAt() < atPre && i < len(s.lines)-1 {
			assert.Equal(t, did.FormatCreatedAt(fixtures.Add(time.Duration(l.Seq()-1)*time.Microsecond)), l.CreatedAt(), "line %d", i+1)
		} else {
			assert.GreaterOrEqual(t, i, len(s.lines)-2, "line %d", i+1)
		}
	}

	// Entries 1 and 2: PQ-R signs the receipts, and the sunset is set.
	start := []did.RegistryEntry{{N: 1, Network: "prod", Kind: "receiptKey", Key: ptr(s.key("PQ-R"))}}
	records = "receiptKey(ROOT):PQ-R " + records
	if v.Name != noSunset {
		start = append(start, did.RegistryEntry{N: 2, Network: "prod", Prev: s.hash(1), Kind: "pqSunset", Value: ptr("2029-07-01T00:00:00Z")})
		records = strings.Replace(records, " ", " pqSunset(ROOT):PQ-R ", 1)
	}
	require.Greater(t, len(s.lines), len(start))
	for i, want := range start {
		require.NotNil(t, s.lines[i].Entry)
		assert.Equal(t, want, s.lines[i].Entry.Entry)
	}

	got := make([]string, len(s.lines))
	for i, l := range s.lines {
		got[i] = s.describe(l)
	}
	assert.Equal(t, records, strings.Join(got, " "))

	// Both roots sign from entry 1 on, but where a pin is what the case is about.
	pins := []did.RootPin{{Key: s.key("ROOT"), FromN: 1}, {Key: s.key("ROOT2"), FromN: 1}}
	if v.Name == "x/pinned-hash-mismatch" {
		pins[0].ToN, pins[0].HashAtToN = 3, s.pins[0].HashAtToN
	}
	assert.Equal(t, pins, s.pins)
}

// Each stream that is not taken has the defect it is named for and no other, but
// for the one that is there for having two: with that undone it is accepted.
func TestRefusedReplayVectorsHaveOneDefect(t *testing.T) {
	f := readReplayVectors(t)
	require.Equal(t, len(specReplay), len(f.Cases))
	two := 0
	for i, want := range specReplay {
		if want.expect == "accept" {
			assert.Nil(t, want.defect, want.name)
			continue
		}
		if want.repairReceipt != nil {
			two++
		}
		t.Run(want.name, func(t *testing.T) {
			t.Parallel()
			s := f.stream(t, &f.Cases[i])
			require.True(t, want.defect(s), "the last line doesn't have the defect that the case is there for")
			want.repair(s)
			if want.repairReceipt != nil {
				s.requireOutcome("halt: ErrReceipt")
				want.repairReceipt(s)
			}
			s.requireOutcome("accept")
			if want.twin != "" {
				assert.Equal(t, f.named(t, want.twin).texts(), s.texts())
			}
		})
	}
	assert.Equal(t, 1, two)
}

func (f *replayVectors) named(t *testing.T, name string) *stream {
	t.Helper()
	i := slices.IndexFunc(f.Cases, func(v replayVector) bool { return v.Name == name })
	require.GreaterOrEqual(t, i, 0, name)
	return f.stream(t, &f.Cases[i])
}

// The other side of some refusals: a variant that the file doesn't have, and an
// entry that is wrong in two ways.
func TestRefusedReplayVectorsVaried(t *testing.T) {
	f := readReplayVectors(t)

	t.Run("a receipt that is left out", func(t *testing.T) {
		s := f.named(t, "receipt-missing")
		m, texts := s.mirror(), s.texts()
		last := len(texts) - 1
		for _, text := range texts[:last] {
			require.NoError(t, m.next(text))
		}
		bare := strings.Replace(texts[last], `,"receipt":""`, "", 1)
		require.NotEqual(t, texts[last], bare)
		assert.Equal(t, "halt: ErrReceipt", outcome(m.next(bare)))
	})

	// Both signatures count, each with a receipt of its own.
	t.Run("the second signature with its own receipt", func(t *testing.T) {
		s := f.named(t, "receipt-sig-swapped")
		s.seal("PQ-R")
		s.requireOutcome("accept")
	})

	// The mirror that waited at the line takes it once the clock has moved on.
	t.Run("the clock moves on", func(t *testing.T) {
		s := f.named(t, "createdAt-future")
		m := s.requireOutcome("pause: ErrCreatedAtFuture")
		texts := s.texts()
		s.clock = s.clock.Add(5 * time.Minute)
		assert.Equal(t, "accept", outcome(m.next(texts[len(texts)-1])))
		m.holds(texts)
	})

	// The stream is good for whoever has not pinned that hash.
	t.Run("without the pin's end", func(t *testing.T) {
		s := f.named(t, "x/pinned-hash-mismatch")
		s.pins[0].ToN, s.pins[0].HashAtToN = 0, ""
		s.requireOutcome("accept")
	})

	// The other way: a record was stored after the roots had signed.
	t.Run("a recovery moved on in the log", func(t *testing.T) {
		s := f.named(t, "x/recovery-moved-in-log")
		s.entry().Entry.LastSeq = ptr(int64(2))
		s.sign("PQ-R2", "ROOT", "ROOT2")
		s.requireOutcome("halt: ErrRegistryEntry")
		s.entry().Entry.LastSeq = ptr(int64(3))
		s.sign("PQ-R2", "ROOT", "ROOT2")
		s.requireOutcome("accept")
	})

	// With a good receipt it is the case that is about the rule alone.
	t.Run("a rule and a receipt, with the receipt repaired", func(t *testing.T) {
		s := f.named(t, "x/entry-rule-and-receipt-bad")
		s.seal("PQ-R2")
		assert.Equal(t, f.named(t, "x/retire-strands-record").texts(), s.texts())
	})

	// Each of the rules comes before the receipt, and not just the one that
	// x/entry-rule-and-receipt-bad breaks.
	for i, want := range specReplay {
		if !strings.HasSuffix(want.expect, "ErrRegistryEntry") && !strings.HasSuffix(want.expect, "ErrSunsetChange") {
			continue
		}
		t.Run("with a bad receipt too, "+want.name, func(t *testing.T) {
			s := f.stream(t, &f.Cases[i])
			s.entry().Receipt = s.lines[0].Entry.Receipt
			s.requireOutcome(want.expect)
		})
	}
}

// Each accepted stream shows what the spec names it for: without the rule that
// allows it, or with one that is too strict or comes too late, a line of it would
// be refused.
func TestAcceptedReplayVectorsAreTheSpecs(t *testing.T) {
	f := readReplayVectors(t)

	t.Run("entry-tighten-to-passed-value", func(t *testing.T) {
		s := f.named(t, "entry-tighten-to-passed-value")
		value := "2027-01-01T00:00:00Z"
		assert.Equal(t, value, *s.lines[3].Entry.Entry.Value)
		assert.Equal(t, atPre, s.lines[3].CreatedAt())
		// The new sunset applies from its place on. The wallet's operation before it
		// is later than the sunset and stays good, and one after it is refused.
		assert.Equal(t, "2027-01-01T00:00:00.000002Z", s.lines[2].CreatedAt())
		assert.Equal(t, "2029-07-01T00:00:00Z", *s.lines[2].Op.PQSunset)
		assert.Equal(t, value, *s.op().PQSunset)
		require.NotNil(t, s.op().Operation.PQReveal)
		op := s.op().Operation
		op.RotationKeys, op.PQReveal = []string{s.key("wallet")}, nil
		s.resign("wallet", op)
		_, err := s.replayed()
		assert.ErrorIs(t, err, did.ErrClassicalAfterSunset)
	})

	t.Run("x/root-rotation", func(t *testing.T) {
		s := f.named(t, "x/root-rotation")
		add, retire := s.lines[2].Entry.Entry, s.lines[3].Entry.Entry
		assert.Equal(t, did.RegistryEntry{N: 3, Network: "prod", Prev: s.hash(2), Kind: "rootKey", Key: ptr(s.key("PQ-C"))}, add)
		assert.Equal(t, did.RegistryEntry{N: 4, Network: "prod", Prev: s.hash(3), Kind: "rootKey", Key: ptr(s.key("ROOT")), LastSeq: ptr(int64(3))}, retire)
	})

	t.Run("x/receipt-recovery", func(t *testing.T) {
		s := f.named(t, "x/receipt-recovery")
		assert.Equal(t, did.RegistryEntry{N: 3, Network: "prod", Prev: s.hash(2), Kind: "receiptRecovery",
			Value: ptr("2027-03-01T12:00:00Z"), Key: ptr(s.key("PQ-R2")), LastSeq: ptr(int64(3))}, s.lines[3].Entry.Entry)
		assert.Equal(t, atPre, s.lines[3].CreatedAt())
	})

	// The line says null, and what the receipt key signs says none (spec §5.3).
	t.Run(noSunset, func(t *testing.T) {
		s := f.named(t, noSunset)
		assert.Contains(t, s.texts()[1], `"pqSunset":null`)
		signed := receiptText(t, s.texts()[1])
		require.True(t, strings.HasSuffix(signed, "\npqSunset=none\n"))
		for _, other := range []string{"null", ""} {
			var err error
			s.op().Receipt, err = f.signers["PQ-R"].SignDomain(ctx, "did:dimo/receipt/v1", []byte(strings.TrimSuffix(signed, "none\n")+other+"\n"))
			require.NoError(t, err)
			s.requireOutcome("halt: ErrReceipt")
		}
	})

	t.Run("x/createdAt-five-minutes-ahead", func(t *testing.T) {
		s := f.named(t, "x/createdAt-five-minutes-ahead")
		assert.Equal(t, f.named(t, "receipt-valid").texts(), s.texts())
		assert.Equal(t, atPre, s.op().CreatedAt)
		s.clock = s.clock.Add(-time.Microsecond)
		s.requireOutcome("pause: ErrCreatedAtFuture")
	})
}

// resign makes the last line the operation op, signed by a key, with a receipt by
// PQ-R.
func (s *stream) resign(signer string, op did.Operation) {
	s.t.Helper()
	l := s.op()
	l.Operation = *optest.Sign(s.t, s.f.signers[signer], &op)
	var err error
	l.CID, err = did.ComputeCID(&l.Operation)
	require.NoError(s.t, err)
	s.seal("PQ-R")
}

// A verifier that is asked about a car and holds nothing has the registry's
// entries, the car's log and its controller's, and none of the records between
// them. The car's operation is good only at its own place among the controller's.
func TestControlRevealTwoLogs(t *testing.T) {
	f := readReplayVectors(t)
	var v *replayVector
	for i := range f.Cases {
		if f.Cases[i].Lines == nil {
			require.Nil(t, v, "only one case is of logs")
			v = &f.Cases[i]
		}
	}
	require.NotNil(t, v)
	require.Equal(t, "control-reveal-two-logs", v.Name)
	require.Len(t, v.Entries, 2)
	require.Len(t, v.Car, 2)
	require.Len(t, v.Controller, 3)
	s := f.stream(t, v)

	// The registry had a record at seq 5, of neither DID.
	var seqs []int64
	for _, l := range s.lines {
		seqs = append(seqs, l.Seq())
	}
	assert.Equal(t, []int64{1, 2, 3, 4, 6, 7, 8}, seqs)
	controller, car := s.lines[2].Op, s.lines[3].Op
	changed, reveal, later := s.lines[4].Op, s.lines[5].Op, s.lines[6].Op
	for i, d := range map[int]string{2: controller.DID, 3: car.DID, 4: controller.DID, 5: car.DID, 6: controller.DID} {
		assert.Equal(t, d, s.lines[i].Op.DID)
	}
	assert.Equal(t, atSunset, reveal.CreatedAt)
	require.NotNil(t, reveal.Operation.ControlReveal)
	assert.Equal(t, controller.DID, reveal.Operation.ControlReveal.Controller)
	assert.Equal(t, changed.CID, reveal.Operation.ControlReveal.ControllerHead)
	assert.Equal(t, []string{s.key("PQ-A")}, changed.Operation.RotationKeys)
	assert.Equal(t, []string{s.key("PQ-D")}, later.Operation.RotationKeys, "who signed for the car has no say any more")

	// The logs come one by one, in any order.
	decode := func(texts []string) (out []did.OpLine) {
		lines, err := did.DecodeOpLines([]byte("[" + strings.Join(texts, ",") + "]"))
		require.NoError(t, err)
		return lines
	}
	entries, err := did.DecodeEntryLines([]byte("[" + strings.Join(v.Entries, ",") + "]"))
	require.NoError(t, err)
	opts := store.Options{Network: f.Network, RootPins: s.pins}
	verify := func(logs ...[]did.OpLine) (*store.MemoryStore, error) {
		return replay.VerifiedCopy(context.Background(), opts, 0, func() time.Time { return s.clock }, entries, logs...)
	}
	for _, logs := range [][][]did.OpLine{{decode(v.Car), decode(v.Controller)}, {decode(v.Controller), decode(v.Car)}} {
		st, err := verify(logs...)
		require.NoError(t, err)
		requireExport(t, st, s.texts())
	}
	_, err = verify(decode(v.Car))
	assert.Error(t, err, "without the controller's log")

	// After the controller's next operation the head it names is an old one, and
	// before the last one it isn't there yet.
	late := f.stream(t, v)
	late.lines[5], late.lines[6] = late.lines[6], late.lines[5]
	late.lines[5].Op.Seq, late.lines[5].Op.CreatedAt = 7, atBoundary
	late.lines[6].Op.Seq = 8
	late.sealLine(late.lines[5], "PQ-R")
	late.sealLine(late.lines[6], "PQ-R")
	early := f.stream(t, v)
	early.lines = append(early.lines[:4], early.lines[5])
	for _, moved := range []*stream{late, early} {
		_, err := moved.replayed()
		assert.ErrorIs(t, err, did.ErrStaleControllerHead)
	}
}

// The keys are those of pq-ops.json, whose own test holds them to spec §8.1.
func TestReplayVectorKeysAreThoseOfTheOperations(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/pq-ops.json")
	require.NoError(t, err)
	var ops replayVectors
	require.NoError(t, json.Unmarshal(raw, &struct {
		Keys any `json:"keys"`
	}{&ops.Keys}))
	require.NotEmpty(t, ops.Keys)
	assert.Equal(t, ops.Keys, readReplayVectors(t).Keys)
}

// The committed file is what the generator writes (make vectors).
func TestReplayVectorsUpToDate(t *testing.T) {
	want, err := os.ReadFile(replayVectorsPath)
	require.NoError(t, err)
	f, err := did.GenerateReplayVectors()
	require.NoError(t, err)
	got, err := json.MarshalIndent(f, "", "  ")
	require.NoError(t, err)
	assert.True(t, bytes.Equal(want, append(got, '\n')), "pq-replay.json is out of date: run make vectors and look at the diff")
}
