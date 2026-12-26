package handlers_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/replay"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/app"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/multiformats/go-multibase"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pqVectorsPath = "../../testdata/vectors/pq-ops.json"

// The times of the vectors (spec §8.1).
const (
	pqFixtureTime = "2027-01-01T00:00:00.000000Z"
	pqPre         = "2027-03-01T12:00:00.000000Z"
	pqBoundary    = "2029-06-30T23:59:59.999999Z"
	pqPost        = "2029-07-01T00:00:00.000000Z"
	pqSunset      = "2029-07-01T00:00:00Z"
)

// pqVectors is testdata/vectors/pq-ops.json as another implementation reads it:
// from the text alone, with none of the generator's types.
type pqVectors struct {
	Version    int               `json:"version"`
	Network    string            `json:"network"`
	RootKeys   []string          `json:"rootKeys"`
	ReceiptKey string            `json:"receiptKey"`
	Entries    []json.RawMessage `json:"entries"`
	Keys       map[string]struct {
		Alg     string `json:"alg"`
		Private string `json:"private"`
		DIDKey  string `json:"didKey"`
	} `json:"keys"`
	Cases []pqVector `json:"cases"`

	signers map[string]didkey.Signer
}

type pqVector struct {
	Name    string            `json:"name"`
	Network string            `json:"network"`
	Entries []json.RawMessage `json:"entries"`
	Log     []pqRecord        `json:"log"`
	Expect  struct {
		Accept bool   `json:"accept"`
		State  string `json:"state"`
		Error  string `json:"error"`
	} `json:"expect"`
}

func (c *pqVector) last() *pqRecord { return &c.Log[len(c.Log)-1] }

// pqRecord is an operation of a log. Op is an operation, or {"raw": text} for
// one that no encoder of operations writes.
type pqRecord struct {
	Op         json.RawMessage `json:"op"`
	Seq        int64           `json:"seq"`
	CreatedAt  string          `json:"createdAt"`
	PQSunset   *string         `json:"pqSunset"`
	Receipt    string          `json:"receipt"`
	Signer     string          `json:"signer"`
	PayloadHex string          `json:"payloadHex"`
	FramedHex  string          `json:"framedHex"`
	CBORHex    string          `json:"cborHex"`
	CID        string          `json:"cid"`
	DID        string          `json:"did"`
}

// text is the operation as a client submits it. raw says that it is one no
// encoder writes.
func (r *pqRecord) text(t *testing.T) (text []byte, raw bool) {
	t.Helper()
	var keys map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(r.Op, &keys))
	quoted, raw := keys["raw"]
	if !raw {
		return r.Op, false
	}
	require.Len(t, keys, 1)
	var s string
	require.NoError(t, json.Unmarshal(quoted, &s))
	return []byte(s), true
}

func (r *pqRecord) operation(t *testing.T) *did.Operation {
	t.Helper()
	text, _ := r.text(t)
	op, err := did.DecodeOperation(text)
	require.NoError(t, err)
	return op
}

// line is the record as the registry exports it.
func (r *pqRecord) line(t *testing.T) string {
	t.Helper()
	text, _ := r.text(t)
	line, err := json.Marshal(struct {
		Seq       int64           `json:"seq"`
		DID       string          `json:"did"`
		CID       string          `json:"cid"`
		Operation json.RawMessage `json:"operation"`
		CreatedAt string          `json:"createdAt"`
		PQSunset  *string         `json:"pqSunset"`
		Receipt   string          `json:"receipt"`
	}{r.Seq, r.DID, r.CID, text, r.CreatedAt, r.PQSunset, r.Receipt})
	require.NoError(t, err)
	return string(line)
}

func readPQVectors(t *testing.T) *pqVectors {
	t.Helper()
	raw, err := os.ReadFile(pqVectorsPath)
	require.NoError(t, err)
	f := &pqVectors{signers: map[string]didkey.Signer{}}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(f))
	for name, k := range f.Keys {
		f.signers[name] = optest.VectorSigner(t, k.Alg, k.Private)
		require.Equal(t, k.DIDKey, f.signers[name].DIDKey(), name)
	}
	return f
}

// pqErrors are the errors an operation can be refused with, by their names in
// the file (spec §7).
var pqErrors = map[string]error{
	"ErrUnknownField": did.ErrUnknownField, "ErrUnknownAlg": did.ErrUnknownAlg, "ErrNonCanonical": did.ErrNonCanonical,
	"ErrBadSignature": did.ErrBadSignature, "ErrNetwork": did.ErrNetwork, "ErrBadID": did.ErrBadID,
	"ErrTombstoneState": did.ErrTombstoneState, "ErrInvalidKey": did.ErrInvalidKey, "ErrMixedRotationKeys": did.ErrMixedRotationKeys,
	"ErrCommitOnLockedDID": did.ErrCommitOnLockedDID, "ErrPQCommitOnControlled": did.ErrPQCommitOnControlled,
	"ErrBadPQCommit": did.ErrBadPQCommit, "ErrBadPQReveal": did.ErrBadPQReveal, "ErrRevealOnGenesis": did.ErrRevealOnGenesis,
	"ErrNothingToReveal": did.ErrNothingToReveal, "ErrRevealMismatch": did.ErrRevealMismatch,
	"ErrStaleControllerHead": did.ErrStaleControllerHead, "ErrControllerNotLocked": did.ErrControllerNotLocked,
	"ErrClassicalOnLocked": did.ErrClassicalOnLocked, "ErrNoKeyForAlg": did.ErrNoKeyForAlg,
	"ErrRevealBeforeSunset": did.ErrRevealBeforeSunset, "ErrClassicalAfterSunset": did.ErrClassicalAfterSunset,
	"ErrNoPQPath": did.ErrNoPQPath, "ErrTransferKeepsKeys": did.ErrTransferKeepsKeys, "ErrTooManyPQKeys": did.ErrTooManyPQKeys,
	"ErrOperationTooLarge": did.ErrOperationTooLarge, "ErrReceipt": did.ErrReceipt,
}

// namesOf are the names of the errors in err's chain, sorted.
func namesOf(err error) []string {
	names := []string{}
	for name, sentinel := range pqErrors {
		if errors.Is(err, sentinel) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// pqStore is an empty store whose clock the test sets.
type pqStore struct {
	*store.MemoryStore
	network string
	clock   time.Time
	entries []did.EntryLine
}

// open returns a store for c without a record in it. A registry's has a receipt
// key and a mirror's has none.
func (f *pqVectors) open(t *testing.T, c *pqVector, registry bool) *pqStore {
	t.Helper()
	s := &pqStore{network: f.Network}
	raw := f.Entries
	if c.Network != "" {
		s.network, raw = c.Network, c.Entries
	}
	for _, text := range raw {
		line, err := did.DecodeLine(text)
		require.NoError(t, err)
		require.NotNil(t, line.Entry)
		s.entries = append(s.entries, *line.Entry)
	}
	opts := store.Options{Network: s.network, Now: func() time.Time { return s.clock }}
	for _, key := range f.RootKeys {
		opts.RootPins = append(opts.RootPins, did.RootPin{Key: key, FromN: 1})
	}
	if registry {
		opts.ReceiptKey = f.signers["PQ-R"]
		for _, e := range s.entries {
			opts.Required = append(opts.Required, did.SignedEntry{Entry: e.Entry, Sigs: e.Sigs})
		}
	}
	var err error
	s.MemoryStore, err = store.NewMemoryStore(opts)
	require.NoError(t, err)
	return s
}

func (s *pqStore) setClock(t *testing.T, createdAt string) {
	t.Helper()
	at, err := did.ParseCreatedAt(createdAt)
	require.NoError(t, err)
	s.clock = at
}

// submit posts an operation at the store's time, with every check POST /:did
// makes.
func (s *pqStore) submit(d string, text []byte) (*store.OperationRecord, error) {
	ctx := context.Background()
	op, err := did.DecodeOperation(text)
	if err != nil {
		return nil, err
	}
	at, err := s.Now(ctx)
	if err != nil {
		return nil, err
	}
	registry, err := s.Registry(ctx)
	if err != nil {
		return nil, err
	}
	acc, err := handlers.NewValidator(s, s.network, 0).CheckSubmission(ctx, d, op, at, registry.Sunset())
	if err != nil {
		return nil, err
	}
	return s.AppendAfter(ctx, acc.Request(d, op))
}

// submitted is c's log at the registry: a store with every record but the last,
// each stamped and receipted just as the file has it.
func (f *pqVectors) submitted(t *testing.T, c *pqVector) *pqStore {
	t.Helper()
	s := f.open(t, c, true)
	for i, e := range s.entries {
		s.setClock(t, e.CreatedAt)
		rec, err := s.ApplyEntry(context.Background(), did.SignedEntry{Entry: e.Entry, Sigs: e.Sigs}, false)
		require.NoError(t, err)
		require.Equal(t, e, rec.Line(), "entry %d", i+1)
	}
	for i := range c.Log[:len(c.Log)-1] {
		r := &c.Log[i]
		s.setClock(t, r.CreatedAt)
		text, _ := r.text(t)
		rec, err := s.submit(r.DID, text)
		require.NoError(t, err, "record %d", i)
		requireLine(t, r, rec)
	}
	return s
}

// requireLine checks that the registry serves rec byte for byte as the file has
// it, its receipt included.
func requireLine(t *testing.T, want *pqRecord, rec *store.OperationRecord) {
	t.Helper()
	got, err := json.Marshal(rec.Line())
	require.NoError(t, err)
	require.Equal(t, want.line(t), string(got))
}

// submission gives c's log to a registry, and returns its answer to the last
// operation.
func (f *pqVectors) submission(t *testing.T, c *pqVector) (*pqStore, error) {
	t.Helper()
	s, r := f.submitted(t, c), c.last()
	s.setClock(t, r.CreatedAt)
	text, _ := r.text(t)
	rec, err := s.submit(r.DID, text)
	if err == nil {
		requireLine(t, r, rec)
	}
	return s, err
}

// replayed gives c's log to a mirror, as the lines of an export, and returns
// what the mirror makes of the last one.
func (f *pqVectors) replayed(t *testing.T, c *pqVector) (*pqStore, error) {
	t.Helper()
	s := f.open(t, c, false)
	a := replay.New(s, s.network, 0, func() time.Time { return s.clock })
	after := int64(0)
	for _, e := range s.entries {
		s.setClock(t, e.CreatedAt)
		require.NoError(t, a.Apply(context.Background(), after, did.Line{Entry: &e}))
		after = e.Seq
	}
	for i := range c.Log {
		r := &c.Log[i]
		s.setClock(t, r.CreatedAt)
		line, err := did.DecodeLine([]byte(r.line(t)))
		if err == nil {
			err = a.Apply(context.Background(), after, line)
			var refusal *replay.Refusal
			require.True(t, err == nil || errors.As(err, &refusal), "a mirror halts for good: %v", err)
		}
		if i == len(c.Log)-1 {
			return s, err
		}
		require.NoError(t, err, "record %d", i)
		after = r.Seq
	}
	return s, nil
}

// Every log, given to a registry and to a mirror, comes to the outcome the file
// states: the same error from both, or the same state, and then under the very
// receipt the registry gives.
func TestPQVectors(t *testing.T) {
	f := readPQVectors(t)
	assert.Equal(t, 1, f.Version)
	assert.Equal(t, did.NetworkProd, f.Network)
	assert.Equal(t, f.Keys["PQ-R"].DIDKey, f.ReceiptKey)
	assert.Equal(t, []string{f.Keys["ROOT"].DIDKey, f.Keys["ROOT2"].DIDKey}, f.RootKeys)
	count, names := map[string]int{}, map[string]bool{}
	for _, c := range f.Cases {
		assert.False(t, names[c.Name], "%s is there twice", c.Name)
		names[c.Name] = true
		switch {
		case strings.HasPrefix(c.Name, "m/"):
			count["matrix"]++
		case strings.HasPrefix(c.Name, "x/move-car/"):
			count["move"]++
		case c.Expect.Accept:
			count["accepted"]++
		default:
			count["refused"]++
		}
	}
	assert.Equal(t, map[string]int{"matrix": 132, "accepted": 14, "refused": 44, "move": 12}, count)

	for i := range f.Cases {
		c := &f.Cases[i]
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			f.checkRecords(t, c)
			for how, run := range map[string]func(*testing.T, *pqVector) (*pqStore, error){
				"submission": f.submission, "replay": f.replayed,
			} {
				s, err := run(t, c)
				f.checkOutcome(t, how, c, s, err)
			}
		})
	}
}

// The keys and the entries are those of spec §8.1: scalars of one repeated byte,
// and seeds that count up from the byte given here.
func TestPQVectorKeysAndEntriesAreTheSpecs(t *testing.T) {
	f := readPQVectors(t)
	want := map[string][2]string{}
	for name, b := range map[string]string{"wallet": "11", "phone": "22", "custody": "66", "buyer": "77", "rotated": "88"} {
		want[name] = [2]string{"ES256K", strings.Repeat(b, 32)}
	}
	want["phone"] = [2]string{"ES256", want["phone"][1]}
	for name, first := range map[string]byte{"PQ-A": 0x00, "PQ-B": 0x20, "PQ-C": 0x00, "PQ-D": 0x40, "PQ-R": 0x60, "PQ-R2": 0xe0,
		"ROOT": 0x60, "ROOT2": 0xa0} {
		seed, err := base64.RawURLEncoding.DecodeString(pqTestSalt(first))
		require.NoError(t, err)
		alg := "ML-DSA-65"
		if name == "PQ-C" || strings.HasPrefix(name, "ROOT") {
			alg = "ML-DSA-87"
		}
		want[name] = [2]string{alg, hex.EncodeToString(seed)}
	}
	got := map[string][2]string{}
	for name, k := range f.Keys {
		got[name] = [2]string{k.Alg, k.Private}
	}
	assert.Equal(t, want, got)

	for i := range f.Cases {
		c := &f.Cases[i]
		if i != 0 && c.Network == "" {
			continue
		}
		s := f.open(t, c, false)
		require.Len(t, s.entries, 2)
		for n, e := range s.entries {
			assert.Equal(t, int64(n+1), e.Seq)
			assert.Equal(t, s.network, e.Entry.Network)
			require.Len(t, e.Sigs, 1)
			assert.Equal(t, f.Keys["ROOT"].DIDKey, e.Sigs[0].Root)
		}
		assert.Equal(t, pqFixtureTime, s.entries[0].CreatedAt)
		assert.Equal(t, "2027-01-01T00:00:00.000001Z", s.entries[1].CreatedAt)
		assert.Equal(t, did.KindReceiptKey, s.entries[0].Entry.Kind)
		assert.Equal(t, f.ReceiptKey, *s.entries[0].Entry.Key)
		assert.Equal(t, did.KindSunset, s.entries[1].Entry.Kind)
		assert.Equal(t, pqSunset, *s.entries[1].Entry.Value)
	}
}

func (f *pqVectors) checkOutcome(t *testing.T, how string, c *pqVector, s *pqStore, err error) {
	t.Helper()
	ctx, last := context.Background(), c.last()
	end, seqErr := s.HeadSeq(ctx)
	require.NoError(t, seqErr)
	if c.Expect.Accept {
		require.NoError(t, err, how)
		assert.Empty(t, c.Expect.Error)
		assert.Equal(t, last.Seq, end, how)
		head, err := s.GetLatest(ctx, last.DID)
		require.NoError(t, err)
		assert.Equal(t, last.CID, head.CID, how)
		assert.Equal(t, did.State(c.Expect.State), did.StateOf(&head.Operation), how)
		return
	}
	require.Error(t, err, how)
	require.Contains(t, pqErrors, c.Expect.Error)
	assert.Empty(t, c.Expect.State)
	want := []string{c.Expect.Error}
	if how == "replay" && slices.Contains([]string{"sig-padding-bits", "sig-crlf"}, c.Name) {
		// A receipt covers the bytes of the sig, which this one has two spellings
		// of. So the mirror refuses it one step earlier, for the same reason.
		want = append(want, "ErrReceipt")
	}
	assert.Equal(t, want, namesOf(err), "%s: %v", how, err)
	assert.Equal(t, last.Seq-1, end, "%s: nothing is stored", how)
}

// checkRecords checks what each record says of itself, by the text of spec §3.2
// and §3.6: the encodings, and the DID and the CID they hash to.
func (f *pqVectors) checkRecords(t *testing.T, c *pqVector) {
	t.Helper()
	fixtures, err := did.ParseCreatedAt(pqFixtureTime)
	require.NoError(t, err)
	for i := range c.Log {
		r := &c.Log[i]
		require.Contains(t, f.Keys, r.Signer)
		require.NotNil(t, r.PQSunset)
		assert.Equal(t, pqSunset, *r.PQSunset)
		// Two entries come first.
		assert.Equal(t, int64(i+3), r.Seq)
		if i < len(c.Log)-1 {
			assert.Equal(t, did.FormatCreatedAt(fixtures.Add(time.Duration(r.Seq-1)*time.Microsecond)), r.CreatedAt)
			assert.Empty(t, r.PayloadHex+r.FramedHex+r.CBORHex, "only the last record has these")
		}
	}
	r := c.last()
	assert.Contains(t, []string{pqPre, pqBoundary, pqPost}, r.CreatedAt)

	payload, err := hex.DecodeString(r.PayloadHex)
	require.NoError(t, err)
	framed := ""
	if !strings.HasPrefix(f.Keys[r.Signer].Alg, "ML-DSA") {
		framed = "000e" + hex.EncodeToString([]byte("did:dimo/op/v1")) + r.PayloadHex
	}
	assert.Equal(t, framed, r.FramedHex)
	cbor, err := hex.DecodeString(r.CBORHex)
	require.NoError(t, err)
	hash := sha256.Sum256(cbor)
	cid, err := multibase.Encode(multibase.Base58BTC, append([]byte{0x12, 0x20}, hash[:]...))
	require.NoError(t, err)
	assert.Equal(t, cid[1:], r.CID)

	// An operation that does not decode is what its text says to a lenient
	// decoder, and that is what was signed.
	op := &did.Operation{}
	text, raw := r.text(t)
	if raw {
		require.NoError(t, json.Unmarshal(text, op))
	} else {
		op = r.operation(t)
	}
	m, err := json.Marshal(op.ToUnsigned())
	require.NoError(t, err)
	assert.Equal(t, string(m), string(payload))
	if op.Prev == nil {
		id := strings.ToLower(base32.StdEncoding.EncodeToString(hash[:]))[:24]
		assert.Equal(t, "did:dimo:"+id, r.DID)
	}
	if op.EffectiveAt != nil {
		assert.Equal(t, r.CreatedAt[:len("2006-01-02T15:04:05")]+"Z", *op.EffectiveAt)
	}
	if !slices.Contains(pqBadSignatures, c.Name) {
		_, err := did.VerifyOperationSignature(op, []string{f.Keys[r.Signer].DIDKey})
		assert.NoError(t, err, "the named signer signed it")
	}
}

// pqBadSignatures are the cases with something wrong about the alg or the sig
// itself: R14 to R22 of spec §8.4. The operation of every other case is well
// signed, by the signer it names, and refused for something else.
var pqBadSignatures = []string{"alg-unknown", "alg-missing", "ecdsa-unframed", "mldsa-signin-context", "mldsa-empty-context",
	"sig-length-wrong", "ecdsa-high-s", "sig-padding-bits", "sig-crlf"}

// Preview says of an operation that nobody has signed yet just what a submission
// comes to once that key has, whoever's key it is: for the last operation of every
// case, and for its signer as well as for a classical and a post-quantum key that
// often may not sign.
func TestPreviewIsTheSubmissionsAnswer(t *testing.T) {
	f := readPQVectors(t)
	ctx := context.Background()
	for i := range f.Cases {
		c := &f.Cases[i]
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			s, r := f.submitted(t, c), c.last()
			s.setClock(t, r.CreatedAt)
			text, raw := r.text(t)
			if raw {
				return // Nobody could hand it to Preview.
			}
			op, err := did.DecodeOperation(text)
			require.NoError(t, err)
			registry, err := s.Registry(ctx)
			require.NoError(t, err)
			v := handlers.NewValidator(s, s.network, 0)
			for _, name := range []string{r.Signer, "wallet", "PQ-B"} {
				signer := f.signers[name]
				signed, err := operation.Sign(ctx, signer, op.ToUnsigned())
				require.NoError(t, err)
				d := r.DID
				if op.Prev == nil {
					d, err = did.DeriveFromGenesis(signed) // It hashes the alg.
					require.NoError(t, err)
				}
				_, submitted := v.CheckSubmission(ctx, d, signed, s.clock, registry.Sunset())
				unsigned := op.ToUnsigned()
				unsigned.AlsoKnownAs = signed.AlsoKnownAs // Sign writes null as [].
				previewed := v.Preview(ctx, d, unsigned, signer.DIDKey(), s.clock, registry.Sunset())
				assert.Equal(t, submitted == nil, previewed == nil, "%s: %v, and in the preview %v", name, submitted, previewed)
				assert.Equal(t, namesOf(submitted), namesOf(previewed), "%s: %v, and in the preview %v", name, submitted, previewed)
			}
		})
	}
}

// The committed file is what the generator writes (make vectors).
func TestPQVectorsUpToDate(t *testing.T) {
	want, err := os.ReadFile(pqVectorsPath)
	require.NoError(t, err)
	f, err := did.GeneratePQVectors()
	require.NoError(t, err)
	got, err := json.MarshalIndent(f, "", "  ")
	require.NoError(t, err)
	assert.True(t, bytes.Equal(want, append(got, '\n')), "pq-ops.json is out of date: run make vectors and look at the diff")
}

// specMatrix is the decision matrix of spec §4.6, as its text has it, and the
// two rows that the same section gives dimo_move: those of revokeSince (car),
// cell for cell. It is typed from the spec and shares nothing with the
// generator, whose own table must come to the same.
const specMatrix = `
| create, uncontrolled | C | pre ok → C / post ClassicalAfterSunset | NoKeyForAlg | RevealOnGenesis |
| create, uncontrolled | K | ok → K | NoKeyForAlg | RevealOnGenesis |
| create, uncontrolled | L | NoKeyForAlg | ok → L | RevealOnGenesis |
| create, car | K | ok → K | NoKeyForAlg | RevealOnGenesis |
| create, car | L | NoKeyForAlg | ok → L | RevealOnGenesis |
| update, uncontrolled | C | pre ok → C, K, L / post ClassicalAfterSunset | NoKeyForAlg | NothingToReveal |
| update, uncontrolled | K | pre ok → C, K, L / post ClassicalAfterSunset | NoKeyForAlg | pre RevealBeforeSunset / post ok → K, L |
| update, uncontrolled | L | ClassicalOnLocked | pre ok → C, K, L / post ok → K, L | NothingToReveal |
| update, car | K | pre ok → K, L / post ClassicalAfterSunset | NoKeyForAlg | pre RevealBeforeSunset / post ok → K, L |
| update, car | L | ClassicalOnLocked | ok → K, L | pre RevealBeforeSunset / post ok → K, L |
| transfer (car) | K | pre ok → K, L / post ClassicalAfterSunset | NoKeyForAlg | pre RevealBeforeSunset / post ok → K, L |
| transfer (car) | L | ClassicalOnLocked | ok → K, L | pre RevealBeforeSunset / post ok → K, L |
| revokeSince (car) ¹ | K | pre ok → K, L / post ClassicalAfterSunset | NoKeyForAlg | pre RevealBeforeSunset / post ok → K, L |
| revokeSince (car) ¹ | L | ClassicalOnLocked | ok → K, L | pre RevealBeforeSunset / post ok → K, L |
| tombstone, uncontrolled | C | pre ok → T / post ClassicalAfterSunset | NoKeyForAlg | NothingToReveal |
| tombstone, uncontrolled | K | pre ok → T / post ClassicalAfterSunset | NoKeyForAlg | pre RevealBeforeSunset / post ok → T |
| tombstone, uncontrolled | L | ClassicalOnLocked | ok → T | NothingToReveal |
| car tombstone ² | K | pre ok → T / post ClassicalAfterSunset | NoKeyForAlg | pre RevealBeforeSunset / post ok → T |
| car tombstone ² | L | ClassicalOnLocked | ok → T | pre RevealBeforeSunset / post ok → T |
| app profile ³ | C | pre ok → C, K, L / post ClassicalAfterSunset | NoKeyForAlg | NothingToReveal |
| app profile ³ | K | pre ok → C, K, L / post ClassicalAfterSunset | NoKeyForAlg | pre RevealBeforeSunset / post ok → K, L |
| app profile ³ | L | ClassicalOnLocked | pre ok → C, K, L / post ok → K, L | NothingToReveal |
| move (car) | K | pre ok → K, L / post ClassicalAfterSunset | NoKeyForAlg | pre RevealBeforeSunset / post ok → K, L |
| move (car) | L | ClassicalOnLocked | ok → K, L | pre RevealBeforeSunset / post ok → K, L |
`

// The expected outcome of every matrix vector is its cell of the spec, and the
// vector is what its name says: this row's operation on a DID in this state,
// signed by this class, in this period. The vectors stand in the order of the
// matrix.
func TestMatrixTableIsTheSpecs(t *testing.T) {
	f := readPQVectors(t)
	slug := strings.NewReplacer(",", "", "(", "", ")", "", " ¹", "", " ²", "", " ³", "", " ", "-")
	var names []string
	byName := map[string]*pqVector{}
	for i := range f.Cases {
		byName[f.Cases[i].Name] = &f.Cases[i]
		if name := f.Cases[i].Name; strings.HasPrefix(name, "m/") || strings.HasPrefix(name, "x/") {
			names = append(names, name)
		}
	}
	var want []string
	for line := range strings.Lines(strings.TrimSpace(specMatrix)) {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		require.Len(t, cells, 5, line)
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		row, head := slug.Replace(cells[0]), cells[1]
		prefix := "m/"
		if row == "move-car" {
			prefix = "x/"
		}
		for i, signer := range []string{"c", "p", "r"} {
			periods := strings.Split(cells[2+i], " / ")
			if len(periods) == 1 {
				periods = []string{"pre " + periods[0], "post " + periods[0]}
			}
			require.Len(t, periods, 2, line)
			for _, cell := range periods {
				period, outcome, _ := strings.Cut(cell, " ")
				name := prefix + row + "/" + head + "/" + signer + "/" + period
				want = append(want, name)
				c := byName[name]
				if !assert.NotNil(t, c, "no vector %s", name) {
					continue
				}
				if states, ok := strings.CutPrefix(outcome, "ok → "); ok {
					assert.True(t, c.Expect.Accept, name)
					assert.Contains(t, strings.Split(states, ", "), c.Expect.State, name)
				} else {
					assert.False(t, c.Expect.Accept, name)
					assert.Equal(t, "Err"+outcome, c.Expect.Error, name)
				}
				f.checkTriple(t, c, row, head, signer, period)
			}
		}
	}
	assert.Len(t, want, 144)
	assert.Equal(t, want, names)
}

// checkTriple checks that c is the triple its name gives.
func (f *pqVectors) checkTriple(t *testing.T, c *pqVector, row, state, signer, period string) {
	t.Helper()
	r := c.last()
	op := r.operation(t)
	assert.Equal(t, map[string]string{"pre": pqPre, "post": pqPost}[period], r.CreatedAt, c.Name)

	// The state and the rotation keys that the operation is judged by: its own on
	// a genesis.
	head := op
	create := strings.HasPrefix(row, "create")
	if create {
		assert.True(t, op.IsGenesis(), c.Name)
	} else {
		head = nil
		for i := range c.Log[:len(c.Log)-1] {
			if c.Log[i].DID == r.DID {
				head = c.Log[i].operation(t)
			}
		}
		require.NotNil(t, head, c.Name)
		require.NotNil(t, op.Prev, c.Name)
	}
	car := strings.Contains(row, "car")
	assert.Equal(t, did.State(state), did.StateOf(head), c.Name)
	assert.Equal(t, car, head.IsControlled(), c.Name)

	typ, services := did.OpTypeCreate, map[string]did.Service{}
	switch row {
	case "transfer-car":
		typ = did.OpTypeTransfer
	case "revokeSince-car":
		typ = did.OpTypeRevokeSince
	case "move-car":
		typ = did.OpTypeMove
	case "tombstone-uncontrolled":
		typ = did.OpTypeTombstone
	case "car-tombstone":
		typ = did.OpTypeTombstone
		services = map[string]did.Service{control.DeleteServiceID: {Type: control.DeleteServiceType, Endpoint: control.DeleteModeHard}}
	case "app-profile":
		services = op.Services
		assert.Contains(t, services, app.ServiceID, c.Name)
	}
	assert.Equal(t, typ, op.Type, c.Name)
	assert.Equal(t, services, op.Services, c.Name)

	alg := op.Alg
	assert.Equal(t, f.Keys[r.Signer].Alg, alg, c.Name)
	assert.Equal(t, signer != "c", strings.HasPrefix(alg, "ML-DSA-"), c.Name)
	assert.Equal(t, signer == "r" && !car, op.PQReveal != nil, c.Name)
	assert.Equal(t, signer == "r" && car, op.ControlReveal != nil, c.Name)

	// The rest is spec §8.2: the fixtures, who signs, and what each operation
	// changes. A class signs with the DID's own key where the DID has one of that
	// class, and with a stranger to it where not.
	x := &pqRepair{t: t, f: f, log: c.Log}
	kind := "person " + state
	if car {
		kind = "car " + state
	}
	fixture := map[string]struct{ rotation, c, p, r string }{
		"person C": {"wallet", "wallet", "PQ-A", "PQ-A"},
		"person K": {"wallet", "wallet", "PQ-A", "PQ-A"},
		"person L": {"PQ-A", "phone", "PQ-A", "PQ-A"},
		"car K":    {"custody", "custody", "PQ-A", "PQ-B"},
		"car L":    {"PQ-C", "custody", "PQ-C", "PQ-B"},
	}[kind]
	assert.Equal(t, map[string]string{"c": fixture.c, "p": fixture.p, "r": fixture.r}[signer], r.Signer, c.Name)
	assert.Equal(t, []string{x.key(fixture.rotation)}, head.RotationKeys, c.Name)
	switch {
	case kind == "person K":
		assert.Equal(t, []string{x.commit("PQ-A", pqS1)}, head.PQCommits, c.Name)
	case kind == "person L":
		assert.ElementsMatch(t, []string{x.key("PQ-A"), x.key("phone")}, slices.Collect(maps.Values(head.VerificationMethods)), c.Name)
	case car:
		assert.Equal(t, []string{x.key("PQ-B")}, c.Log[0].operation(t).RotationKeys, c.Name)
		x.checkOpens(head, 0, 0, pqS2)
	}
	if signer == "r" && car {
		assert.Equal(t, x.controller(), op.ControlReveal, c.Name)
	} else if signer == "r" {
		assert.Equal(t, &did.PQReveal{Key: x.key("PQ-A"), Salt: pqS1}, op.PQReveal, c.Name)
	}
	if create || typ == did.OpTypeTombstone {
		return
	}
	next := fixture.rotation
	switch row {
	case "transfer-car":
		next = "buyer"
		x.checkOpens(op, 1, 1, pqS3)
	case "revokeSince-car":
		next = "rotated"
		x.checkOpens(op, 0, 1, pqS3)
	case "move-car":
		next = "rotated"
		x.checkOpens(op, 1, 0, pqS3)
	}
	if typ == did.OpTypeTransfer || typ == did.OpTypeMove {
		assert.Equal(t, []string{x.key("PQ-D")}, c.Log[1].operation(t).RotationKeys, c.Name)
	}
	if signer == "r" {
		next = map[bool]string{false: "PQ-A", true: "PQ-D"}[car]
		assert.Equal(t, did.StateLocked, did.StateOf(op), c.Name)
	}
	assert.Equal(t, []string{x.key(next)}, op.RotationKeys, c.Name)
}

// openTo is a car's commitment to the DID of record i of the log, in era 0.
func (r *pqRepair) openTo(i int) string {
	r.t.Helper()
	c, err := control.Commit(control.Opening{Controller: r.log[i].DID, Era: 0, Salt: pqS2})
	require.NoError(r.t, err)
	return c
}

// checkOpens checks that op's commitment opens to the DID of record i of the
// log, in an era.
func (r *pqRepair) checkOpens(op *did.Operation, i int, era uint64, salt string) {
	r.t.Helper()
	assert.NoError(r.t, control.Verify(*op.ControlCommitment, control.Opening{Controller: r.log[i].DID, Era: era, Salt: salt}))
}

// pqRepair is the last operation of a refused case, for its one defect to be
// undone: the operation, who signs it, and the records before it. Its helpers
// make the values of spec §8.1 for the other tests too.
type pqRepair struct {
	*did.Operation
	t      *testing.T
	f      *pqVectors
	log    []pqRecord
	signer string
	text   string // the operation's JSON, as it is submitted
}

func (r *pqRepair) key(name string) string { return r.f.Keys[name].DIDKey }

// pqTestSalt is the salt of 32 bytes that count up from first (spec §8.1).
func pqTestSalt(first byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = first + byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

var pqS1, pqS2, pqS3 = pqTestSalt(0x80), pqTestSalt(0xa0), pqTestSalt(0xc0)

func (r *pqRepair) commit(key, salt string) string {
	r.t.Helper()
	c, err := pqcommit.Commit(r.key(key), salt)
	require.NoError(r.t, err)
	return c
}

// controller names the first record, CTRL's genesis, in the reveal that a car of
// the vectors opens to it.
func (r *pqRepair) controller() *did.ControlReveal {
	return &did.ControlReveal{Controller: r.log[0].DID, ControllerHead: r.log[0].CID, Era: 0, Salt: pqS2}
}

// dropControllerChange takes away what the controller did after the car was
// made, so that its genesis is its head.
func (r *pqRepair) dropControllerChange() {
	r.t.Helper()
	require.Len(r.t, r.log, 3)
	require.Equal(r.t, r.log[0].DID, r.log[2].DID)
	r.log = r.log[:2]
	r.ControlReveal = r.controller()
}

// head is the operation that this one follows.
func (r *pqRepair) head() *did.Operation {
	r.t.Helper()
	require.NotNil(r.t, r.Prev)
	i := slices.IndexFunc(r.log, func(rec pqRecord) bool { return rec.CID == *r.Prev })
	require.GreaterOrEqual(r.t, i, 0)
	return r.log[i].operation(r.t)
}

// reveals reports whether the pqReveal is of a key and a salt.
func (r *pqRepair) reveals(key, salt string) bool {
	return r.PQReveal != nil && *r.PQReveal == did.PQReveal{Key: r.key(key), Salt: salt}
}

// names reports whether the controlReveal opens the car's commitment, but for the
// era, and names the operation of record i as CTRL's head.
func (r *pqRepair) names(i int, era uint64) bool {
	want := *r.controller()
	want.ControllerHead, want.Era = r.log[i].CID, era
	return r.log[i].DID == r.log[0].DID && r.ControlReveal != nil && *r.ControlReveal == want
}

// signedUnder reports whether the signer's key verifies the sig over the
// operation as it stands under a domain, or for "" as a JWS is signed.
func (r *pqRepair) signedUnder(domain string) bool {
	r.t.Helper()
	pub, err := didkey.Decode(r.key(r.signer))
	require.NoError(r.t, err)
	m, err := r.SigningBytes()
	require.NoError(r.t, err)
	if domain == "" {
		return pub.Verify(m, r.Sig) == nil
	}
	return pub.VerifyDomain(domain, m, r.Sig) == nil
}

// trueSig is the signer's signature over the operation as it stands. It is the
// one the case's sig was made from, because these signers sign the same way every
// time.
func (r *pqRepair) trueSig() string {
	r.t.Helper()
	require.Equal(r.t, "wallet", r.signer)
	op, err := operation.Sign(context.Background(), r.f.signers[r.signer], r.ToUnsigned())
	require.NoError(r.t, err)
	return op.Sig
}

// looseBytes are the bytes that Go's own decoder reads in base64url. It ignores
// line breaks and the bits left over in the last character.
func looseBytes(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)
	return raw
}

// commitInput is what the hash of a commitment to a key covers (spec §3.4),
// whatever kind of key it is.
func (r *pqRepair) commitInput(key, salt string) []byte {
	r.t.Helper()
	_, multikey, err := multibase.Decode(strings.TrimPrefix(r.key(key), "did:key:"))
	require.NoError(r.t, err)
	return slices.Concat([]byte("did:dimo/pqcommit/v1"), multikey, looseBytes(r.t, salt))
}

// base58 writes bytes as a commitment has them: a z, then base58btc.
func (r *pqRepair) base58(parts ...[]byte) string {
	r.t.Helper()
	s, err := multibase.Encode(multibase.Base58BTC, slices.Concat(parts...))
	require.NoError(r.t, err)
	return s
}

// commitsTo reports whether pqCommits is just these commitments, in this order.
func (r *pqRepair) commitsTo(commits ...string) bool { return slices.Equal(r.PQCommits, commits) }

// rotatesTo reports whether the rotation keys are just these.
func (r *pqRepair) rotatesTo(names ...string) bool { return r.hasKeys(r.Operation, names...) }

func (r *pqRepair) hasKeys(op *did.Operation, names ...string) bool {
	return slices.EqualFunc(op.RotationKeys, names, func(key, name string) bool { return key == r.key(name) })
}

// signAnew is the repair of a defect in the signature or in the text: the test
// signs and encodes every repaired operation as the format has it.
func signAnew(*pqRepair) {}

// specRefused are the refused cases, in the order of spec §8.4 and with its
// errors. defect says whether the operation has the defect that the spec names:
// most of the errors have other causes too. repair undoes it. The repaired
// operation must be accepted, or fail for the reason in then: so no case is
// refused for a second reason that hides behind its own.
var specRefused = []struct {
	name, want string
	defect     func(*pqRepair) bool
	repair     func(*pqRepair)
	then       string
}{
	{"reveal-wrong-salt", "ErrRevealMismatch",
		func(r *pqRepair) bool { return r.reveals("PQ-A", pqS2) },
		func(r *pqRepair) { r.PQReveal.Salt = pqS1 }, ""},
	{"reveal-wrong-key", "ErrRevealMismatch",
		func(r *pqRepair) bool { return r.reveals("PQ-D", pqS1) && r.signer == "PQ-D" },
		func(r *pqRepair) { r.PQReveal.Key, r.signer = r.key("PQ-A"), "PQ-A" }, ""},
	{"reveal-signed-classical", "ErrNoKeyForAlg",
		func(r *pqRepair) bool {
			return r.reveals("PQ-A", pqS1) && r.Alg == "ES256K" && r.signer == "wallet" && r.hasKeys(r.head(), "wallet")
		},
		func(r *pqRepair) { r.signer = "PQ-A" }, ""},
	{"control-reveal-wrong-era", "ErrRevealMismatch",
		func(r *pqRepair) bool { return r.names(0, 1) },
		func(r *pqRepair) { r.ControlReveal.Era = 0 }, ""},
	// The controller is back at its wallet, which signs, and has a commitment.
	{"control-reveal-controller-committed", "ErrControllerNotLocked",
		func(r *pqRepair) bool {
			ctrl := r.log[2].operation(r.t)
			return r.names(2, 0) && did.StateOf(ctrl) == did.StateCommitted && r.hasKeys(ctrl, "wallet") && r.signer == "wallet"
		},
		func(r *pqRepair) { r.dropControllerChange(); r.signer = "PQ-B" }, ""},
	{"control-reveal-controller-tombstoned", "ErrControllerNotLocked",
		func(r *pqRepair) bool { return r.names(2, 0) && r.log[2].operation(r.t).IsTombstone() },
		(*pqRepair).dropControllerChange, ""},
	{"control-reveal-wrong-signer", "ErrBadSignature",
		func(r *pqRepair) bool { return r.names(0, 0) && r.signer == "PQ-D" },
		func(r *pqRepair) { r.signer = "PQ-B" }, ""},
	{"pq-reveal-on-car", "ErrNothingToReveal",
		func(r *pqRepair) bool {
			return r.reveals("PQ-A", pqS1) && r.ControlReveal == nil && r.head().IsControlled() && r.signer == "PQ-A"
		},
		func(r *pqRepair) { r.PQReveal, r.ControlReveal, r.signer = nil, r.controller(), "PQ-B" }, ""},
	{"control-reveal-on-uncontrolled", "ErrNothingToReveal",
		func(r *pqRepair) bool {
			return r.names(0, 0) && r.PQReveal == nil && !r.head().IsControlled() && r.signer == "PQ-B"
		},
		func(r *pqRepair) {
			r.ControlReveal, r.PQReveal, r.signer = nil, &did.PQReveal{Key: r.key("PQ-A"), Salt: pqS1}, "PQ-A"
		}, ""},
	{"reveal-both", "ErrBadPQReveal",
		func(r *pqRepair) bool { return r.reveals("PQ-A", pqS1) && r.names(0, 0) },
		func(r *pqRepair) { r.ControlReveal = nil }, ""},
	// The head holds a commitment to the classical key too, which the reveal does
	// open.
	{"reveal-key-classical", "ErrBadPQReveal",
		func(r *pqRepair) bool {
			digest := sha256.Sum256(r.commitInput("phone", pqS1))
			return r.reveals("phone", pqS1) && r.signer == "phone" &&
				slices.Contains(r.head().PQCommits, r.base58([]byte{0x12, 0x20}, digest[:]))
		},
		func(r *pqRepair) { r.PQReveal.Key, r.signer = r.key("PQ-A"), "PQ-A" }, ""},
	{"reveal-salt-short", "ErrBadPQReveal",
		func(r *pqRepair) bool {
			return r.reveals("PQ-A", base64.RawURLEncoding.EncodeToString(looseBytes(r.t, pqS1)[:31]))
		},
		func(r *pqRepair) { r.PQReveal.Salt = pqS1 }, ""},
	{"pq-alg-wrong-param", "ErrNoKeyForAlg",
		func(r *pqRepair) bool {
			return r.Alg == "ML-DSA-87" && r.signer == "PQ-C" && r.hasKeys(r.head(), "PQ-A")
		},
		func(r *pqRepair) { r.signer = "PQ-A" }, ""},
	// The alg is part of what is signed, and the signature is good for it.
	{"alg-unknown", "ErrUnknownAlg",
		func(r *pqRepair) bool { return r.Alg == "ML-DSA-44" && r.signedUnder("did:dimo/op/v1") }, signAnew, ""},
	{"alg-missing", "ErrUnknownAlg",
		func(r *pqRepair) bool { return r.Alg == "" && r.signedUnder("did:dimo/op/v1") }, signAnew, ""},
	// Over plain M, with nothing in front.
	{"ecdsa-unframed", "ErrBadSignature",
		func(r *pqRepair) bool { return r.Alg == "ES256K" && r.signedUnder("") }, signAnew, ""},
	{"mldsa-signin-context", "ErrBadSignature",
		func(r *pqRepair) bool { return r.Alg == "ML-DSA-65" && r.signedUnder("did:dimo/signin/v1") }, signAnew, ""},
	{"mldsa-empty-context", "ErrBadSignature",
		func(r *pqRepair) bool { return r.Alg == "ML-DSA-65" && r.signedUnder("") }, signAnew, ""},
	// The true signature, and a byte after it.
	{"sig-length-wrong", "ErrBadSignature",
		func(r *pqRepair) bool {
			raw := looseBytes(r.t, r.Sig)
			return len(raw) == 65 && bytes.Equal(raw[:64], looseBytes(r.t, r.trueSig()))
		}, signAnew, ""},
	// The other s of the true signature, which is low.
	{"ecdsa-high-s", "ErrNonCanonical",
		func(r *pqRepair) bool {
			raw, good := looseBytes(r.t, r.Sig), looseBytes(r.t, r.trueSig())
			sum := new(big.Int).Add(new(big.Int).SetBytes(raw[32:]), new(big.Int).SetBytes(good[32:]))
			return len(raw) == 64 && bytes.Equal(raw[:32], good[:32]) && sum.Cmp(secp256k1.Params().N) == 0
		}, signAnew, ""},
	{"sig-padding-bits", "ErrNonCanonical",
		func(r *pqRepair) bool {
			good := r.trueSig()
			return r.Sig != good && len(r.Sig) == len(good) && r.Sig[:85] == good[:85] &&
				bytes.Equal(looseBytes(r.t, r.Sig), looseBytes(r.t, good))
		}, signAnew, ""},
	{"sig-crlf", "ErrNonCanonical",
		func(r *pqRepair) bool {
			return strings.Count(r.Sig, "\r\n") == 1 && strings.Replace(r.Sig, "\r\n", "", 1) == r.trueSig()
		}, signAnew, ""},
	{"control-commitment-noncanonical", "ErrNonCanonical",
		func(r *pqRepair) bool {
			c, good := *r.ControlCommitment, r.openTo(0)
			return c != good && len(c) == 50 && c[:49] == good[:49] &&
				bytes.Equal(looseBytes(r.t, c[len("sha256:"):]), looseBytes(r.t, good[len("sha256:"):]))
		},
		func(r *pqRepair) { c := r.openTo(0); r.ControlCommitment = &c }, ""},
	{"mixed-rotation-keys", "ErrMixedRotationKeys",
		func(r *pqRepair) bool { return r.rotatesTo("wallet", "PQ-A") },
		func(r *pqRepair) { r.RotationKeys = []string{r.key("wallet")} }, ""},
	{"commit-on-locked", "ErrCommitOnLockedDID",
		func(r *pqRepair) bool { return r.rotatesTo("PQ-A") && r.commitsTo(r.commit("PQ-B", pqS2)) },
		func(r *pqRepair) { r.PQCommits = nil }, ""},
	{"commit-on-car", "ErrPQCommitOnControlled",
		func(r *pqRepair) bool { return r.IsControlled() && r.commitsTo(r.commit("PQ-A", pqS1)) },
		func(r *pqRepair) { r.PQCommits = nil }, ""},
	{"four-commitments", "ErrBadPQCommit",
		func(r *pqRepair) bool {
			four := []string{r.commit("PQ-A", pqS1), r.commit("PQ-B", pqS2), r.commit("PQ-C", pqS3), r.commit("PQ-D", pqS3)}
			slices.Sort(four)
			return r.commitsTo(four...)
		},
		func(r *pqRepair) { r.PQCommits = r.PQCommits[:3] }, ""},
	{"commitments-unsorted", "ErrBadPQCommit",
		func(r *pqRepair) bool {
			a, b := r.commit("PQ-A", pqS1), r.commit("PQ-B", pqS2)
			return r.commitsTo(max(a, b), min(a, b))
		},
		func(r *pqRepair) { slices.Sort(r.PQCommits) }, ""},
	{"commitments-duplicate", "ErrBadPQCommit",
		func(r *pqRepair) bool { return r.commitsTo(r.commit("PQ-A", pqS1), r.commit("PQ-A", pqS1)) },
		func(r *pqRepair) { r.PQCommits = slices.Compact(r.PQCommits) }, ""},
	{"pqcommit-sha512", "ErrBadPQCommit",
		func(r *pqRepair) bool {
			digest := sha512.Sum512(r.commitInput("PQ-A", pqS1))
			return r.commitsTo(r.base58([]byte{0x13, 0x20}, digest[:32]))
		},
		func(r *pqRepair) { r.PQCommits = []string{r.commit("PQ-A", pqS1)} }, ""},
	// The right multihash after a u, which is base64url.
	{"pqcommit-prefix-u", "ErrBadPQCommit",
		func(r *pqRepair) bool {
			digest := sha256.Sum256(r.commitInput("PQ-A", pqS1))
			return r.commitsTo("u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x12, 0x20}, digest[:]...)))
		},
		func(r *pqRepair) { r.PQCommits = []string{r.commit("PQ-A", pqS1)} }, ""},
	{"tombstone-with-state", "ErrTombstoneState",
		func(r *pqRepair) bool {
			return r.IsTombstone() && r.rotatesTo("wallet") && r.commitsTo(r.commit("PQ-A", pqS1))
		},
		func(r *pqRepair) { r.RotationKeys, r.PQCommits = []string{}, nil }, ""},
	{"bad-vm-id", "ErrBadID",
		func(r *pqRepair) bool {
			return maps.Equal(r.VerificationMethods, map[string]string{"my phone": r.key("phone")})
		},
		func(r *pqRepair) {
			r.VerificationMethods = map[string]string{"my-phone": r.VerificationMethods["my phone"]}
		}, ""},
	// Four of the methods are few enough to be decoded, and are no keys.
	{"too-many-pq-vms", "ErrTooManyPQKeys",
		func(r *pqRepair) bool {
			long := 0
			for _, vm := range r.VerificationMethods {
				if len(vm) == 3000 {
					long++
				}
			}
			return long == 5
		},
		func(r *pqRepair) { delete(r.VerificationMethods, "pq-5") }, "ErrInvalidKey"},
	{"op-too-large", "ErrOperationTooLarge",
		func(r *pqRepair) bool { return len(r.text) == 65537 },
		func(r *pqRepair) { r.AlsoKnownAs[0] = r.AlsoKnownAs[0][1:] }, ""},
	// A key of ML-DSA-44 under its own code, 0x1210.
	{"mldsa44-key", "ErrInvalidKey",
		func(r *pqRepair) bool {
			key, ok := strings.CutPrefix(r.RotationKeys[0], "did:key:")
			_, multikey, err := multibase.Decode(key)
			return ok && err == nil && len(r.RotationKeys) == 1 && len(multikey) == 2+1312 && bytes.HasPrefix(multikey, []byte{0x90, 0x24})
		},
		func(r *pqRepair) { r.RotationKeys = []string{r.key("PQ-A")} }, ""},
	{"unknown-field", "ErrUnknownField",
		func(r *pqRepair) bool {
			return strings.Count(r.text, `"pqcommitments":["`+r.commit("PQ-A", pqS1)+`"]`) == 1 && !strings.Contains(r.text, "pqCommits")
		}, signAnew, ""},
	{"wrong-case-field", "ErrUnknownField",
		func(r *pqRepair) bool {
			return strings.Count(r.text, `"PQCommits":["`+r.commit("PQ-A", pqS1)+`"]`) == 1 && !strings.Contains(r.text, "pqCommits")
		}, signAnew, ""},
	{"duplicate-key", "ErrUnknownField",
		func(r *pqRepair) bool { return strings.Count(r.text, `"alg":"ES256K"`) == 2 }, signAnew, ""},
	{"network-mismatch", "ErrNetwork",
		func(r *pqRepair) bool { return r.Prev == nil && r.Network == "const1" },
		func(r *pqRepair) { r.Network = "" }, ""},
	{"l-to-c-post", "ErrNoPQPath",
		func(r *pqRepair) bool {
			return did.StateOf(r.head()) == did.StateLocked && did.StateOf(r.Operation) == did.StateClassical && r.PQReveal == nil
		},
		func(r *pqRepair) { r.PQCommits = []string{r.commit("PQ-B", pqS2)} }, ""},
	{"reveal-to-c-post", "ErrNoPQPath",
		func(r *pqRepair) bool {
			return did.StateOf(r.head()) == did.StateCommitted && did.StateOf(r.Operation) == did.StateClassical && r.reveals("PQ-A", pqS1)
		},
		func(r *pqRepair) { r.PQCommits = []string{r.commit("PQ-B", pqS2)} }, ""},
	{"transfer-keeps-rotation-key", "ErrTransferKeepsKeys",
		func(r *pqRepair) bool {
			return r.Type == did.OpTypeTransfer && r.hasKeys(r.head(), "custody") && r.rotatesTo("custody")
		},
		func(r *pqRepair) { r.RotationKeys = []string{r.key("buyer")} }, ""},
	// CTRL's next operation is there, and PQ-B, who signs, is still a key of it.
	{"control-reveal-stale-controller-head", "ErrStaleControllerHead",
		func(r *pqRepair) bool {
			return r.names(0, 0) && r.signer == "PQ-B" && r.log[2].DID == r.log[0].DID && r.hasKeys(r.log[2].operation(r.t), "PQ-B", "PQ-A")
		},
		func(r *pqRepair) { r.ControlReveal.ControllerHead = r.log[2].CID }, ""},
}

func TestRefusedVectorsHaveOneDefect(t *testing.T) {
	f := readPQVectors(t)
	var refused []*pqVector
	for i := range f.Cases {
		if c := &f.Cases[i]; !c.Expect.Accept && !strings.Contains(c.Name, "/") {
			refused = append(refused, c)
		}
	}
	require.Len(t, refused, len(specRefused))
	for i, want := range specRefused {
		c := refused[i]
		require.Equal(t, want.name, c.Name)
		assert.Equal(t, want.want, c.Expect.Error, c.Name)
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			last := c.last()
			r := &pqRepair{Operation: &did.Operation{}, t: t, f: f, log: c.Log[:len(c.Log)-1], signer: last.Signer}
			text, _ := last.text(t)
			var compact bytes.Buffer // the file is indented
			require.NoError(t, json.Compact(&compact, text))
			r.text = compact.String()
			require.NoError(t, json.Unmarshal(text, r.Operation))
			require.True(t, want.defect(r), "the operation doesn't have the defect that the case is there for")
			want.repair(r)
			op, err := operation.Sign(context.Background(), f.signers[r.signer], r.ToUnsigned())
			require.NoError(t, err)
			repaired, err := json.Marshal(op)
			require.NoError(t, err)
			d := last.DID
			if op.Prev == nil {
				d, err = did.DeriveFromGenesis(op)
				require.NoError(t, err)
			}
			s := f.submitted(t, &pqVector{Log: append(slices.Clone(r.log), *last)})
			s.setClock(t, last.CreatedAt)
			rec, err := s.submit(d, repaired)
			if want.then != "" {
				assert.Equal(t, []string{want.then}, namesOf(err), "%v", err)
				return
			}
			require.NoError(t, err)
			switch c.Name {
			case "sig-padding-bits", "sig-crlf", "unknown-field", "wrong-case-field", "duplicate-key":
				// What a lenient decoder reads is the repaired operation itself, and
				// the file has a good receipt for it. So such a decoder takes the
				// case as it stands.
				assert.Equal(t, last.CID, rec.CID)
				assert.Equal(t, last.Receipt, rec.Receipt)
			}
		})
	}
}

// specAccepted are the accepted cases, in the order of spec §8.3. The state is
// the one the spec gives, or for the cases that it leaves open the plainest: a
// reveal locks the DID, and a genesis has no commitment.
var specAccepted = []struct{ name, state string }{
	{"update-c-to-k-pre", "K"}, {"update-c-to-l-pre", "L"}, {"update-k-replace-pre", "K"}, {"update-k-to-c-pre", "C"},
	{"update-l-to-c-pre", "C"}, {"update-l-to-k-post", "K"}, {"update-reveal-recommit-post", "K"},
	{"three-commitments-reveal-third", "L"}, {"car-lock-pre", "L"}, {"car-transfer-reveal-to-l-post", "L"},
	{"boundary-c-pre", "C"}, {"mldsa87-signer", "L"}, {"network-const1", "C"}, {"es256-low-s", "C"},
}

// Each accepted case has in it what spec §8.3 says it adds.
func TestAcceptedVectorsAreTheSpecs(t *testing.T) {
	f := readPQVectors(t)
	byName := map[string]*pqVector{}
	var names []string
	for i := range f.Cases {
		c := &f.Cases[i]
		byName[c.Name] = c
		if c.Expect.Accept && !strings.Contains(c.Name, "/") {
			names = append(names, c.Name)
		}
	}
	var want []string
	for _, a := range specAccepted {
		want = append(want, a.name)
		if c := byName[a.name]; assert.NotNil(t, c, a.name) {
			assert.Equal(t, a.state, c.Expect.State, a.name)
			last := c.last()
			switch {
			case strings.HasSuffix(a.name, "-post"), a.name == "three-commitments-reveal-third":
				assert.Equal(t, pqPost, last.CreatedAt, a.name)
			case a.name == "boundary-c-pre":
				assert.Equal(t, pqBoundary, last.CreatedAt)
			default:
				assert.Equal(t, pqPre, last.CreatedAt, a.name)
			}
		}
	}
	require.Equal(t, want, names)

	// step returns the state before the last operation of a case, and the
	// operation.
	step := func(name string) (did.State, *did.Operation) {
		c := byName[name]
		require.GreaterOrEqual(t, len(c.Log), 2, name)
		return did.StateOf(c.Log[len(c.Log)-2].operation(t)), c.last().operation(t)
	}
	for name, from := range map[string]did.State{"update-c-to-k-pre": "C", "update-c-to-l-pre": "C", "update-k-replace-pre": "K",
		"update-k-to-c-pre": "K", "update-l-to-c-pre": "L", "update-l-to-k-post": "L", "update-reveal-recommit-post": "K",
		"three-commitments-reveal-third": "K", "car-lock-pre": "K", "car-transfer-reveal-to-l-post": "K", "boundary-c-pre": "C"} {
		state, op := step(name)
		assert.Equal(t, from, state, name)
		assert.Equal(t, strings.HasPrefix(name, "car-"), op.IsControlled(), name)
	}
	r := &pqRepair{t: t, f: f}
	_, op := step("update-k-replace-pre")
	assert.Equal(t, []string{r.commit("PQ-B", pqS2)}, op.PQCommits)
	_, op = step("update-reveal-recommit-post")
	assert.Equal(t, &did.PQReveal{Key: r.key("PQ-A"), Salt: pqS1}, op.PQReveal)
	assert.True(t, pqcommit.Opens(op.PQCommits, r.key("PQ-D"), pqS2))
	_, op = step("three-commitments-reveal-third")
	head := byName["three-commitments-reveal-third"].Log[0].operation(t)
	require.Len(t, head.PQCommits, 3)
	assert.True(t, pqcommit.Opens(head.PQCommits[2:], op.PQReveal.Key, op.PQReveal.Salt))
	_, op = step("car-lock-pre")
	assert.Equal(t, []string{r.key("PQ-C")}, op.RotationKeys)
	_, op = step("car-transfer-reveal-to-l-post")
	assert.Equal(t, did.OpTypeTransfer, op.Type)
	assert.NotNil(t, op.ControlReveal)
	assert.Equal(t, []string{r.key("PQ-C")}, op.RotationKeys, "a key of the car, not the buyer's own")
	assert.Equal(t, "ML-DSA-87", byName["mldsa87-signer"].last().operation(t).Alg)
	assert.Equal(t, "ES256", byName["es256-low-s"].last().operation(t).Alg)

	// The const1 genesis is refused on prod, as it stands.
	const1 := byName["network-const1"]
	assert.Equal(t, "const1", const1.Network)
	assert.Equal(t, "const1", const1.last().operation(t).Network)
	assert.Equal(t, const1.last().operation(t), byName["network-mismatch"].last().operation(t))
	for _, c := range f.Cases {
		if c.Name != "network-const1" {
			assert.Empty(t, c.Network, c.Name)
			assert.Empty(t, c.Entries, c.Name)
		}
	}
}
