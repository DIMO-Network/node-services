package did

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func receiptOver(t *testing.T, key didkey.Signer, msg []byte) string {
	t.Helper()
	r, err := key.SignDomain(context.Background(), didkey.DomainReceipt, msg)
	require.NoError(t, err)
	return r
}

// opLine is a line at seq that holds a real operation, under the sunset given
// and with a receipt by key.
func opLine(t *testing.T, seq int64, sunset *string, key didkey.Signer) *OpLine {
	t.Helper()
	genesis, _ := uncontrolled(t)
	d, err := DeriveFromGenesis(genesis)
	require.NoError(t, err)
	cid, err := ComputeCID(genesis)
	require.NoError(t, err)
	l := &OpLine{Seq: seq, DID: d, CID: cid, Operation: *genesis, CreatedAt: "2027-02-03T04:05:06.000007Z", PQSunset: sunset}
	l.Receipt = opReceipt(t, l, key)
	return l
}

func opReceipt(t *testing.T, l *OpLine, key didkey.Signer) string {
	t.Helper()
	msg, err := OperationReceiptMessage(l.Seq, l.DID, l.CID, l.Operation.Sig, l.CreatedAt, l.PQSunset)
	require.NoError(t, err)
	return receiptOver(t, key, msg)
}

// step is an entry's line with a receipt by key, and the states around it.
type step struct {
	before, after *RegistryState
	line          *EntryLine
}

// step writes e with the receipt as the log's next record. Without roots, those
// sign that the kind needs.
func (l *registryLog) step(e RegistryEntry, highestSigned int64, key didkey.Signer, roots ...didkey.Signer) step {
	l.t.Helper()
	s := l.signed(e, roots...)
	after, err := l.state.Next(s, l.seq, l.at, l.held(highestSigned))
	require.NoError(l.t, err)
	line := &EntryLine{Seq: l.seq, Entry: s.Entry, Sigs: s.Sigs, CreatedAt: FormatCreatedAt(l.at)}
	line.Receipt = entryReceipt(l.t, line, key)
	return step{l.state, after, line}
}

func entryReceipt(t *testing.T, l *EntryLine, key didkey.Signer) string {
	t.Helper()
	msg, err := EntryReceiptMessage(l)
	require.NoError(t, err)
	return receiptOver(t, key, msg)
}

func (s step) verify() (int64, error) { return VerifyEntryReceipt(s.before, s.after, s.line) }

func TestCreatedAtCanonical(t *testing.T) {
	at := time.Date(2026, 12, 24, 13, 4, 5, 6_000, time.FixedZone("", 3600))
	assert.Equal(t, "2026-12-24T12:04:05.000006Z", FormatCreatedAt(at), "UTC, six digits")
	assert.Equal(t, "2026-12-24T12:04:05.000006Z", FormatCreatedAt(at.Add(999*time.Nanosecond)), "cut, not rounded")
	got, err := ParseCreatedAt("2026-12-24T12:04:05.000006Z")
	require.NoError(t, err)
	assert.True(t, got.Equal(at))
	assert.Equal(t, time.UTC, got.Location())
	_, err = ParseCreatedAt("2026-12-24T12:04:05.000000Z")
	assert.NoError(t, err)

	for name, s := range map[string]string{
		"seven digits":        "2026-12-24T12:04:05.0000060Z",
		"five digits":         "2026-12-24T12:04:05.00000Z",
		"no fraction":         "2026-12-24T12:04:05Z",
		"offset +00:00":       "2026-12-24T12:04:05.000006+00:00",
		"no zone":             "2026-12-24T12:04:05.000006",
		"lowercase z":         "2026-12-24T12:04:05.000006z",
		"lowercase t":         "2026-12-24t12:04:05.000006Z",
		"a space for T":       "2026-12-24 12:04:05.000006Z",
		"24:00:00":            "2026-12-24T24:00:00.000000Z",
		"a leap second":       "2026-12-31T23:59:60.000000Z",
		"February 30":         "2026-02-30T12:04:05.000006Z",
		"a comma":             "2026-12-24T12:04:05,000006Z",
		"a one-digit hour":    "2026-12-24T2:04:05.000006Z",
		"a five-digit year":   "12026-12-24T12:04:05.000006Z",
		"a trailing newline":  "2026-12-24T12:04:05.000006Z\n",
		"a leading space":     " 2026-12-24T12:04:05.000006Z",
		"empty":               "",
		"digits not in ASCII": "٢٠٢٦-12-24T12:04:05.000006Z",
	} {
		at, err := ParseCreatedAt(s)
		assert.ErrorIs(t, err, ErrCreatedAtFormat, name)
		assert.Zero(t, at, name)
	}
}

// Both messages are this exact text. The hashes were computed with openssl:
// of the signature's three bytes, and of the entry line's JSON as it is spelled
// out here, without the receipt.
func TestReceiptMessageExactBytes(t *testing.T) {
	const createdAt = "2026-12-24T12:00:00.000001Z"
	msg, err := OperationReceiptMessage(42, "did:dimo:abc", "QmCid", "AAEC", createdAt, nil)
	require.NoError(t, err)
	assert.Equal(t, "seq=42\ndid=did:dimo:abc\ncid=QmCid\nsig=rksygOVuL6-D9BSm49q-nV--GJdlRMBf7RIazLhbU_w\n"+
		"createdAt=2026-12-24T12:00:00.000001Z\npqSunset=none\n", string(msg))
	msg, err = OperationReceiptMessage(42, "did:dimo:abc", "QmCid", "AAEC", createdAt, ptr("2030-01-01T00:00:00Z"))
	require.NoError(t, err)
	assert.Equal(t, "seq=42\ndid=did:dimo:abc\ncid=QmCid\nsig=rksygOVuL6-D9BSm49q-nV--GJdlRMBf7RIazLhbU_w\n"+
		"createdAt=2026-12-24T12:00:00.000001Z\npqSunset=2030-01-01T00:00:00Z\n", string(msg))

	line := &EntryLine{
		Seq: 42,
		Entry: RegistryEntry{N: 7, Network: "const1", Prev: "cHJldg", Kind: KindReceiptKey,
			Key: ptr("did:key:zK"), LastSeq: ptr(int64(41))},
		Sigs: []RootSig{{Root: "did:key:zR", Sig: "AAEC"}}, CreatedAt: createdAt, Receipt: "not in it",
	}
	const want = "seq=42\nentry=7\nhash=3i3jXkl2JBc8MKvq5uvaA1RNReMDUjHfMbAaDXs96os\ncreatedAt=2026-12-24T12:00:00.000001Z\n"
	msg, err = EntryReceiptMessage(line)
	require.NoError(t, err)
	assert.Equal(t, want, string(msg))
	assert.Equal(t, "not in it", line.Receipt, "the line is not changed")
	raw, err := json.Marshal(line)
	require.NoError(t, err)
	assert.Equal(t, `{"seq":42,"entry":{"n":7,"network":"const1","prev":"cHJldg","kind":"receiptKey","value":null,`+
		`"key":"did:key:zK","lastSeq":41},"sigs":[{"root":"did:key:zR","sig":"AAEC"}],`+
		`"createdAt":"2026-12-24T12:00:00.000001Z","receipt":"not in it"}`, string(raw))
}

// A message is read back in one way only: no field can hold another one.
func TestReceiptMessageHasOneReading(t *testing.T) {
	const at, sunset = "2026-12-24T12:00:00.000001Z", "2030-01-01T00:00:00Z"
	message := func(did, cid, sig, createdAt string, s *string) error {
		msg, err := OperationReceiptMessage(1, did, cid, sig, createdAt, s)
		if err != nil {
			assert.Nil(t, msg)
		}
		return err
	}
	require.NoError(t, message("did:dimo:a", "Qm", "AAEC", at, ptr(sunset)))
	assert.ErrorIs(t, message("did:dimo:a\ncid=Qm", "Qm", "AAEC", at, nil), ErrReceipt)
	assert.ErrorIs(t, message("did:dimo:a", "Qm\nsig=x", "AAEC", at, nil), ErrReceipt)
	assert.ErrorIs(t, message("did:dimo:a", "Qm", "AAEC", at, ptr("none")), ErrReceipt, "a sunset that reads as no sunset")
	assert.ErrorIs(t, message("did:dimo:a", "Qm", "AAEC", at, ptr("2030-01-01T00:00:00Z\n")), ErrReceipt)
	assert.ErrorIs(t, message("did:dimo:a", "Qm", "AAEC", at, ptr("")), ErrReceipt)
	for _, sig := range []string{"AAE", "AAF", "AAEC=", "AAEC\n", "AA+C"} { // AAE leaves bits over
		if sig == "AAE" {
			require.NoError(t, message("did:dimo:a", "Qm", sig, at, nil), "two bytes, the last bits zero")
			continue
		}
		assert.ErrorIs(t, message("did:dimo:a", "Qm", sig, at, nil), ErrReceipt, "%q", sig)
	}
	assert.ErrorIs(t, message("did:dimo:a", "Qm", "AAEC", "2026-12-24T12:00:00Z", nil), ErrCreatedAtFormat)

	msg, err := EntryReceiptMessage(&EntryLine{Seq: 1, CreatedAt: "2026-12-24T12:00:00Z"})
	assert.ErrorIs(t, err, ErrCreatedAtFormat)
	assert.Nil(t, msg)
}

func TestReceiptKeyWindow(t *testing.T) {
	l := startedLog(t) // k1, authorized at seq 1
	k2, stranger := receiptSigner(t, 12), receiptSigner(t, 99)
	added := l.apply(l.add(KindReceiptKey, k2), 0) // seq 11
	require.Equal(t, int64(11), added)
	overlap := l.state
	l.apply(l.retire(KindReceiptKey, l.k1, 15), 15) // seq 21

	for _, c := range []struct {
		name  string
		state *RegistryState
		seq   int64
		key   didkey.Signer
		n     int64
		err   error
	}{
		{"k1 right after its entry", l.state, 2, l.k1, 1, nil},
		{"k1 at its entry", l.state, 1, l.k1, 0, ErrReceipt},
		{"k1 at lastSeq", l.state, 15, l.k1, 1, nil},
		{"k1 at lastSeq+1", l.state, 16, l.k1, 0, ErrReceiptRevoked},
		{"k1 after the retire", l.state, 100, l.k1, 0, ErrReceiptRevoked},
		{"k1 before the retire is known", overlap, 100, l.k1, 1, nil},
		{"k2 before its entry", l.state, 10, k2, 0, ErrReceipt},
		{"k2 at its entry", l.state, 11, k2, 0, ErrReceipt},
		{"k2 right after its entry", l.state, 12, k2, 2, nil},
		{"k2 much later", l.state, 1 << 40, k2, 2, nil},
		{"both are valid at once", overlap, 12, l.k1, 1, nil},
		{"a stranger", l.state, 12, stranger, 0, ErrReceipt},
		{"a root", l.state, 12, l.r1, 0, ErrReceipt},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, err := c.state.VerifyOperationReceipt(opLine(t, c.seq, nil, c.key))
			assert.Equal(t, c.n, n)
			gotN, ok := c.state.ReceiptKeyN(c.key.DIDKey(), c.seq)
			assert.Equal(t, c.n, gotN)
			assert.Equal(t, c.err == nil, ok)
			if c.err == nil {
				assert.NoError(t, err)
				return
			}
			assert.Equal(t, errors.Is(c.err, ErrReceipt), errors.Is(err, ErrReceipt), err)
			assert.Equal(t, errors.Is(c.err, ErrReceiptRevoked), errors.Is(err, ErrReceiptRevoked), err)
		})
	}
}

// Only a receipt key signs receipts, whatever else the log authorized.
func TestReceiptNeedsAReceiptKey(t *testing.T) {
	l := startedLog(t)
	c1, k87, r3 := receiptSigner(t, 13), rootSigner(t, 14), rootSigner(t, 3)
	l.apply(l.add(KindCheckpointKey, c1), 0)
	l.apply(l.add(KindReceiptKey, k87), 0)
	l.apply(l.add(KindRootKey, r3), 0)
	for name, key := range map[string]didkey.Signer{"a checkpoint key": c1, "a root the log added": r3, "a pinned root": l.r1} {
		_, err := l.state.VerifyOperationReceipt(opLine(t, 50, nil, key))
		assert.ErrorIs(t, err, ErrReceipt, name)
		_, ok := l.state.ReceiptKeyN(key.DIDKey(), 50)
		assert.False(t, ok, name)
	}
	n, err := l.state.VerifyOperationReceipt(opLine(t, 50, nil, k87))
	assert.NoError(t, err, "an ML-DSA-87 receipt key")
	assert.Equal(t, int64(3), n)

	_, err = emptyLog(t).state.VerifyOperationReceipt(opLine(t, 1, nil, l.k1))
	assert.ErrorIs(t, err, ErrReceipt, "before entry 1 no record is valid")
}

func TestReceiptBindsEveryField(t *testing.T) {
	l := startedLog(t)
	l.apply(l.sunset("2030-01-01T00:00:00Z"), 0)
	sunset := ptr("2030-01-01T00:00:00Z")
	good := opLine(t, 20, sunset, l.k1)
	n, err := l.state.VerifyOperationReceipt(good)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	other := opLine(t, 20, sunset, l.k1)

	for name, edit := range map[string]func(*OpLine){
		"seq":                     func(o *OpLine) { o.Seq++ },
		"did":                     func(o *OpLine) { o.DID = other.DID },
		"cid":                     func(o *OpLine) { o.CID = other.CID },
		"sig, valid for the same": func(o *OpLine) { o.Operation.Sig = other.Operation.Sig },
		"sig, not canonical":      func(o *OpLine) { o.Operation.Sig += "\n" },
		"createdAt":               func(o *OpLine) { o.CreatedAt = "2027-02-03T04:05:06.000008Z" },
		"another receipt":         func(o *OpLine) { o.Receipt = other.Receipt },
		"no receipt":              func(o *OpLine) { o.Receipt = "" },
		"a receipt cut short":     func(o *OpLine) { o.Receipt = o.Receipt[:len(o.Receipt)-4] },
		"a receipt not canonical": func(o *OpLine) { o.Receipt += "\n" },
	} {
		line := *good
		edit(&line)
		n, err := l.state.VerifyOperationReceipt(&line)
		assert.ErrorIs(t, err, ErrReceipt, name)
		assert.Zero(t, n, name)
	}

	// A receipt for another purpose, and one over the sunset not in force.
	msg, err := OperationReceiptMessage(good.Seq, good.DID, good.CID, good.Operation.Sig, good.CreatedAt, sunset)
	require.NoError(t, err)
	line := *good
	line.Receipt, err = l.k1.SignDomain(context.Background(), didkey.DomainCheckpoint, msg)
	require.NoError(t, err)
	_, err = l.state.VerifyOperationReceipt(&line)
	assert.ErrorIs(t, err, ErrReceipt)
	msg, err = OperationReceiptMessage(good.Seq, good.DID, good.CID, good.Operation.Sig, good.CreatedAt, nil)
	require.NoError(t, err)
	line.Receipt = receiptOver(t, l.k1, msg)
	_, err = l.state.VerifyOperationReceipt(&line)
	assert.ErrorIs(t, err, ErrReceipt, "the message says none, the line says the sunset")

	line = *good
	line.CreatedAt = "2027-02-03T04:05:06Z"
	_, err = l.state.VerifyOperationReceipt(&line)
	assert.ErrorIs(t, err, ErrCreatedAtFormat)

	// Every part of an entry's line changes its message.
	e := l.step(l.add(KindRootKey, rootSigner(t, 3)), 0, l.k1).line
	want, err := EntryReceiptMessage(e)
	require.NoError(t, err)
	seen := map[string]string{string(want): "the line itself"}
	for name, edit := range map[string]func(*EntryLine){
		"seq":         func(o *EntryLine) { o.Seq++ },
		"n":           func(o *EntryLine) { o.Entry.N++ },
		"network":     func(o *EntryLine) { o.Entry.Network = "const1" },
		"prev":        func(o *EntryLine) { o.Entry.Prev = "" },
		"kind":        func(o *EntryLine) { o.Entry.Kind = KindCheckpointKey },
		"value":       func(o *EntryLine) { o.Entry.Value = ptr("") },
		"key":         func(o *EntryLine) { o.Entry.Key = ptr("") },
		"lastSeq":     func(o *EntryLine) { o.Entry.LastSeq = ptr(int64(5)) },
		"sigs":        func(o *EntryLine) { o.Sigs = o.Sigs[:1] },
		"their order": func(o *EntryLine) { o.Sigs = []RootSig{o.Sigs[1], o.Sigs[0]} },
		"a root":      func(o *EntryLine) { o.Sigs = []RootSig{{Root: "r", Sig: o.Sigs[0].Sig}, o.Sigs[1]} },
		"a sig":       func(o *EntryLine) { o.Sigs = []RootSig{{Root: o.Sigs[0].Root, Sig: "s"}, o.Sigs[1]} },
		"createdAt":   func(o *EntryLine) { o.CreatedAt = "2027-02-03T04:05:06.000008Z" },
	} {
		line := *e
		edit(&line)
		msg, err := EntryReceiptMessage(&line)
		require.NoError(t, err, name)
		assert.Empty(t, seen[string(msg)], name)
		seen[string(msg)] = name
	}
}

// The line's pqSunset is the value in force, null and all, even under a receipt
// that covers what it says.
func TestOperationReceiptNeedsTheSunsetInForce(t *testing.T) {
	l := startedLog(t)
	a, b := ptr("2030-01-01T00:00:00Z"), ptr("2031-01-01T00:00:00Z")
	verify := func(s *string) error {
		_, err := l.state.VerifyOperationReceipt(opLine(t, 100, s, l.k1))
		return err
	}
	assert.NoError(t, verify(nil))
	assert.ErrorIs(t, verify(a), ErrReceipt)
	l.apply(l.sunset(*a), 0)
	assert.NoError(t, verify(a))
	assert.ErrorIs(t, verify(nil), ErrReceipt)
	assert.ErrorIs(t, verify(b), ErrReceipt)
	l.apply(l.sunset(""), 0)
	assert.NoError(t, verify(nil))
	assert.ErrorIs(t, verify(a), ErrReceipt)
}

// VouchedFor asks only who signed for the line, and for what. It is said of records
// from anywhere in the log, so the sunset in force now is no part of it.
func TestVouchedFor(t *testing.T) {
	l := startedLog(t)
	k2 := receiptSigner(t, 12)
	l.apply(l.add(KindReceiptKey, k2), 0) // seq 11
	entry := l.step(l.sunset("2030-01-01T00:00:00Z"), 0, k2).line
	l.apply(l.retire(KindReceiptKey, l.k1, 15), 15) // seq 21
	vouched := func(o *OpLine) bool { return l.state.VouchedFor(Line{Op: o}) }

	sunset := ptr("2030-01-01T00:00:00Z")
	good := opLine(t, 15, sunset, l.k1)
	assert.True(t, vouched(good))
	assert.True(t, vouched(opLine(t, 5, nil, l.k1)))
	assert.False(t, vouched(opLine(t, 16, sunset, l.k1)), "retired")
	assert.False(t, vouched(opLine(t, 11, sunset, k2)), "not authorized yet")
	assert.False(t, vouched(opLine(t, 15, sunset, receiptSigner(t, 99))))
	for name, edit := range map[string]func(*OpLine){
		"seq": func(o *OpLine) { o.Seq-- }, "pqSunset": func(o *OpLine) { o.PQSunset = nil },
		"createdAt": func(o *OpLine) { o.CreatedAt = "2027-02-03" }, "receipt": func(o *OpLine) { o.Receipt += "=" },
		"no receipt": func(o *OpLine) { o.Receipt = "" }, "sig": func(o *OpLine) { o.Operation.Sig = "AAAA" },
		"an operation that is not the CID's": func(o *OpLine) { o.Operation.AlsoKnownAs = []string{"at://other"} },
	} {
		line := *good
		edit(&line)
		assert.False(t, vouched(&line), name)
	}

	require.Equal(t, int64(21), entry.Seq)
	assert.True(t, l.state.VouchedFor(Line{Entry: entry}))
	changed := *entry
	changed.Entry.N++
	assert.False(t, l.state.VouchedFor(Line{Entry: &changed}))
	unsigned := *entry
	unsigned.Receipt = ""
	assert.False(t, l.state.VouchedFor(Line{Entry: &unsigned}))
}

func TestEntryOneSelfReceipt(t *testing.T) {
	l := emptyLog(t)
	e := l.add(KindReceiptKey, l.k1)
	n, err := l.step(e, 0, l.k1).verify()
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	for name, key := range map[string]didkey.Signer{"a stranger": receiptSigner(t, 99), "the root": l.r1} {
		n, err := l.step(e, 0, key).verify()
		assert.ErrorIs(t, err, ErrReceipt, name)
		assert.Zero(t, n)
	}
	s := l.step(e, 0, l.k1)
	s.line.Receipt = ""
	_, err = s.verify()
	assert.ErrorIs(t, err, ErrReceipt)

	// The next receipt key cannot vouch for itself.
	l.apply(e, 0)
	k2 := receiptSigner(t, 12)
	_, err = l.step(l.add(KindReceiptKey, k2), 0, k2).verify()
	assert.ErrorIs(t, err, ErrReceipt)
}

// A recovery's receipt is by the key it authorizes and by no other, though the
// key it retires may still be in the wrong hands.
func TestRecoveryIsReceiptedByItsOwnKey(t *testing.T) {
	l := startedLog(t)
	k2, k3 := receiptSigner(t, 12), receiptSigner(t, 13)
	l.apply(l.add(KindReceiptKey, k2), 0)
	l.apply(l.retire(KindReceiptKey, l.k1, 5), 5)
	recovery := l.recovery(k3, l.head, l.at)
	n, err := l.step(recovery, 0, k3).verify()
	require.NoError(t, err)
	assert.Equal(t, int64(4), n, "the recovery's own number")
	for name, key := range map[string]didkey.Signer{
		"the key it retires": k2, "one retired before": l.k1, "a stranger": receiptSigner(t, 99), "a root": l.r1,
	} {
		n, err := l.step(recovery, 0, key).verify()
		assert.ErrorIs(t, err, ErrReceipt, name)
		assert.NotErrorIs(t, err, ErrReceiptRevoked, name)
		assert.Zero(t, n, name)
	}

	// Two signatures on another entry recover nothing.
	r3 := rootSigner(t, 3)
	_, err = l.step(l.add(KindRootKey, r3), 0, r3).verify()
	assert.ErrorIs(t, err, ErrReceipt)
	_, err = l.step(l.add(KindRootKey, r3), 0, k2).verify()
	assert.NoError(t, err)
}

// The key that a recovery adds signs its receipt, so whoever steals that key
// can write a new receipt for another place or time. The body they cannot
// change says where and when the roots signed it.
func TestThiefOfTheNewKeyCannotMoveARecovery(t *testing.T) {
	l := startedLog(t)
	k2 := receiptSigner(t, 12)
	sunset := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	l.apply(l.sunset(sunset.Format(valueLayout)), 0) // seq 11
	// The honest one: 40 records and two days later, the sunset has passed.
	l.head, l.seq, l.at = 50, 51, sunset.Add(48*time.Hour)
	honest := l.step(l.recovery(k2, 50, l.at), 0, k2)
	_, err := honest.verify()
	require.NoError(t, err)

	// moved is the thief's line, and what a mirror that holds records up to
	// head says about it.
	moved := func(seq int64, at time.Time, head int64) error {
		line := *honest.line
		line.Seq, line.CreatedAt = seq, FormatCreatedAt(at)
		line.Receipt = entryReceipt(t, &line, k2)
		after, err := l.state.Next(&SignedEntry{Entry: line.Entry, Sigs: line.Sigs}, line.Seq, at, Held{Head: head})
		if err != nil {
			return err
		}
		_, err = VerifyEntryReceipt(l.state, after, &line)
		return err
	}
	require.NoError(t, moved(51, l.at, 50), "where it was")
	assert.ErrorIs(t, moved(12, l.at, 11), ErrRegistryEntry, "to an earlier seq")
	assert.ErrorIs(t, moved(50, l.at, 49), ErrRegistryEntry, "to lastSeq itself")
	assert.ErrorIs(t, moved(51, sunset.Add(-time.Hour), 11), ErrRegistryEntry, "to before the sunset, with the records between withheld")
	assert.ErrorIs(t, moved(51, l.at.Add(-time.Microsecond), 50), ErrRegistryEntry, "to just before it was signed")
	assert.ErrorIs(t, moved(60, l.at.Add(time.Hour), 55), ErrRegistryEntry, "to after records it does not know")
}

// The two ways to lose every receipt key, from the honest log to one that works
// again, replayed from its text by a reader that starts with nothing.
func TestLogRecoversFromLosingItsReceiptKeys(t *testing.T) {
	k2, thief := receiptSigner(t, 12), receiptSigner(t, 66)
	for name, c := range map[string]struct {
		// before are entries after the first, up to the loss, each with the key
		// that signs its receipt.
		before []func(*registryLog) (RegistryEntry, didkey.Signer)
		lost   didkey.Signer // the key in force when the log is recovered
		n      int64         // the recovery's number
	}{
		"the key is lost": {nil, receiptSigner(t, 11), 2},
		"a stolen root replaced it": {[]func(*registryLog) (RegistryEntry, didkey.Signer){
			func(l *registryLog) (RegistryEntry, didkey.Signer) { return l.add(KindReceiptKey, thief), l.k1 },
			func(l *registryLog) (RegistryEntry, didkey.Signer) { return l.retire(KindReceiptKey, l.k1, 11), thief },
		}, thief, 4},
	} {
		t.Run(name, func(t *testing.T) {
			l := emptyLog(t)
			var text [][]byte
			write := func(e RegistryEntry, key didkey.Signer) {
				s := l.step(e, 0, key)
				_, err := s.verify()
				require.NoError(t, err, "entry %d", e.N)
				raw, err := json.Marshal(s.line)
				require.NoError(t, err)
				text = append(text, raw)
				l.state, l.head, l.seq, l.at = s.after, l.seq, l.seq+10, l.at.Add(time.Hour)
			}
			write(l.add(KindReceiptKey, l.k1), l.k1)
			for _, build := range c.before {
				e, key := build(l)
				write(e, key)
			}
			l.head += 5 // operations
			lastSeq := l.head
			require.Equal(t, c.n, l.state.N()+1)
			write(l.recovery(k2, lastSeq, l.at), k2)
			recovered := l.head
			write(l.sunset("2030-01-01T00:00:00Z"), k2)

			lines, err := DecodeEntryLines(slices.Concat([]byte("["), bytes.Join(text, []byte(",")), []byte("]")))
			require.NoError(t, err)
			state, head := emptyLog(t).state, int64(0)
			for i := range lines {
				at, err := ParseCreatedAt(lines[i].CreatedAt)
				require.NoError(t, err)
				next, err := state.Next(&SignedEntry{Entry: lines[i].Entry, Sigs: lines[i].Sigs}, lines[i].Seq, at, Held{Head: head})
				require.NoError(t, err)
				_, err = VerifyEntryReceipt(state, next, &lines[i])
				require.NoError(t, err)
				state, head = next, lines[i].Seq
			}
			for _, r := range []struct {
				name string
				seq  int64
				key  didkey.Signer
				err  error
			}{
				{"the old key, a record it signed", lastSeq, c.lost, nil},
				{"the old key, right after lastSeq", lastSeq + 1, c.lost, ErrReceiptRevoked},
				{"the old key, after the recovery", recovered + 20, c.lost, ErrReceiptRevoked},
				{"the new key, before the recovery", recovered - 1, k2, ErrReceipt},
				{"the new key, after it", recovered + 20, k2, nil},
			} {
				_, err := state.VerifyOperationReceipt(opLine(t, r.seq, state.SunsetValue(), r.key))
				assert.ErrorIs(t, err, r.err, r.name)
			}
		})
	}
}

// An entry's receipt is by a key in force before and after it. That stops a
// retire receipted by the key it retires and an authorize receipted by the key
// it adds.
func TestEntryReceiptKeyInForceBeforeAndAfter(t *testing.T) {
	l := startedLog(t)
	k2 := receiptSigner(t, 12)

	add := l.add(KindReceiptKey, k2)
	n, err := l.step(add, 0, l.k1).verify()
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	_, err = l.step(add, 0, k2).verify()
	assert.ErrorIs(t, err, ErrReceipt, "the key it adds")
	assert.NotErrorIs(t, err, ErrReceiptRevoked)
	l.apply(add, 0) // seq 11

	// The next entry is at seq 21, so even the highest lastSeq leaves it out.
	for _, lastSeq := range []int64{11, 20} {
		retire := l.retire(KindReceiptKey, l.k1, lastSeq)
		n, err = l.step(retire, 11, k2).verify()
		require.NoError(t, err)
		assert.Equal(t, int64(2), n)
		_, err = l.step(retire, 11, l.k1).verify()
		assert.ErrorIs(t, err, ErrReceiptRevoked, "the key it retires, lastSeq %d", lastSeq)
	}
	l.apply(l.retire(KindReceiptKey, l.k1, 11), 11)
	_, err = l.step(l.sunset("2030-01-01T00:00:00Z"), 0, l.k1).verify()
	assert.ErrorIs(t, err, ErrReceiptRevoked, "a key retired earlier")
	_, err = l.step(l.sunset("2030-01-01T00:00:00Z"), 0, receiptSigner(t, 99)).verify()
	assert.ErrorIs(t, err, ErrReceipt)
}

func TestEntryReceiptBindsItsLine(t *testing.T) {
	l := startedLog(t)
	good := l.step(l.sunset("2030-01-01T00:00:00Z"), 0, l.k1)
	_, err := good.verify()
	require.NoError(t, err)

	// The same entry with another valid signature by a root in force.
	other := l.step(good.line.Entry, 0, l.k1, l.r2)
	other.line.Receipt = good.line.Receipt
	_, err = other.verify()
	assert.ErrorIs(t, err, ErrReceipt)

	bad := *good.line
	bad.CreatedAt = "2027-02-03T04:05:06Z"
	_, err = VerifyEntryReceipt(good.before, good.after, &bad)
	assert.ErrorIs(t, err, ErrCreatedAtFormat)
}

// The states must be the ones around this very line. Anything else is the
// caller's mistake, and no verdict on the line.
func TestEntryReceiptNeedsTheStatesAroundIt(t *testing.T) {
	l := startedLog(t)
	first := emptyLog(t).state
	otherLog := emptyLog(t)
	otherLog.apply(otherLog.add(KindReceiptKey, receiptSigner(t, 12)), 0)
	s := l.step(l.sunset("2030-01-01T00:00:00Z"), 0, l.k1)
	elsewhere := l.step(l.sunset("2031-01-01T00:00:00Z"), 0, l.k1)
	receipted := func(edit func(*EntryLine)) *EntryLine {
		line := *s.line
		edit(&line)
		line.Receipt = entryReceipt(t, &line, l.k1)
		return &line
	}
	for name, c := range map[string]step{
		"swapped":                                 {s.after, s.before, s.line},
		"the same state twice":                    {s.after, s.after, s.line},
		"before is too early":                     {first, s.after, s.line},
		"before is another log's":                 {otherLog.state, s.after, s.line},
		"after another entry":                     {s.before, elsewhere.after, s.line},
		"the line of another":                     {s.before, s.after, elsewhere.line},
		"signatures not checked":                  {s.before, s.after, receipted(func(l *EntryLine) { l.Sigs = append(l.Sigs[:1:1], RootSig{Root: "r", Sig: "AAEC"}) })},
		"another entry under the same signatures": {s.before, s.after, receipted(func(l *EntryLine) { l.Entry.Value = elsewhere.line.Entry.Value })},
		"judged at another seq":                   {s.before, s.after, receipted(func(l *EntryLine) { l.Seq++ })},
		"judged at another time":                  {s.before, s.after, receipted(func(e *EntryLine) { e.CreatedAt = FormatCreatedAt(l.at.Add(time.Microsecond)) })},
	} {
		n, err := c.verify()
		assert.ErrorContains(t, err, "not the states around", name)
		assert.NotErrorIs(t, err, ErrReceipt, name)
		assert.Zero(t, n, name)
	}
}

// A signature that is a second spelling says so, besides what it is a signature
// of: spec 3.2 has one sentinel for that wherever it stands.
func TestSecondSpellingOfASignatureIsErrNonCanonical(t *testing.T) {
	l := startedLog(t)
	k2 := receiptSigner(t, 12)
	first := emptyLog(t)
	for _, tail := range []string{"\n", "="} {
		op := opLine(t, 5, nil, l.k1)
		op.Operation.Sig += tail
		_, err := l.state.VerifyOperationReceipt(op)
		assert.ErrorIs(t, err, ErrReceipt)
		assert.ErrorIs(t, err, ErrNonCanonical, "the operation's sig")

		op = opLine(t, 5, nil, l.k1)
		op.Receipt += tail
		for name, state := range map[string]*RegistryState{"its key is valid": l.state, "there is no key to try": first.state} {
			_, err = state.VerifyOperationReceipt(op)
			assert.ErrorIs(t, err, ErrReceipt, name)
			assert.ErrorIs(t, err, ErrNonCanonical, name)
		}

		for name, s := range map[string]step{
			"entry 1":        first.step(first.add(KindReceiptKey, l.k1), 0, l.k1),
			"a recovery":     l.step(l.recovery(k2, l.head, l.at), 0, k2),
			"any other line": l.step(l.sunset("2030-01-01T00:00:00Z"), 0, l.k1),
		} {
			s.line.Receipt += tail
			_, err := s.verify()
			assert.ErrorIs(t, err, ErrReceipt, name)
			assert.ErrorIs(t, err, ErrNonCanonical, name)
		}

		for i := range 2 {
			s := l.signed(l.add(KindRootKey, rootSigner(t, 3)))
			s.Sigs[i].Sig += tail
			_, err = l.state.Next(s, l.seq, l.at, l.held(0))
			assert.ErrorIs(t, err, ErrRegistryEntry, "root signature %d", i)
			assert.ErrorIs(t, err, ErrNonCanonical, "root signature %d", i)
		}
	}

	// One that is missing or wrong is not a second spelling.
	for name, receipt := range map[string]string{"missing": "", "another line's": opLine(t, 5, nil, l.k1).Receipt} {
		op := opLine(t, 5, nil, l.k1)
		op.Receipt = receipt
		_, err := l.state.VerifyOperationReceipt(op)
		assert.ErrorIs(t, err, ErrReceipt, name)
		assert.NotErrorIs(t, err, ErrNonCanonical, name)
	}
}

// A receipt is base64url of an ML-DSA-65 signature, 4,412 characters.
func TestReceiptLength(t *testing.T) {
	raw, err := base64.RawURLEncoding.DecodeString(opLine(t, 2, nil, receiptSigner(t, 11)).Receipt)
	require.NoError(t, err)
	assert.Len(t, raw, 3309)
}
