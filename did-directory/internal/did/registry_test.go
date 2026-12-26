package did

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rootSigner is the ML-DSA-87 key of a seed that starts at first, as a root
// key is one. receiptSigner is its ML-DSA-65 counterpart for receipt keys.
func rootSigner(t *testing.T, first byte) didkey.Signer { return pqSigner(t, mldsa.MLDSA87(), first) }

func receiptSigner(t *testing.T, first byte) didkey.Signer {
	return pqSigner(t, mldsa.MLDSA65(), first)
}

// registryLog writes registry entries one after another, as the registry
// does. seq and at are where the next entry goes. They leave room for other
// records in between, and a test may move them.
type registryLog struct {
	t      *testing.T
	r1, r2 didkey.Signer // the pinned roots
	k1     didkey.Signer // the receipt key entry 1 authorizes
	state  *RegistryState
	head   int64 // the highest seq the store holds
	seq    int64
	at     time.Time
}

// held is what the store tells Next, where the entry's key signed up to
// highestSigned.
func (l *registryLog) held(highestSigned int64) Held {
	return Held{Head: max(l.head, highestSigned), SignedByKey: highestSigned}
}

// emptyLog has the two roots pinned from entry 1 on, or the pins given, and no
// entry yet.
func emptyLog(t *testing.T, pins ...RootPin) *registryLog {
	t.Helper()
	l := &registryLog{t: t, r1: rootSigner(t, 1), r2: rootSigner(t, 2), k1: receiptSigner(t, 11),
		seq: 1, at: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	if len(pins) == 0 {
		pins = []RootPin{{Key: l.r1.DIDKey(), FromN: 1}, {Key: l.r2.DIDKey(), FromN: 1}}
	}
	var err error
	l.state, err = NewRegistryState(NetworkProd, pins)
	require.NoError(t, err)
	return l
}

// startedLog holds entry 1, which authorizes k1, at seq 1.
func startedLog(t *testing.T, pins ...RootPin) *registryLog {
	t.Helper()
	l := emptyLog(t, pins...)
	l.apply(l.add(KindReceiptKey, l.k1), 0)
	return l
}

func (l *registryLog) entry(kind string) RegistryEntry {
	return RegistryEntry{N: l.state.N() + 1, Network: NetworkProd, Prev: l.state.Hash(), Kind: kind}
}

// sunset is an entry that sets the sunset, or clears it when value is "".
func (l *registryLog) sunset(value string) RegistryEntry {
	e := l.entry(KindSunset)
	if value != "" {
		e.Value = &value
	}
	return e
}

func (l *registryLog) add(kind string, key didkey.Signer) RegistryEntry {
	e := l.entry(kind)
	e.Key = ptr(key.DIDKey())
	return e
}

func (l *registryLog) retire(kind string, key didkey.Signer, lastSeq int64) RegistryEntry {
	e := l.add(kind, key)
	e.LastSeq = &lastSeq
	return e
}

// recovery replaces every receipt key by key. It is signed at signedAt, when the
// store holds records up to lastSeq.
func (l *registryLog) recovery(key didkey.Signer, lastSeq int64, signedAt time.Time) RegistryEntry {
	e := l.retire(KindReceiptRecovery, key, lastSeq)
	e.Value = ptr(signedAt.Format(valueLayout))
	return e
}

// signed signs e whatever it says, which SignEntry does not. Without roots,
// those sign that the kind needs.
func (l *registryLog) signed(e RegistryEntry, roots ...didkey.Signer) *SignedEntry {
	l.t.Helper()
	if len(roots) == 0 {
		roots = []didkey.Signer{l.r1}
		if e.Kind == KindRootKey || e.Kind == KindReceiptRecovery {
			roots = append(roots, l.r2)
		}
	}
	msg, err := json.Marshal(e)
	require.NoError(l.t, err)
	out := &SignedEntry{Entry: e}
	for _, r := range roots {
		sig, err := r.SignDomain(context.Background(), didkey.DomainRegistry, msg)
		require.NoError(l.t, err)
		out.Sigs = append(out.Sigs, RootSig{Root: r.DIDKey(), Sig: sig})
	}
	return out
}

// try is the state after e at the next position, which stays the next one.
func (l *registryLog) try(e RegistryEntry, highestSigned int64, roots ...didkey.Signer) (*RegistryState, error) {
	l.t.Helper()
	return l.state.Next(l.signed(e, roots...), l.seq, l.at, l.held(highestSigned))
}

// apply writes e and moves on by 10 records and an hour. It returns e's seq.
func (l *registryLog) apply(e RegistryEntry, highestSigned int64, roots ...didkey.Signer) int64 {
	l.t.Helper()
	next, err := l.try(e, highestSigned, roots...)
	require.NoError(l.t, err)
	l.state, l.head = next, l.seq
	seq := l.seq
	l.seq += 10
	l.at = l.at.Add(time.Hour)
	return seq
}

// An entry's body is this exact text: seven fields in the spec's order, null
// where one does not apply. Its hash was computed with openssl.
func TestEntryExactBytes(t *testing.T) {
	e := RegistryEntry{N: 7, Network: "const1", Prev: "cHJldg", Kind: KindReceiptKey, Key: ptr("did:key:zK"), LastSeq: ptr(int64(41))}
	raw, err := json.Marshal(e)
	require.NoError(t, err)
	assert.Equal(t, `{"n":7,"network":"const1","prev":"cHJldg","kind":"receiptKey","value":null,"key":"did:key:zK","lastSeq":41}`, string(raw))
	assert.Equal(t, "2l9kPbUqouUIRS9ajySL16EeDTz_momZlRiqKFCfzB4", e.Hash())

	raw, err = json.Marshal(RegistryEntry{N: 1, Kind: KindSunset})
	require.NoError(t, err)
	assert.Equal(t, `{"n":1,"network":"","prev":"","kind":"pqSunset","value":null,"key":null,"lastSeq":null}`, string(raw))

	raw, err = json.Marshal(RegistryEntry{N: 3, Network: "prod", Prev: "cHJldg", Kind: KindReceiptRecovery,
		Value: ptr("2027-01-01T01:00:00Z"), Key: ptr("did:key:zK"), LastSeq: ptr(int64(18))})
	require.NoError(t, err)
	assert.Equal(t, `{"n":3,"network":"prod","prev":"cHJldg","kind":"receiptRecovery","value":"2027-01-01T01:00:00Z",`+
		`"key":"did:key:zK","lastSeq":18}`, string(raw))

	assert.Equal(t, []string{"pqSunset", "receiptKey", "checkpointKey", "rootKey", "receiptRecovery"},
		[]string{KindSunset, KindReceiptKey, KindCheckpointKey, KindRootKey, KindReceiptRecovery})
}

func TestSunsetTightenAlwaysLoosenOnlyBeforeItPasses(t *testing.T) {
	const s2030, s2029, s2028, s2031, past = "2030-01-01T00:00:00Z", "2029-01-01T00:00:00Z", "2028-01-01T00:00:00Z",
		"2031-01-01T00:00:00Z", "2020-01-01T00:00:00Z"
	instant := func(s string) time.Time {
		at, err := time.Parse(time.RFC3339, s)
		require.NoError(t, err)
		return at
	}
	l := startedLog(t)
	assert.Nil(t, l.state.Sunset())
	assert.Nil(t, l.state.SunsetValue())

	inForce := func(want string) {
		t.Helper()
		require.NotNil(t, l.state.SunsetValue())
		assert.Equal(t, want, *l.state.SunsetValue())
		require.NotNil(t, l.state.Sunset())
		assert.True(t, l.state.Sunset().Equal(instant(want)))
	}
	l.apply(l.sunset(s2030), 0)
	inForce(s2030)
	l.apply(l.sunset(s2029), 0)
	inForce(s2029)
	l.apply(l.sunset(s2031), 0) // later, while the old one is in the future
	inForce(s2031)
	l.apply(l.sunset(""), 0) // cleared, likewise
	assert.Nil(t, l.state.Sunset())
	assert.Nil(t, l.state.SunsetValue())
	l.apply(l.sunset(s2028), 0)
	inForce(s2028)

	// One microsecond before the sunset it can still be loosened. At the
	// sunset itself it has passed.
	for name, value := range map[string]string{"later": s2030, "cleared": ""} {
		l.at = instant(s2028).Add(-time.Microsecond)
		_, err := l.try(l.sunset(value), 0)
		assert.NoError(t, err, name)
		for _, late := range []time.Duration{0, time.Microsecond, 24 * time.Hour} {
			l.at = instant(s2028).Add(late)
			next, err := l.try(l.sunset(value), 0)
			assert.ErrorIs(t, err, ErrSunsetChange, "%s, %s after it", name, late)
			assert.NotErrorIs(t, err, ErrRegistryEntry)
			assert.Nil(t, next)
		}
	}
	inForce(s2028)

	// Earlier is allowed even now that it has passed, and to a time long gone.
	l.apply(l.sunset(past), 0)
	inForce(past)
	_, err := l.try(l.sunset(s2028), 0)
	assert.ErrorIs(t, err, ErrSunsetChange, "a passed value that is later than the one in force")

	// The first one may name a time that has passed.
	fresh := startedLog(t)
	fresh.apply(fresh.sunset(past), 0)
	assert.Equal(t, past, *fresh.state.SunsetValue())
}

// An entry that would change nothing neither tightens nor loosens.
func TestSunsetEntryMustChangeSomething(t *testing.T) {
	l := startedLog(t)
	_, err := l.try(l.sunset(""), 0)
	assert.ErrorIs(t, err, ErrRegistryEntry, "clearing no sunset")
	l.apply(l.sunset("2030-01-01T00:00:00Z"), 0)
	_, err = l.try(l.sunset("2030-01-01T00:00:00Z"), 0)
	assert.ErrorIs(t, err, ErrRegistryEntry, "the value in force")
}

func TestRetireStrandingARecordIsRefused(t *testing.T) {
	l := startedLog(t)
	k2 := receiptSigner(t, 12)
	l.apply(l.add(KindReceiptKey, k2), 0) // seq 11

	// The next entry goes to seq 21, and k1 signed up to seq 17.
	for lastSeq, ok := range map[int64]bool{-1: false, 0: false, 16: false, 17: true, 18: true, 20: true, 21: false, 22: false} {
		next, err := l.try(l.retire(KindReceiptKey, l.k1, lastSeq), 17)
		if !ok {
			assert.ErrorIs(t, err, ErrRegistryEntry, "lastSeq %d", lastSeq)
			assert.Nil(t, next)
			continue
		}
		require.NoError(t, err, "lastSeq %d", lastSeq)
		n, valid := next.ReceiptKeyN(l.k1.DIDKey(), lastSeq)
		assert.True(t, valid)
		assert.Equal(t, int64(1), n)
		_, valid = next.ReceiptKeyN(l.k1.DIDKey(), lastSeq+1)
		assert.False(t, valid)
	}

	// A key that signed nothing may go with any lastSeq from 0.
	_, err := l.try(l.retire(KindReceiptKey, k2, -1), 0)
	assert.ErrorIs(t, err, ErrRegistryEntry)
	next, err := l.try(l.retire(KindReceiptKey, k2, 0), 0)
	require.NoError(t, err)
	_, valid := next.ReceiptKeyN(k2.DIDKey(), 12)
	assert.False(t, valid)
}

func TestRetireLeavesOneReceiptKey(t *testing.T) {
	l := startedLog(t)
	_, err := l.try(l.retire(KindReceiptKey, l.k1, 1), 1)
	assert.ErrorIs(t, err, ErrRegistryEntry, "the only receipt key")
	l.apply(l.add(KindCheckpointKey, receiptSigner(t, 13)), 0)
	_, err = l.try(l.retire(KindReceiptKey, l.k1, 1), 1)
	assert.ErrorIs(t, err, ErrRegistryEntry, "a checkpoint key signs no receipt")

	k2 := receiptSigner(t, 12)
	l.apply(l.add(KindReceiptKey, k2), 0)
	l.apply(l.retire(KindReceiptKey, l.k1, 1), 1)
	_, err = l.try(l.retire(KindReceiptKey, k2, 21), 21)
	assert.ErrorIs(t, err, ErrRegistryEntry, "the last one, after a retired one")

	// The last checkpoint key may go. It signs no record, so highestSigned has
	// no say.
	l.apply(l.retire(KindCheckpointKey, receiptSigner(t, 13), 5), 39)
}

func TestRetireNamesAKeyInForce(t *testing.T) {
	l := startedLog(t)
	k2, c1 := receiptSigner(t, 12), receiptSigner(t, 13)
	l.apply(l.add(KindReceiptKey, k2), 0)
	l.apply(l.add(KindCheckpointKey, c1), 0)
	l.apply(l.retire(KindReceiptKey, l.k1, 5), 5)
	r3 := rootSigner(t, 3)
	l.apply(l.add(KindRootKey, r3), 0)

	for name, e := range map[string]RegistryEntry{
		"a key nobody named":             l.retire(KindReceiptKey, receiptSigner(t, 99), 5),
		"a key retired before":           l.retire(KindReceiptKey, l.k1, 5),
		"a checkpoint key as receiptKey": l.retire(KindReceiptKey, c1, 5),
		"a receipt key as checkpointKey": l.retire(KindCheckpointKey, k2, 5),
		"a root as checkpointKey":        l.retire(KindCheckpointKey, r3, 40),
		"a root nobody named":            l.retire(KindRootKey, rootSigner(t, 99), 40),
	} {
		_, err := l.try(e, 0)
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
		assert.ErrorContains(t, err, "not in force", name)
	}
}

func TestRootChangeNeedsTwoRoots(t *testing.T) {
	l := startedLog(t)
	r3, stranger := rootSigner(t, 3), rootSigner(t, 99)
	e := l.add(KindRootKey, r3)
	for name, roots := range map[string][]didkey.Signer{
		"one signature":            {l.r1},
		"the same root twice":      {l.r1, l.r1},
		"a root and a stranger":    {l.r1, stranger},
		"a stranger and a root":    {stranger, l.r1},
		"a root and the one added": {l.r1, r3},
		"three signatures":         {l.r1, l.r2, r3},
	} {
		_, err := l.try(e, 0, roots...)
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
	}
	_, err := l.state.Next(&SignedEntry{Entry: e}, l.seq, l.at, l.held(0))
	assert.ErrorIs(t, err, ErrRegistryEntry, "no signature")

	// Both must verify, whichever comes first.
	for i := range 2 {
		s := l.signed(e)
		s.Sigs[i].Sig = l.signed(l.add(KindRootKey, stranger)).Sigs[i].Sig
		_, err := l.state.Next(s, l.seq, l.at, l.held(0))
		assert.ErrorIs(t, err, ErrRegistryEntry, "signature %d is over another entry", i)
	}
	l.apply(e, 0, l.r2, l.r1)

	// A retire is a root change too. The new root counts from the next entry on.
	_, err = l.try(l.retire(KindRootKey, l.r1, 11), 0, l.r2)
	assert.ErrorIs(t, err, ErrRegistryEntry)
	_, err = l.try(l.retire(KindRootKey, l.r1, 11), 0, l.r2, r3)
	assert.NoError(t, err)
}

func TestOrdinaryEntryTakesOneSignature(t *testing.T) {
	l := startedLog(t)
	c1 := receiptSigner(t, 13)
	l.apply(l.add(KindReceiptKey, receiptSigner(t, 12)), 0)
	l.apply(l.add(KindCheckpointKey, c1), 0)
	for name, e := range map[string]RegistryEntry{
		"pqSunset":                 l.sunset("2030-01-01T00:00:00Z"),
		"receiptKey":               l.add(KindReceiptKey, receiptSigner(t, 14)),
		"receiptKey, ML-DSA-87":    l.add(KindReceiptKey, rootSigner(t, 14)),
		"checkpointKey":            l.add(KindCheckpointKey, receiptSigner(t, 14)),
		"checkpointKey, ML-DSA-87": l.add(KindCheckpointKey, rootSigner(t, 14)),
		"a checkpointKey retire":   l.retire(KindCheckpointKey, c1, 5),
		"a receiptKey retire":      l.retire(KindReceiptKey, l.k1, 5),
	} {
		for _, root := range []didkey.Signer{l.r1, l.r2} {
			_, err := l.try(e, 0, root)
			assert.NoError(t, err, name)
		}
		_, err := l.try(e, 0, l.r1, l.r2)
		assert.ErrorIs(t, err, ErrRegistryEntry, "%s, two signatures", name)
		_, err = l.state.Next(&SignedEntry{Entry: e, Sigs: []RootSig{}}, l.seq, l.at, l.held(0))
		assert.ErrorIs(t, err, ErrRegistryEntry, "%s, no signature", name)
	}
}

// A thief who holds one root and the receipt key of a routine, public entry
// must not be able to make it an entry that the key vouches for itself, and put
// it before a sunset that has passed.
func TestRoutineAuthorizeCannotBecomeARecovery(t *testing.T) {
	l := startedLog(t)
	k2 := receiptSigner(t, 12)
	routine := l.signed(l.add(KindReceiptKey, k2), l.r1)
	_, err := l.state.Next(routine, l.seq, l.at, l.held(0))
	require.NoError(t, err)

	// The thief's own signature beside the honest one.
	upgraded := &SignedEntry{Entry: routine.Entry, Sigs: append(slices.Clone(routine.Sigs), l.signed(routine.Entry, l.r2).Sigs...)}
	_, err = l.state.Next(upgraded, l.seq, l.at, l.held(0))
	assert.ErrorIs(t, err, ErrRegistryEntry)
	assert.ErrorContains(t, err, "2 root signatures")

	// Under the kind of a recovery the honest signature is over another body.
	upgraded.Entry.Kind, upgraded.Entry.Value, upgraded.Entry.LastSeq = KindReceiptRecovery, ptr("2027-01-01T00:00:00Z"), ptr(int64(1))
	upgraded.Sigs[1] = l.signed(upgraded.Entry, l.r2).Sigs[0]
	_, err = l.state.Next(upgraded, l.seq, l.at, l.held(0))
	assert.ErrorIs(t, err, ErrRegistryEntry)
	assert.ErrorIs(t, err, ErrBadSignature)
}

func TestRecoveryNeedsTwoRoots(t *testing.T) {
	l := startedLog(t)
	r3, stranger, k2 := rootSigner(t, 3), rootSigner(t, 99), receiptSigner(t, 12)
	l.apply(l.add(KindRootKey, r3), 0)
	l.apply(l.retire(KindRootKey, l.r1, 11), 0)
	e := l.recovery(k2, l.head, l.at)
	for name, c := range map[string]struct {
		roots []didkey.Signer
		ok    bool
	}{
		"two roots":             {[]didkey.Signer{l.r2, r3}, true},
		"in the other order":    {[]didkey.Signer{r3, l.r2}, true},
		"one signature":         {[]didkey.Signer{l.r2}, false},
		"one root twice":        {[]didkey.Signer{l.r2, l.r2}, false},
		"a root and a stranger": {[]didkey.Signer{l.r2, stranger}, false},
		"a stranger and a root": {[]didkey.Signer{stranger, l.r2}, false},
		"a root and a retired":  {[]didkey.Signer{l.r2, l.r1}, false},
		"a root and the key":    {[]didkey.Signer{l.r2, k2}, false},
		"three signatures":      {[]didkey.Signer{l.r2, r3, stranger}, false},
	} {
		_, err := l.try(e, 0, c.roots...)
		if c.ok {
			assert.NoError(t, err, name)
		} else {
			assert.ErrorIs(t, err, ErrRegistryEntry, name)
		}
	}
	_, err := l.state.Next(&SignedEntry{Entry: e}, l.seq, l.at, l.held(0))
	assert.ErrorIs(t, err, ErrRegistryEntry, "no signature")
	for i := range 2 {
		s := l.signed(e, l.r2, r3)
		s.Sigs[i].Sig = l.signed(l.sunset("2030-01-01T00:00:00Z"), l.r2, r3).Sigs[i].Sig
		_, err := l.state.Next(s, l.seq, l.at, l.held(0))
		assert.ErrorIs(t, err, ErrRegistryEntry, "signature %d is over another entry", i)
	}
}

// Its lastSeq is the end of the log it was signed for and its value the time.
// Records that came since, or a place or time before them, make it void.
func TestRecoveryIsBoundToItsPlaceAndTime(t *testing.T) {
	l := startedLog(t)
	k2 := receiptSigner(t, 12)
	l.apply(l.sunset("2030-01-01T00:00:00Z"), 0) // seq 11, and the next entry goes to 21
	for _, c := range []struct {
		name          string
		lastSeq, head int64
		ok            bool
	}{
		{"signed for the log as it is", 18, 18, true},
		{"for the last entry, with no record since", 11, 11, true},
		{"a seq that was skipped", 20, 18, true},
		{"its own seq", 21, 18, false},
		{"a later seq", 22, 18, false},
		{"a record stored after lastSeq", 18, 19, false},
		{"lastSeq before the last entry", 10, 11, false},
		{"and a caller that says it holds less", 10, 0, false},
		{"lastSeq 0", 0, 11, false},
	} {
		s := l.signed(l.recovery(k2, c.lastSeq, l.at))
		next, err := l.state.Next(s, l.seq, l.at, Held{Head: c.head})
		if c.ok {
			assert.NoError(t, err, c.name)
			continue
		}
		assert.ErrorIs(t, err, ErrRegistryEntry, c.name)
		assert.Nil(t, next, c.name)
	}

	s := l.signed(l.recovery(k2, 18, l.at))
	for off, ok := range map[time.Duration]bool{0: true, time.Microsecond: true, 24 * time.Hour: true,
		-time.Microsecond: false, -time.Second: false, -59 * time.Minute: false} {
		_, err := l.state.Next(s, l.seq, l.at.Add(off), Held{Head: 18})
		if ok {
			assert.NoError(t, err, "%s after it was signed", off)
		} else {
			assert.ErrorIs(t, err, ErrRegistryEntry, "%s after it was signed", off)
		}
	}
}

func TestRecoveryReplacesEveryReceiptKey(t *testing.T) {
	l := startedLog(t)
	k2, k3, k4, c1, r3 := receiptSigner(t, 12), receiptSigner(t, 13), receiptSigner(t, 14), receiptSigner(t, 15), rootSigner(t, 3)
	l.apply(l.add(KindReceiptKey, k2), 0)         // seq 11
	l.apply(l.retire(KindReceiptKey, l.k1, 5), 5) // seq 21
	l.apply(l.add(KindReceiptKey, k3), 0)         // seq 31
	l.apply(l.add(KindCheckpointKey, c1), 0)      // seq 41
	l.apply(l.add(KindRootKey, r3), 0)            // seq 51
	require.Equal(t, int64(61), l.apply(l.recovery(k4, 57, l.at), 0))

	for _, c := range []struct {
		name string
		key  didkey.Signer
		seq  int64
		n    int64 // 0 when it is not valid
	}{
		{"k2 up to lastSeq", k2, 57, 2},
		{"k2 above it", k2, 58, 0},
		{"k3 up to lastSeq", k3, 57, 4},
		{"k3 above it", k3, 58, 0},
		{"k1 keeps the end it had", l.k1, 5, 1},
		{"k1 is not revived", l.k1, 6, 0},
		{"the new key at the entry", k4, 61, 0},
		{"the new key after it", k4, 62, 7},
	} {
		n, ok := l.state.ReceiptKeyN(c.key.DIDKey(), c.seq)
		assert.Equal(t, c.n, n, c.name)
		assert.Equal(t, c.n != 0, ok, c.name)
	}

	// Other keys are as they were. The new one is a receipt key like any other.
	_, err := l.try(l.retire(KindCheckpointKey, c1, 50), 0)
	assert.NoError(t, err)
	_, err = l.try(l.add(KindRootKey, rootSigner(t, 4)), 0, l.r1, r3)
	assert.NoError(t, err)
	_, err = l.try(l.retire(KindReceiptKey, k2, 57), 57)
	assert.ErrorIs(t, err, ErrRegistryEntry, "retired already")
	_, err = l.try(l.retire(KindReceiptKey, k4, 61), 61)
	assert.ErrorIs(t, err, ErrRegistryEntry, "the only one in force")
	l.apply(l.add(KindReceiptKey, receiptSigner(t, 16)), 0)
	l.apply(l.retire(KindReceiptKey, k4, 71), 71)
	l.apply(l.recovery(receiptSigner(t, 17), l.head, l.at), 0)
}

func TestRecoveryNamesANewKey(t *testing.T) {
	l := startedLog(t)
	k2, c1, r3 := receiptSigner(t, 12), receiptSigner(t, 13), rootSigner(t, 3)
	l.apply(l.add(KindReceiptKey, k2), 0)
	l.apply(l.add(KindCheckpointKey, c1), 0)
	l.apply(l.add(KindRootKey, r3), 0)
	l.apply(l.retire(KindReceiptKey, l.k1, 5), 5)
	for name, key := range map[string]didkey.Signer{
		"the key in force": k2, "a retired one": l.k1, "a checkpoint key": c1, "a root": r3,
	} {
		_, err := l.try(l.recovery(key, l.head, l.at), 0)
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
		assert.ErrorContains(t, err, "named", name)
	}
	for _, key := range []didkey.Signer{receiptSigner(t, 14), rootSigner(t, 14)} {
		next, err := l.try(l.recovery(key, l.head, l.at), 0)
		require.NoError(t, err, key.Algorithm())
		for _, kind := range []string{KindReceiptKey, KindCheckpointKey} {
			after := *l
			after.state, after.head, after.seq, after.at = next, l.seq, l.seq+10, l.at.Add(time.Hour)
			_, err = after.try(after.add(kind, key), 0)
			assert.ErrorIs(t, err, ErrRegistryEntry, "the recovery named it")
		}
	}
}

func TestEntryNeedsARootsSignatureOverIt(t *testing.T) {
	l := startedLog(t)
	e := l.sunset("2030-01-01T00:00:00Z")
	good := l.signed(e)
	msg, err := json.Marshal(e)
	require.NoError(t, err)
	under := func(s didkey.Signer, domain string) SignedEntry {
		sig, err := s.SignDomain(context.Background(), domain, msg)
		require.NoError(t, err)
		return SignedEntry{Entry: e, Sigs: []RootSig{{Root: s.DIDKey(), Sig: sig}}}
	}
	other := l.sunset("2031-01-01T00:00:00Z")

	for name, s := range map[string]SignedEntry{
		"a stranger's":               *l.signed(e, rootSigner(t, 99)),
		"the receipt key's":          *l.signed(e, l.k1),
		"a stranger's, named a root": {Entry: e, Sigs: []RootSig{{Root: l.r1.DIDKey(), Sig: l.signed(e, rootSigner(t, 99)).Sigs[0].Sig}}},
		"another root's":             {Entry: e, Sigs: []RootSig{{Root: l.r2.DIDKey(), Sig: good.Sigs[0].Sig}}},
		"for another purpose":        under(l.r1, didkey.DomainReceipt),
		"over another entry":         {Entry: other, Sigs: good.Sigs},
		"with a line break":          {Entry: e, Sigs: []RootSig{{Root: l.r1.DIDKey(), Sig: good.Sigs[0].Sig + "\n"}}},
		"missing":                    {Entry: e, Sigs: []RootSig{{Root: l.r1.DIDKey()}}},
		"by nobody":                  {Entry: e, Sigs: []RootSig{{Sig: good.Sigs[0].Sig}}},
	} {
		next, err := l.state.Next(&s, l.seq, l.at, l.held(0))
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
		assert.Nil(t, next, name)
	}
	_, err = l.state.Next(good, l.seq, l.at, l.held(0))
	assert.NoError(t, err)
}

func TestRetiredRootSignsNothingLater(t *testing.T) {
	l := startedLog(t)
	r3, r4 := rootSigner(t, 3), rootSigner(t, 4)
	l.apply(l.add(KindRootKey, r3), 0)
	l.apply(l.sunset("2030-01-01T00:00:00Z"), 0, r3) // the added root signs alone

	// It signs its own retire, being in force until after it. Its pin, open to
	// this day, no longer counts then.
	l.apply(l.retire(KindRootKey, l.r1, 20), 0, l.r1, l.r2)
	_, err := l.try(l.sunset("2029-01-01T00:00:00Z"), 0, l.r1)
	assert.ErrorIs(t, err, ErrRegistryEntry, "a pinned root the log retired")
	_, err = l.try(l.add(KindRootKey, r4), 0, l.r1, l.r2)
	assert.ErrorIs(t, err, ErrRegistryEntry, "beside a root in force")

	// The same for one the log had added.
	l.apply(l.add(KindRootKey, r4), 0, l.r2, r3)
	l.apply(l.retire(KindRootKey, r3, 50), 0, l.r2, r3)
	_, err = l.try(l.sunset("2029-01-01T00:00:00Z"), 0, r3)
	assert.ErrorIs(t, err, ErrRegistryEntry)
	_, err = l.try(l.sunset("2029-01-01T00:00:00Z"), 0, r4)
	assert.NoError(t, err)
}

func TestTwoRootsStayInForce(t *testing.T) {
	l := startedLog(t)
	r3 := rootSigner(t, 3)
	_, err := l.try(l.retire(KindRootKey, l.r1, 5), 0)
	assert.ErrorIs(t, err, ErrRegistryEntry, "one root would be left")
	l.apply(l.add(KindRootKey, r3), 0)
	l.apply(l.retire(KindRootKey, l.r1, 11), 0)
	_, err = l.try(l.retire(KindRootKey, r3, 21), 0, l.r2, r3)
	assert.ErrorIs(t, err, ErrRegistryEntry, "r2 alone would be left: r1's open pin does not count")

	// A root that is pinned and added by the log is one root.
	l = startedLog(t)
	l.apply(l.add(KindRootKey, l.r2), 0)
	_, err = l.try(l.retire(KindRootKey, l.r1, 11), 0)
	assert.ErrorIs(t, err, ErrRegistryEntry)

	// A root whose window ends here, or has not begun, can't sign the next entry.
	r1, r2 := RootPin{Key: rootSigner(t, 1).DIDKey(), FromN: 1}, RootPin{Key: rootSigner(t, 2).DIDKey(), FromN: 1}
	l = startedLog(t, r1, r2, RootPin{Key: r3.DIDKey(), FromN: 4})
	_, err = l.try(l.retire(KindRootKey, l.r1, 5), 0)
	assert.ErrorIs(t, err, ErrRegistryEntry, "r3 is in force from entry 4 on, and entry 3 comes next")
	l.apply(l.sunset("2030-01-01T00:00:00Z"), 0)
	_, err = l.try(l.retire(KindRootKey, l.r1, 11), 0)
	assert.NoError(t, err)
}

// A root's lastSeq covers the entries it signed, as a receipt key's covers its
// receipts. The state knows them, so highestSigned has no say.
func TestRootRetireCoversTheEntriesItSigned(t *testing.T) {
	l := startedLog(t)
	l.apply(l.add(KindRootKey, rootSigner(t, 3)), 0)               // seq 11, signed by r1 and r2
	l.apply(l.sunset("2030-01-01T00:00:00Z"), 0, l.r1)             // seq 21
	l.apply(l.sunset("2029-01-01T00:00:00Z"), 0, rootSigner(t, 3)) // seq 31
	for lastSeq, ok := range map[int64]bool{0: false, 20: false, 21: true, 40: true, 41: false} {
		for _, highest := range []int64{0, 39} {
			_, err := l.try(l.retire(KindRootKey, l.r1, lastSeq), highest)
			if ok {
				assert.NoError(t, err, "lastSeq %d", lastSeq)
			} else {
				assert.ErrorIs(t, err, ErrRegistryEntry, "lastSeq %d", lastSeq)
			}
		}
	}
	_, err := l.try(l.retire(KindRootKey, l.r2, 10), 0)
	assert.ErrorIs(t, err, ErrRegistryEntry, "the second signature counts as well")
}

func TestPinWindowAndHash(t *testing.T) {
	key := func(first byte) string { return rootSigner(t, first).DIDKey() }
	open := startedLog(t)
	assert.True(t, open.state.PinsReached(), "no window is closed")
	e2 := open.sunset("2030-01-01T00:00:00Z")

	// The window's ends belong to it.
	l := startedLog(t, RootPin{Key: key(1), FromN: 1, ToN: 2, HashAtToN: e2.Hash()}, RootPin{Key: key(2), FromN: 3})
	assert.False(t, l.state.PinsReached())
	_, err := l.try(l.sunset("2030-01-01T00:00:00Z"), 0, l.r2)
	assert.ErrorIs(t, err, ErrRegistryEntry, "r2's window has not begun")
	l.apply(l.sunset("2030-01-01T00:00:00Z"), 0, l.r1)
	assert.True(t, l.state.PinsReached())
	_, err = l.try(l.sunset("2029-01-01T00:00:00Z"), 0, l.r1)
	assert.ErrorIs(t, err, ErrRegistryEntry, "r1's window is over")
	l.apply(l.sunset("2029-01-01T00:00:00Z"), 0, l.r2)
	assert.True(t, l.state.PinsReached(), "the log went past every window")

	// At toN the entry must be the pinned one, whoever signs it.
	l = startedLog(t, RootPin{Key: key(1), FromN: 1, ToN: 2, HashAtToN: e2.Hash()}, RootPin{Key: key(2), FromN: 1})
	for _, root := range []didkey.Signer{l.r1, l.r2} {
		_, err = l.try(l.sunset("2031-01-01T00:00:00Z"), 0, root)
		assert.ErrorIs(t, err, ErrRegistryEntry)
		_, err = l.try(l.sunset("2030-01-01T00:00:00Z"), 0, root)
		assert.NoError(t, err)
	}

	// Every window has to be reached, not one of them.
	l = startedLog(t, RootPin{Key: key(1), FromN: 1, ToN: 1, HashAtToN: open.entryOne().Hash()},
		RootPin{Key: key(2), FromN: 1, ToN: 2, HashAtToN: e2.Hash()})
	assert.False(t, l.state.PinsReached())
	l.apply(l.sunset("2030-01-01T00:00:00Z"), 0, l.r2)
	assert.True(t, l.state.PinsReached())
}

// entryOne is the first entry every startedLog begins with.
func (l *registryLog) entryOne() *RegistryEntry {
	e := emptyLog(l.t).add(KindReceiptKey, l.k1)
	return &e
}

// A pin's end closes a root that the log added as well: otherwise a stolen one
// could not be shut out of a new mirror. Its beginning does not take away what
// the log gave.
func TestClosedPinEndsARootTheLogAdded(t *testing.T) {
	r3 := rootSigner(t, 3)
	plain := startedLog(t)
	add := plain.add(KindRootKey, r3)
	pins := func(p RootPin) []RootPin {
		return []RootPin{{Key: plain.r1.DIDKey(), FromN: 1}, {Key: plain.r2.DIDKey(), FromN: 1}, p}
	}
	l := startedLog(t, pins(RootPin{Key: r3.DIDKey(), FromN: 1, ToN: 2, HashAtToN: add.Hash()})...)
	l.apply(add, 0)
	_, err := l.try(l.sunset("2030-01-01T00:00:00Z"), 0, r3)
	assert.ErrorIs(t, err, ErrRegistryEntry)

	l = startedLog(t, pins(RootPin{Key: r3.DIDKey(), FromN: 9})...)
	l.apply(add, 0)
	_, err = l.try(l.sunset("2030-01-01T00:00:00Z"), 0, r3)
	assert.NoError(t, err)
}

// A closed window must cover the entry that retires its root: a retire names a
// key in force, so a mirror whose pin ends earlier refuses it.
func TestPinThatEndsBeforeTheRetireRefusesIt(t *testing.T) {
	r3 := rootSigner(t, 3)
	plain := startedLog(t)
	add := plain.add(KindRootKey, r3)
	plain.apply(add, 0)
	retire := plain.retire(KindRootKey, plain.r1, 11)
	for toN, hash := range map[int64]string{2: add.Hash(), 3: retire.Hash()} {
		l := startedLog(t, RootPin{Key: plain.r1.DIDKey(), FromN: 1, ToN: toN, HashAtToN: hash}, RootPin{Key: plain.r2.DIDKey(), FromN: 1})
		l.apply(add, 0)
		_, err := l.try(retire, 0, l.r2, r3)
		if toN == 2 {
			assert.ErrorIs(t, err, ErrRegistryEntry)
		} else {
			assert.NoError(t, err)
		}
	}
}

func TestChainAndNumbering(t *testing.T) {
	l := startedLog(t)
	first := l.entryOne()
	assert.Equal(t, first.Hash(), l.state.Hash())
	base := func() RegistryEntry { return l.sunset("2030-01-01T00:00:00Z") }
	for name, edit := range map[string]func(*RegistryEntry){
		"gap":                          func(e *RegistryEntry) { e.N = 3 },
		"repeat":                       func(e *RegistryEntry) { e.N = 1 },
		"zero":                         func(e *RegistryEntry) { e.N = 0 },
		"wrong prev":                   func(e *RegistryEntry) { e.Prev = base().Prev[1:] + "A" },
		"no prev":                      func(e *RegistryEntry) { e.Prev = "" },
		"another network":              func(e *RegistryEntry) { e.Network = "const1" },
		"no network, as a genesis has": func(e *RegistryEntry) { e.Network = "" },
	} {
		e := base()
		edit(&e)
		_, err := l.try(e, 0)
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
		assert.NotErrorIs(t, err, ErrNetwork, name)
	}

	assert.Equal(t, int64(1), l.state.N())
	second := base()
	l.apply(second, 0)
	assert.Equal(t, int64(2), l.state.N())
	assert.Equal(t, second.Hash(), l.state.Hash())
	for n, want := range map[int64]string{1: first.Hash(), 2: second.Hash()} {
		got, ok := l.state.HashAt(n)
		assert.True(t, ok)
		assert.Equal(t, want, got)
	}
	for _, n := range []int64{-1, 0, 3} {
		got, ok := l.state.HashAt(n)
		assert.False(t, ok, "entry %d", n)
		assert.Empty(t, got)
	}

	empty := emptyLog(t)
	assert.Zero(t, empty.state.N())
	assert.Empty(t, empty.state.Hash())
	e := empty.add(KindReceiptKey, empty.k1)
	e.Prev = first.Hash()
	_, err := empty.try(e, 0)
	assert.ErrorIs(t, err, ErrRegistryEntry, "the first entry has no predecessor")
}

// Every record's seq is above the highest one the store holds, entry or not.
func TestEntrySeqIsAboveTheStoresHead(t *testing.T) {
	l := startedLog(t)
	e := l.signed(l.sunset("2030-01-01T00:00:00Z"))
	for head, ok := range map[int64]bool{0: true, 1: true, 10: true, 11: false, 12: false} {
		next, err := l.state.Next(e, 11, l.at, Held{Head: head})
		if ok {
			assert.NoError(t, err, "head %d", head)
		} else {
			assert.ErrorIs(t, err, ErrRegistryEntry, "head %d", head)
			assert.Nil(t, next, "head %d", head)
		}
	}
}

// The state is folded in the log's order. Were a time to go back, a sunset that
// has passed could be loosened.
func TestEntriesMoveForward(t *testing.T) {
	l := startedLog(t) // entry 1 at seq 1
	last := l.at.Add(-time.Hour)
	e := l.signed(l.sunset("2030-01-01T00:00:00Z"))
	for _, seq := range []int64{-1, 0, 1} {
		_, err := l.state.Next(e, seq, l.at, l.held(0))
		assert.ErrorIs(t, err, ErrRegistryEntry, "seq %d", seq)
	}
	_, err := l.state.Next(e, 2, l.at, l.held(0))
	assert.NoError(t, err)
	for _, at := range []time.Time{{}, last.Add(-time.Microsecond), last} {
		_, err := l.state.Next(e, 2, at, l.held(0))
		assert.ErrorIs(t, err, ErrCreatedAtOrder, at)
	}
	_, err = l.state.Next(e, 2, last.Add(time.Microsecond), l.held(0))
	assert.NoError(t, err)

	empty := emptyLog(t)
	_, err = empty.state.Next(empty.signed(empty.add(KindReceiptKey, empty.k1)), 0, empty.at, empty.held(0))
	assert.ErrorIs(t, err, ErrRegistryEntry, "a record's seq starts at 1")
}

// The line and its receipt carry whole microseconds. An entry judged at any
// other time would be written as a line that no reader takes.
func TestNextRefusesATimeNoLineCarries(t *testing.T) {
	l := startedLog(t)
	e := l.signed(l.sunset("2030-01-01T00:00:00Z"))
	for name, at := range map[string]time.Time{
		"one nanosecond over":   l.at.Add(time.Nanosecond),
		"one short of the next": l.at.Add(999 * time.Nanosecond),
		"a year of five digits": time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		next, err := l.state.Next(e, l.seq, at, l.held(0))
		require.Error(t, err, name)
		assert.Nil(t, next, name)
		for _, verdict := range []error{ErrRegistryEntry, ErrSunsetChange, ErrCreatedAtOrder, ErrCreatedAtFormat} {
			assert.NotErrorIs(t, err, verdict, "%s: the caller's mistake says nothing about the entry", name)
		}
	}
	_, err := l.state.Next(e, l.seq, l.at.Add(time.Microsecond).In(time.FixedZone("", 3600)), l.held(0))
	assert.NoError(t, err)
}

func TestKeyNamedTwice(t *testing.T) {
	l := startedLog(t)
	k2, c1, r3 := receiptSigner(t, 12), receiptSigner(t, 13), rootSigner(t, 3)
	l.apply(l.add(KindReceiptKey, k2), 0)
	l.apply(l.add(KindCheckpointKey, c1), 0)
	l.apply(l.add(KindRootKey, r3), 0)
	l.apply(l.retire(KindReceiptKey, l.k1, 5), 5)
	l.apply(l.retire(KindRootKey, l.r1, 41), 0, l.r1, l.r2)

	for name, e := range map[string]RegistryEntry{
		"a receipt key in force":              l.add(KindReceiptKey, k2),
		"a retired receipt key":               l.add(KindReceiptKey, l.k1),
		"a receipt key as checkpoint key":     l.add(KindCheckpointKey, k2),
		"a checkpoint key as receipt key":     l.add(KindReceiptKey, c1),
		"a root in force that an entry added": l.add(KindRootKey, r3),
		"a root as receipt key":               l.add(KindReceiptKey, r3),
		"a pinned root that an entry retired": l.add(KindRootKey, l.r1),
	} {
		_, err := l.try(e, 0, l.rootsFor(e, r3)...)
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
		assert.ErrorContains(t, err, "named", name)
	}
}

// rootsFor are roots in force once r1 is retired.
func (l *registryLog) rootsFor(e RegistryEntry, second didkey.Signer) []didkey.Signer {
	if e.Kind == KindRootKey {
		return []didkey.Signer{l.r2, second}
	}
	return []didkey.Signer{l.r2}
}

// Pins are each reader's own. Two readers whose pins differ only by a root that
// the log uses for something else, or adds itself, come to the same state.
func TestPinsDoNotChangeWhatAKeyMayBe(t *testing.T) {
	few := startedLog(t)
	r3, r4, r5 := rootSigner(t, 3), rootSigner(t, 4), rootSigner(t, 5)
	pin := func(s didkey.Signer) RootPin { return RootPin{Key: s.DIDKey(), FromN: 1} }
	more := startedLog(t, pin(few.r1), pin(few.r2), pin(r3), pin(r4), pin(r5))
	for _, build := range []func(*registryLog) RegistryEntry{
		func(l *registryLog) RegistryEntry { return l.add(KindReceiptKey, r3) },
		func(l *registryLog) RegistryEntry { return l.add(KindCheckpointKey, r4) },
		func(l *registryLog) RegistryEntry { return l.add(KindRootKey, r5) },
		func(l *registryLog) RegistryEntry { return l.retire(KindReceiptKey, l.k1, 5) },
		func(l *registryLog) RegistryEntry { return l.retire(KindCheckpointKey, r4, 5) },
	} {
		few.apply(build(few), 0)
		more.apply(build(more), 0)
		assert.Equal(t, few.state.Hash(), more.state.Hash())
	}
	for _, l := range []*registryLog{few, more} {
		n, ok := l.state.ReceiptKeyN(r3.DIDKey(), 100)
		assert.True(t, ok)
		assert.Equal(t, int64(2), n)
		_, ok = l.state.ReceiptKeyN(l.k1.DIDKey(), 100)
		assert.False(t, ok)
		n, err := l.state.VerifyOperationReceipt(opLine(t, 100, nil, r3))
		assert.NoError(t, err)
		assert.Equal(t, int64(2), n)
		for name, key := range map[string]didkey.Signer{"named before": r3, "retired before": r4} {
			_, err := l.try(l.add(KindRootKey, key), 0)
			assert.ErrorIs(t, err, ErrRegistryEntry, name)
		}
	}
}

func TestFieldsPerKind(t *testing.T) {
	l := startedLog(t)
	k2, r3 := receiptSigner(t, 12), rootSigner(t, 3)
	_, classical := generateTestKey(t)
	const s = "2030-01-01T00:00:00Z"
	changed := func(e RegistryEntry, edit func(*RegistryEntry)) RegistryEntry {
		edit(&e)
		return e
	}
	cases := map[string]RegistryEntry{
		"no kind":               changed(l.sunset(s), func(e *RegistryEntry) { e.Kind = "" }),
		"unknown kind":          changed(l.sunset(s), func(e *RegistryEntry) { e.Kind = "freeze" }),
		"kind in another case":  changed(l.sunset(s), func(e *RegistryEntry) { e.Kind = "pqsunset" }),
		"pqSunset with key":     changed(l.sunset(s), func(e *RegistryEntry) { e.Key = ptr(k2.DIDKey()) }),
		"pqSunset with lastSeq": changed(l.sunset(s), func(e *RegistryEntry) { e.LastSeq = ptr(int64(1)) }),
		"rootKey, ML-DSA-65":    l.add(KindRootKey, k2),
	}
	for _, value := range []string{"", "none", "2030-01-01", "2030-01-01T00:00:00", "2030-01-01T00:00:00z", "2030-01-01t00:00:00Z",
		"2030-01-01T00:00:00+00:00", "2030-01-01T00:00:00.0Z", "2030-01-01T00:00:00.000000Z", "2030-01-01T00:00:00,5Z",
		"2030-01-01T24:00:00Z", "2030-02-30T00:00:00Z", "2030-01-01T00:00:60Z", "2030-01-01T0:00:00Z", " 2030-01-01T00:00:00Z",
		"2030-01-01T00:00:00Z\n", "12030-01-01T00:00:00Z"} {
		cases["pqSunset value "+value] = changed(l.sunset(s), func(e *RegistryEntry) { e.Value = &value })
	}
	recovery := func(edit func(*RegistryEntry)) RegistryEntry { return changed(l.recovery(k2, l.head, l.at), edit) }
	_, err := l.try(recovery(func(*RegistryEntry) {}), 0)
	require.NoError(t, err)
	cases["receiptRecovery without value"] = recovery(func(e *RegistryEntry) { e.Value = nil })
	cases["receiptRecovery without key"] = recovery(func(e *RegistryEntry) { e.Key = nil })
	cases["receiptRecovery without lastSeq"] = recovery(func(e *RegistryEntry) { e.LastSeq = nil })
	cases["receiptRecovery, P-256"] = recovery(func(e *RegistryEntry) { e.Key = &classical })
	cases["receiptRecovery, ML-DSA-44"] = recovery(func(e *RegistryEntry) { e.Key = ptr(mldsa44Key(t)) })
	cases["receiptRecovery, a createdAt as value"] = recovery(func(e *RegistryEntry) { e.Value = ptr(FormatCreatedAt(l.at)) })
	for kind, key := range map[string]didkey.Signer{KindReceiptKey: k2, KindCheckpointKey: k2, KindRootKey: r3} {
		cases[kind+" without key"] = changed(l.add(kind, key), func(e *RegistryEntry) { e.Key = nil })
		cases[kind+" with value"] = changed(l.add(kind, key), func(e *RegistryEntry) { e.Value = ptr(s) })
		cases[kind+", P-256"] = changed(l.add(kind, key), func(e *RegistryEntry) { e.Key = &classical })
		cases[kind+", ML-DSA-44"] = changed(l.add(kind, key), func(e *RegistryEntry) { e.Key = ptr(mldsa44Key(t)) })
		cases[kind+", no did:key"] = changed(l.add(kind, key), func(e *RegistryEntry) { e.Key = ptr("did:dimo:avis") })
		cases[kind+", empty key"] = changed(l.add(kind, key), func(e *RegistryEntry) { e.Key = ptr("") })
	}
	for name, e := range cases {
		next, err := l.try(e, 0)
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
		assert.Nil(t, next, name)

		// No root is asked to sign what no log can hold.
		signed, err := SignEntry(context.Background(), e, l.r1, l.r2)
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
		assert.Nil(t, signed, name)
	}

	// What an entry says is quoted in the log and the rejection, so it is cut.
	_, err = l.try(changed(l.sunset(s), func(e *RegistryEntry) { e.Kind = strings.Repeat("x", 1<<16) }), 0)
	require.ErrorIs(t, err, ErrRegistryEntry)
	assert.Less(t, len(err.Error()), 300)
}

func TestFirstEntryIsAReceiptKey(t *testing.T) {
	l := emptyLog(t)
	for name, e := range map[string]RegistryEntry{
		"pqSunset":            l.sunset("2030-01-01T00:00:00Z"),
		"checkpointKey":       l.add(KindCheckpointKey, l.k1),
		"rootKey":             l.add(KindRootKey, rootSigner(t, 3)),
		"a receiptKey retire": l.retire(KindReceiptKey, l.k1, 0),
		"a receiptRecovery":   l.recovery(l.k1, 0, l.at),
	} {
		_, err := l.try(e, 0)
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
	}
	_, err := SignEntry(context.Background(), l.recovery(l.k1, 0, l.at), l.r1, l.r2)
	assert.ErrorIs(t, err, ErrRegistryEntry, "nor is it signed")
	l.apply(l.add(KindReceiptKey, l.k1), 0)
	assert.Equal(t, int64(1), l.state.N())
}

// Next returns a new state. What it is given, what it returned before, and
// what a caller does with a value it read all leave a state as it was.
func TestStatesDoNotShare(t *testing.T) {
	l := startedLog(t)
	l.apply(l.add(KindReceiptKey, receiptSigner(t, 12)), 0)
	l.apply(l.add(KindReceiptKey, receiptSigner(t, 13)), 0) // three entries, in an array that has room for a fourth
	before := l.state
	e := l.sunset("2030-01-01T00:00:00Z")
	signed := l.signed(e)
	a, err := before.Next(signed, l.seq, l.at, l.held(0))
	require.NoError(t, err)
	b, err := l.try(l.retire(KindReceiptKey, l.k1, 5), 5)
	require.NoError(t, err)

	assert.Equal(t, int64(3), before.N())
	assert.Nil(t, before.Sunset())
	_, ok := before.ReceiptKeyN(l.k1.DIDKey(), 100)
	assert.True(t, ok)
	_, ok = a.ReceiptKeyN(l.k1.DIDKey(), 100)
	assert.True(t, ok)
	_, ok = b.ReceiptKeyN(l.k1.DIDKey(), 100)
	assert.False(t, ok)
	assert.Nil(t, b.Sunset())
	assert.Equal(t, e.Hash(), a.Hash())
	assert.NotEqual(t, a.Hash(), b.Hash())

	*signed.Entry.Value = "2040-01-01T00:00:00Z"
	*a.SunsetValue() = "2041-01-01T00:00:00Z"
	*a.Sunset() = time.Now()
	assert.Equal(t, "2030-01-01T00:00:00Z", *a.SunsetValue())
	assert.True(t, a.Sunset().Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)))
}

var errBrokenSigner = errors.New("the KMS is down")

type brokenSigner struct{ didkey.Signer }

func (brokenSigner) SignDomain(context.Context, string, []byte) (string, error) {
	return "", errBrokenSigner
}

func TestSignEntry(t *testing.T) {
	ctx := context.Background()
	l := startedLog(t)
	s, err := SignEntry(ctx, l.sunset("2030-01-01T00:00:00Z"), l.r1)
	require.NoError(t, err)
	assert.Equal(t, l.r1.DIDKey(), s.Sigs[0].Root)
	next, err := l.state.Next(s, l.seq, l.at, l.held(0))
	require.NoError(t, err)
	assert.Equal(t, "2030-01-01T00:00:00Z", *next.SunsetValue())

	// The second root signs the same entry apart from the first one.
	e := l.add(KindRootKey, rootSigner(t, 3))
	s, err = SignEntry(ctx, e, l.r1)
	require.NoError(t, err)
	cosign, err := SignEntry(ctx, e, l.r2)
	require.NoError(t, err)
	s.Sigs = append(s.Sigs, cosign.Sigs...)
	_, err = l.state.Next(s, l.seq, l.at, l.held(0))
	assert.NoError(t, err)
	both, err := SignEntry(ctx, e, l.r1, l.r2)
	require.NoError(t, err)
	_, err = l.state.Next(both, l.seq, l.at, l.held(0))
	assert.NoError(t, err)

	// What no log could hold is not signed: bringing the roots together again
	// is expensive.
	for name, edit := range map[string]func(*RegistryEntry){
		"n 0":                   func(e *RegistryEntry) { e.N = 0 },
		"a negative n":          func(e *RegistryEntry) { e.N = -1 },
		"no network":            func(e *RegistryEntry) { e.Network = "" },
		"a malformed network":   func(e *RegistryEntry) { e.Network = "Prod" },
		"a negative lastSeq":    func(e *RegistryEntry) { e.LastSeq = ptr(int64(-1)) },
		"no prev":               func(e *RegistryEntry) { e.Prev = "" },
		"a prev that is short":  func(e *RegistryEntry) { e.Prev = "AAEC" },
		"a prev on the first":   func(e *RegistryEntry) { e.N = 1 },
		"a prev not in base64":  func(e *RegistryEntry) { e.Prev = strings.Repeat("!", 43) },
		"a prev with bits over": func(e *RegistryEntry) { e.Prev = strings.Repeat("A", 42) + "B" },
	} {
		bad := e
		edit(&bad)
		signed, err := SignEntry(ctx, bad, l.r1)
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
		assert.Nil(t, signed, name)
	}
	for name, good := range map[string]RegistryEntry{
		"the first entry": *l.entryOne(),
		"lastSeq 0":       l.retire(KindReceiptKey, l.k1, 0),
		"a recovery":      l.recovery(receiptSigner(t, 12), 1, l.at),
	} {
		_, err := SignEntry(ctx, good, l.r1, l.r2)
		assert.NoError(t, err, name)
	}

	_, err = SignEntry(ctx, e)
	assert.Error(t, err, "nobody signs")
	_, err = SignEntry(ctx, e, l.r1, l.k1)
	assert.Error(t, err, "an ML-DSA-65 key is no root")
	_, err = SignEntry(ctx, e, brokenSigner{l.r1})
	assert.ErrorIs(t, err, errBrokenSigner)
}

func TestDecodeSignedEntries(t *testing.T) {
	l := startedLog(t)
	list := []SignedEntry{*l.signed(*l.entryOne()), *l.signed(l.add(KindRootKey, rootSigner(t, 3)))}
	raw, err := json.Marshal(list)
	require.NoError(t, err)
	got, err := DecodeSignedEntries(raw)
	require.NoError(t, err)
	assert.Equal(t, list, got)

	// A chart renders the list with its keys sorted and white space of its own.
	var loose any
	require.NoError(t, json.Unmarshal(raw, &loose))
	sorted, err := json.MarshalIndent(loose, "", "  ")
	require.NoError(t, err)
	require.NotEqual(t, raw, sorted)
	got, err = DecodeSignedEntries(sorted)
	require.NoError(t, err)
	assert.Equal(t, list, got)

	got, err = DecodeSignedEntries([]byte(" [] "))
	require.NoError(t, err, "a new network's list")
	assert.Empty(t, got)

	one := `[{"entry":{"n":1,"network":"prod","prev":"","kind":"pqSunset","value":null,"key":null,"lastSeq":null},"sigs":[{"root":"r","sig":"s"}]}]`
	_, err = DecodeSignedEntries([]byte(one))
	require.NoError(t, err)
	for name, c := range map[string][2]string{
		"unknown field":            {`"n":1`, `"n":1,"note":"x"`},
		"wrong case":               {`"value"`, `"Value"`},
		"duplicate":                {`"key":null`, `"key":null,"key":null`},
		"unknown beside entry":     {`"sigs"`, `"seq":1,"sigs"`},
		"unknown in a signature":   {`"root":"r"`, `"root":"r","alg":"ML-DSA-87"`},
		"duplicate in a signature": {`"root":"r"`, `"root":"q","root":"r"`},
	} {
		text := strings.Replace(one, c[0], c[1], 1)
		require.NotEqual(t, one, text, name)
		_, err := DecodeSignedEntries([]byte(text))
		assert.ErrorIs(t, err, ErrUnknownField, name)
	}
	for name, text := range map[string]string{
		"a field left out":     strings.Replace(one, `"value":null,`, ``, 1),
		"null for a number":    strings.Replace(one, `"n":1`, `"n":null`, 1),
		"null for a text":      strings.Replace(one, `"prev":""`, `"prev":null`, 1),
		"a fraction":           strings.Replace(one, `"n":1`, `"n":1.0`, 1),
		"no signatures at all": strings.Replace(one, `,"sigs":[{"root":"r","sig":"s"}]`, ``, 1),
		"null for an entry":    `[null]`,
		"null for the list":    `null`,
		"an entry, no list":    one[1 : len(one)-1],
		"trailing data":        one + `[]`,
		"nothing":              ``,
	} {
		require.NotEqual(t, one, text, name)
		_, err := DecodeSignedEntries([]byte(text))
		assert.Error(t, err, name)
	}
}

func TestParseRootPins(t *testing.T) {
	r1, r2 := rootSigner(t, 1).DIDKey(), rootSigner(t, 2).DIDKey()
	hash, other := (&RegistryEntry{N: 6}).Hash(), (&RegistryEntry{N: 7}).Hash()
	pins, err := ParseRootPins([]byte(`[ {"key":"` + r1 + `","fromN":1,"toN":6,"hashAtToN":"` + hash + `"}, {"fromN":7,"key":"` + r2 + `"} ]`))
	require.NoError(t, err)
	assert.Equal(t, []RootPin{{Key: r1, FromN: 1, ToN: 6, HashAtToN: hash}, {Key: r2, FromN: 7}}, pins)

	pin := func(rest string) string { return `[{"key":"` + r1 + `",` + rest + `}]` }
	_, classical := generateTestKey(t)
	for name, text := range map[string]string{
		"no pin":                       `[]`,
		"null":                         `null`,
		"a null pin":                   `[null]`,
		"an object":                    `{"key":"` + r1 + `","fromN":1}`,
		"unknown field":                pin(`"fromN":1,"note":"x"`),
		"wrong case":                   pin(`"fromn":1`),
		"duplicate field":              pin(`"fromN":1,"fromN":2`),
		"no fromN":                     `[{"key":"` + r1 + `"}]`,
		"fromN 0":                      pin(`"fromN":0`),
		"negative fromN":               pin(`"fromN":-1`),
		"toN without hash":             pin(`"fromN":1,"toN":6`),
		"hash without toN":             pin(`"fromN":1,"hashAtToN":"` + hash + `"`),
		"toN 0, which would read open": pin(`"fromN":1,"toN":0`),
		"toN 0 and no hash":            pin(`"fromN":1,"toN":0,"hashAtToN":""`),
		"toN null":                     pin(`"fromN":1,"toN":null`),
		"toN 0 with a hash":            pin(`"fromN":1,"toN":0,"hashAtToN":"` + hash + `"`),
		"toN before fromN":             pin(`"fromN":3,"toN":2,"hashAtToN":"` + hash + `"`),
		"negative toN":                 pin(`"fromN":1,"toN":-1,"hashAtToN":"` + hash + `"`),
		"a short hash":                 pin(`"fromN":1,"toN":6,"hashAtToN":"AAEC"`),
		"a hash with padding":          pin(`"fromN":1,"toN":6,"hashAtToN":"` + hash + `="`),
		"a hash with trailing bits":    pin(`"fromN":1,"toN":6,"hashAtToN":"` + strings.Repeat("A", 42) + `B"`),
		"P-256":                        `[{"key":"` + classical + `","fromN":1}]`,
		"ML-DSA-65":                    `[{"key":"` + receiptSigner(t, 1).DIDKey() + `","fromN":1}]`,
		"ML-DSA-44":                    `[{"key":"` + mldsa44Key(t) + `","fromN":1}]`,
		"no did:key":                   `[{"key":"root","fromN":1}]`,
		"one key twice":                `[{"key":"` + r1 + `","fromN":1},{"key":"` + r1 + `","fromN":2}]`,
		"two hashes for one entry":     `[{"key":"` + r1 + `","fromN":1,"toN":6,"hashAtToN":"` + hash + `"},{"key":"` + r2 + `","fromN":1,"toN":6,"hashAtToN":"` + other + `"}]`,
		"trailing data":                pin(`"fromN":1`) + `[]`,
	} {
		pins, err := ParseRootPins([]byte(text))
		assert.Error(t, err, name)
		assert.Nil(t, pins, name)
	}
	_, err = ParseRootPins([]byte(`[{"key":"` + r1 + `","fromN":1,"toN":6,"hashAtToN":"` + hash + `"},{"key":"` + r2 + `","fromN":1,"toN":6,"hashAtToN":"` + hash + `"}]`))
	assert.NoError(t, err, "two windows that end at the same entry")
}

// Pins reach NewRegistryState from code as well, so it checks them itself.
func TestNewRegistryStateChecksItsInput(t *testing.T) {
	good := RootPin{Key: rootSigner(t, 1).DIDKey(), FromN: 1}
	for name, c := range map[string]struct {
		network string
		pins    []RootPin
	}{
		"no network":        {"", []RootPin{good}},
		"malformed network": {"Prod", []RootPin{good}},
		"no pins":           {NetworkProd, nil},
		"a pin of no key":   {NetworkProd, []RootPin{good, {FromN: 1}}},
		"a half open pin":   {NetworkProd, []RootPin{{Key: good.Key, FromN: 1, ToN: 4}}},
	} {
		s, err := NewRegistryState(c.network, c.pins)
		assert.Error(t, err, name)
		assert.Nil(t, s, name)
	}

	// A network's entries mean nothing on another one.
	s, err := NewRegistryState("const1", []RootPin{good})
	require.NoError(t, err)
	l := emptyLog(t)
	_, err = s.Next(l.signed(l.add(KindReceiptKey, l.k1)), 1, l.at, Held{})
	assert.ErrorIs(t, err, ErrRegistryEntry)
}

// Whoever signs an entry sees first what it would do: the state it would lead to,
// by every rule but the one that counts and checks signatures.
func TestPreview(t *testing.T) {
	l := startedLog(t)
	r3 := rootSigner(t, 3)
	add := l.add(KindRootKey, r3)
	after, err := l.state.Preview(&add, l.seq, l.at, l.held(0))
	require.NoError(t, err)
	assert.Equal(t, []string{l.r1.DIDKey(), l.r2.DIDKey(), r3.DIDKey()}, after.Roots())
	assert.Equal(t, []string{l.r1.DIDKey(), l.r2.DIDKey()}, l.state.Roots(), "the state before stays as it is")
	real, err := l.try(add, 0)
	require.NoError(t, err)
	assert.Equal(t, real.Hash(), after.Hash())
	assert.Equal(t, real.Keys(), after.Keys())

	// Each of the other rules holds.
	for name, e := range map[string]RegistryEntry{
		"no sunset to clear":   l.sunset(""),
		"the only receipt key": l.retire(KindReceiptKey, l.k1, 5),
		"another network":      func() RegistryEntry { e := l.sunset("2030-01-01T00:00:00Z"); e.Network = "const1"; return e }(),
	} {
		_, err := l.state.Preview(&e, l.seq, l.at, l.held(1))
		assert.ErrorIs(t, err, ErrRegistryEntry, name)
	}
	stranding := l.retire(KindReceiptKey, l.k1, 5)
	l.apply(l.add(KindReceiptKey, receiptSigner(t, 12)), 0)
	stranding.N, stranding.Prev = l.state.N()+1, l.state.Hash()
	_, err = l.state.Preview(&stranding, l.seq, l.at, l.held(7))
	assert.ErrorIs(t, err, ErrRegistryEntry, "the key signed up to 7")
}

// The holder of the second root checks the first one's signature before signing.
func TestVerifyRootSigs(t *testing.T) {
	l := startedLog(t)
	e := l.add(KindRootKey, rootSigner(t, 3))
	assert.Equal(t, 2, SignaturesNeeded(KindRootKey))
	assert.Equal(t, 2, SignaturesNeeded(KindReceiptRecovery))
	for _, kind := range []string{KindSunset, KindReceiptKey, KindCheckpointKey} {
		assert.Equal(t, 1, SignaturesNeeded(kind))
	}
	assert.NoError(t, l.state.VerifyRootSigs(l.signed(e, l.r1)), "one of the two")
	assert.NoError(t, l.state.VerifyRootSigs(l.signed(e, l.r2, l.r1)))
	assert.ErrorIs(t, l.state.VerifyRootSigs(l.signed(e, l.r1, l.r1)), ErrRegistryEntry)
	assert.ErrorIs(t, l.state.VerifyRootSigs(l.signed(e, rootSigner(t, 99))), ErrRegistryEntry)
	other := l.signed(e, l.r1)
	other.Entry.Key = ptr(rootSigner(t, 98).DIDKey())
	assert.ErrorIs(t, l.state.VerifyRootSigs(other), ErrRegistryEntry, "a signature over another entry")
}

func TestStateListsKeysAndRoots(t *testing.T) {
	l := emptyLog(t)
	assert.Empty(t, l.state.Keys())
	l.apply(l.add(KindReceiptKey, l.k1), 0)
	k2, c1, r3 := receiptSigner(t, 12), receiptSigner(t, 13), rootSigner(t, 3)
	l.apply(l.add(KindReceiptKey, k2), 0)
	l.apply(l.retire(KindReceiptKey, l.k1, 15), 15)
	l.apply(l.add(KindCheckpointKey, c1), 0)
	l.apply(l.add(KindRootKey, r3), 0)
	last := l.seq - 10
	l.apply(l.retire(KindRootKey, l.r1, last), 0, l.r2, r3)
	assert.Equal(t, []KeyStatus{
		{Kind: KindReceiptKey, Key: l.k1.DIDKey(), N: 1, LastSeq: ptr(int64(15))},
		{Kind: KindReceiptKey, Key: k2.DIDKey(), N: 2},
		{Kind: KindCheckpointKey, Key: c1.DIDKey(), N: 4},
		{Kind: KindRootKey, Key: r3.DIDKey(), N: 5},
		{Kind: KindRootKey, Key: l.r1.DIDKey(), LastSeq: &last}, // pinned: no entry authorized it
	}, l.state.Keys())
	assert.Equal(t, []string{l.r2.DIDKey(), r3.DIDKey()}, l.state.Roots())

	// A caller that changes what it was given does not change the state.
	*l.state.Keys()[0].LastSeq = 99
	assert.Equal(t, int64(15), *l.state.Keys()[0].LastSeq)

	// A window that has not begun, or has ended, is none in force.
	pins := []RootPin{{Key: l.r1.DIDKey(), FromN: 1}, {Key: l.r2.DIDKey(), FromN: 1}, {Key: r3.DIDKey(), FromN: 3}}
	l = startedLog(t, pins...)
	assert.Equal(t, []string{l.r1.DIDKey(), l.r2.DIDKey()}, l.state.Roots(), "for entry 2")
	l.apply(l.add(KindReceiptKey, k2), 0)
	assert.Equal(t, []string{l.r1.DIDKey(), l.r2.DIDKey(), r3.DIDKey()}, l.state.Roots(), "for entry 3")
}
