package did

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/b64url"
	"github.com/DIMO-Network/node-services/did-directory/internal/strictjson"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// The kinds of registry entry. One that names a receipt, checkpoint or root key
// authorizes it for the records after the entry, or retires it when the entry
// has a lastSeq.
const (
	KindSunset        = "pqSunset"      // sets or clears the sunset
	KindReceiptKey    = "receiptKey"    // a key that signs receipts
	KindCheckpointKey = "checkpointKey" // a key that signs checkpoints
	KindRootKey       = "rootKey"       // a root, which signs registry entries

	// KindReceiptRecovery replaces every receipt key by a new one, for a log
	// whose receipt keys are lost or were replaced by a thief with one root. No
	// key in force can sign the receipt of such an entry, so the new key does.
	// Two roots sign it, and its body holds the time they signed it and the end
	// of the log they signed it for: the new key alone must not be able to
	// move it. It is a kind of its own, so that no signature given for a
	// routine entry can be turned into one for this.
	KindReceiptRecovery = "receiptRecovery"
)

// valueLayout is the form of an entry's value, and of a sunset in a receipt.
const valueLayout = "2006-01-02T15:04:05Z"

// RegistryEntry is a record of the registry's log that belongs to no DID. It
// changes what the records after it are held to: the sunset, or a key the
// registry signs with.
//
// The order of the fields is part of the format. All seven are always written,
// null where one does not apply.
type RegistryEntry struct {
	N       int64  `json:"n"`       // 1 for the first entry, then one more each time
	Network string `json:"network"` // the registry's network, prod included
	Prev    string `json:"prev"`    // Hash of the entry before, "" on the first
	Kind    string `json:"kind"`    // one of the Kind constants
	// Value is the sunset of a pqSunset entry, null to clear it, and the time a
	// receiptRecovery was signed. The other kinds have none.
	Value *string `json:"value"`
	Key   *string `json:"key"` // every kind but pqSunset: a did:key
	// LastSeq retires Key, which stays valid for the records up to this seq. In
	// a receiptRecovery it is the last seq of the log, and retires the receipt
	// keys before Key.
	LastSeq *int64 `json:"lastSeq"`
}

// signingBytes is what a root signs under didkey.DomainRegistry, and what Hash
// hashes.
func (e *RegistryEntry) signingBytes() []byte { return mustMarshal(e) }

// Hash names the entry in the next one's prev and in a pin's hashAtToN. It
// does not cover the signatures.
func (e *RegistryEntry) Hash() string { return hash64(e.signingBytes()) }

// mustMarshal marshals registry records and pins. They hold only strings and
// numbers, so it cannot fail.
func mustMarshal(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic("did: marshal a registry record: " + err.Error())
	}
	return data
}

// hash64 is the SHA-256 of data in base64url without padding.
func hash64(data []byte) string {
	h := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// isHash64 reports whether s is a string hash64 could return.
func isHash64(s string) bool {
	raw, err := b64url.Decode(s)
	return err == nil && len(raw) == sha256.Size
}

// RootSig is a root's signature over an entry.
type RootSig struct {
	Root string `json:"root"` // the root's did:key
	Sig  string `json:"sig"`
}

// SignedEntry is an entry with its signatures: two by different roots for a
// rootKey or receiptRecovery entry, one for any other.
type SignedEntry struct {
	Entry RegistryEntry `json:"entry"`
	Sigs  []RootSig     `json:"sigs"`
}

// SignEntry signs e with each of roots, in that order. It refuses an entry with
// a malformed field, which no log could hold whatever came before it, because
// bringing the roots together again is expensive. It refuses a signer that is no
// ML-DSA-87 key. It does not count the signatures: where an entry takes two, the
// holder of the second root signs it apart from the first. RegistryState.Next
// checks the rest.
func SignEntry(ctx context.Context, e RegistryEntry, roots ...didkey.Signer) (*SignedEntry, error) {
	if _, _, err := e.read(); err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, errors.New("no root key to sign the entry with")
	}
	out := &SignedEntry{Entry: e, Sigs: make([]RootSig, 0, len(roots))}
	for _, root := range roots {
		if root.Algorithm() != didkey.AlgMLDSA87 {
			return nil, fmt.Errorf("a root key is %s, not %s", didkey.AlgMLDSA87, root.Algorithm())
		}
		sig, err := root.SignDomain(ctx, didkey.DomainRegistry, e.signingBytes())
		if err != nil {
			return nil, fmt.Errorf("sign entry %d: %w", e.N, err)
		}
		out.Sigs = append(out.Sigs, RootSig{Root: root.DIDKey(), Sig: sig})
	}
	return out, nil
}

// DecodeSignedEntries decodes the list of entries a registry is configured with
// (REGISTRY_ENTRIES_FILE), a JSON array. It is as strict as DecodeOperation,
// and every field must be there, but the keys may come in any order: a chart
// renders them sorted. Whether the entries follow each other and are rightly
// signed is for RegistryState.Next to say.
func DecodeSignedEntries(data []byte) ([]SignedEntry, error) {
	var list []SignedEntry
	if err := decodeConfigList(data, &list); err != nil {
		return nil, fmt.Errorf("registry entries: %w", err)
	}
	return list, nil
}

// decodeConfigList decodes a JSON array into list, a pointer to a slice. Beyond
// strictjson's checks, data must hold just the fields that list is written
// with. encoding/json reads null, or nothing, as a zero, and a pin whose toN is
// 0 would be read as a pin without an end.
func decodeConfigList(data []byte, list any) error {
	if err := requireArray(data); err != nil {
		return err
	}
	if err := strictjson.Decode(data, list); err != nil {
		return err
	}
	if !reflect.DeepEqual(anyJSON(data), anyJSON(mustMarshal(list))) {
		return errors.New("a field is missing, or is null or zero where it must be left out or have a value")
	}
	return nil
}

// anyJSON is data, valid JSON, as maps, slices and literals.
func anyJSON(data []byte) any {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		panic("did: decode JSON that decoded before: " + err.Error())
	}
	return v
}

// requireArray refuses anything but a JSON array. encoding/json reads null as
// an empty list.
func requireArray(data []byte) error {
	if !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("[")) {
		return errors.New("not a JSON array")
	}
	return nil
}

// RootPin is a root this process trusts from its configuration, for the entries
// FromN to ToN, both included.
//
// ToN 0 leaves the window open. A closed one ends a stolen or lost root at its
// last honest entry, whose hash is HashAtToN: a log that differs up to there is
// refused, and the root signs nothing after it, not even when the log had added
// that root itself. The entry that retires the root, if there is one, must lie
// inside the window, because a retire names a key in force.
type RootPin struct {
	Key       string `json:"key"` // did:key of an ML-DSA-87 key
	FromN     int64  `json:"fromN"`
	ToN       int64  `json:"toN,omitempty"`
	HashAtToN string `json:"hashAtToN,omitempty"`
}

// ParseRootPins decodes REGISTRY_ROOT_KEYS, a JSON array of at least one pin.
// toN and hashAtToN are left out together while a window is open. An explicit
// zero is refused: it could be meant as a root that may sign nothing, and would
// be read as one that may sign for ever.
func ParseRootPins(data []byte) ([]RootPin, error) {
	var pins []RootPin
	if err := decodeConfigList(data, &pins); err != nil {
		return nil, fmt.Errorf("root keys: %w", err)
	}
	if _, err := checkPins(pins); err != nil {
		return nil, err
	}
	return pins, nil
}

// pinnedRoot is a pin with its key decoded.
type pinnedRoot struct {
	RootPin
	pub *didkey.PublicKey
}

// checkPins checks a set of pins. Each key has one window, so no pin can open
// what another one closes.
func checkPins(pins []RootPin) ([]pinnedRoot, error) {
	if len(pins) == 0 {
		return nil, errors.New("root keys: at least one is needed")
	}
	roots := make([]pinnedRoot, 0, len(pins))
	seen := map[string]bool{}
	hashes := map[int64]string{}
	for i, p := range pins {
		pub, err := decodeKey(p.Key, didkey.AlgMLDSA87)
		if err != nil {
			return nil, fmt.Errorf("root key [%d]: %w", i, err)
		}
		if seen[p.Key] {
			return nil, fmt.Errorf("root key [%d]: the key is pinned twice", i)
		}
		seen[p.Key] = true
		if p.FromN < 1 {
			return nil, fmt.Errorf("root key [%d]: fromN is %d, the first entry is 1", i, p.FromN)
		}
		if p.ToN != 0 || p.HashAtToN != "" {
			if p.ToN < p.FromN {
				return nil, fmt.Errorf("root key [%d]: toN is %d, before fromN %d", i, p.ToN, p.FromN)
			}
			if !isHash64(p.HashAtToN) {
				return nil, fmt.Errorf("root key [%d]: toN needs hashAtToN, the hash of that entry", i)
			}
			if h, ok := hashes[p.ToN]; ok && h != p.HashAtToN {
				return nil, fmt.Errorf("root key [%d]: another pin has a different hash for entry %d", i, p.ToN)
			}
			hashes[p.ToN] = p.HashAtToN
		}
		roots = append(roots, pinnedRoot{RootPin: p, pub: pub})
	}
	return roots, nil
}

// decodeKey decodes a did:key of one of algs.
func decodeKey(key string, algs ...string) (*didkey.PublicKey, error) {
	pub, err := didkey.Decode(key)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(algs, pub.Algorithm()) {
		return nil, fmt.Errorf("the key is %s, not %v", pub.Algorithm(), algs)
	}
	return pub, nil
}

// read checks what an entry says on its own: the form of its number, network
// and prev, its kind, and that it has the fields of that kind in their one form
// and no other. It returns the value and the key they stand for.
func (e *RegistryEntry) read() (*time.Time, *didkey.PublicKey, error) {
	if e.N < 1 {
		return nil, nil, fmt.Errorf("%w: its number is %d, the first is 1", ErrRegistryEntry, e.N)
	}
	if err := ValidateNetwork(e.Network); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrRegistryEntry, err)
	}
	if (e.N == 1) != (e.Prev == "") || e.N > 1 && !isHash64(e.Prev) {
		return nil, nil, fmt.Errorf("%w: entry %d has the prev %s: it is the hash of the entry before, empty on the first",
			ErrRegistryEntry, e.N, strictjson.Quote(e.Prev))
	}
	if e.LastSeq != nil && *e.LastSeq < 0 {
		return nil, nil, fmt.Errorf("%w: its lastSeq is %d", ErrRegistryEntry, *e.LastSeq)
	}
	var algs []string
	switch e.Kind {
	case KindSunset:
		if e.Key != nil || e.LastSeq != nil {
			return nil, nil, fmt.Errorf("%w: %s takes no key and no lastSeq", ErrRegistryEntry, e.Kind)
		}
		if e.Value == nil {
			return nil, nil, nil
		}
		t, err := parseValue(*e.Value)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrRegistryEntry, err)
		}
		return &t, nil, nil
	case KindReceiptKey, KindCheckpointKey, KindReceiptRecovery:
		algs = []string{didkey.AlgMLDSA65, didkey.AlgMLDSA87}
	case KindRootKey:
		algs = []string{didkey.AlgMLDSA87}
	default:
		return nil, nil, fmt.Errorf("%w: unknown kind %s", ErrRegistryEntry, strictjson.Quote(e.Kind))
	}
	var signedAt *time.Time
	if e.Kind == KindReceiptRecovery {
		if e.Value == nil || e.Key == nil || e.LastSeq == nil {
			return nil, nil, fmt.Errorf("%w: %s takes a value, a key and a lastSeq", ErrRegistryEntry, e.Kind)
		}
		if e.N == 1 {
			return nil, nil, fmt.Errorf("%w: entry 1 authorizes the first receipt key, and there is none to recover from", ErrRegistryEntry)
		}
		t, err := parseValue(*e.Value)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrRegistryEntry, err)
		}
		signedAt = &t
	} else if e.Key == nil || e.Value != nil {
		return nil, nil, fmt.Errorf("%w: %s takes a key and no value", ErrRegistryEntry, e.Kind)
	}
	pub, err := decodeKey(*e.Key, algs...)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %v", ErrRegistryEntry, e.Kind, err)
	}
	return signedAt, pub, nil
}

// parseValue reads an entry's value, a time in its one form. time.Parse alone
// takes others, a fraction of a second among them.
func parseValue(s string) (time.Time, error) {
	t, err := time.Parse(valueLayout, s)
	if err != nil || t.Format(valueLayout) != s {
		return time.Time{}, fmt.Errorf("the time %s is not of the form YYYY-MM-DDTHH:MM:SSZ", strictjson.Quote(s))
	}
	return t, nil
}

// RegistryState is what a registry's entries, from the first to the N-th, put
// in force: the sunset, the receipt and checkpoint keys, the roots. It is
// immutable: Next returns a new one. The zero value is not usable.
type RegistryState struct {
	network string
	pins    []pinnedRoot
	applied []appliedEntry // applied[i] is entry i+1
	at      time.Time      // createdAt of the last entry
	keys    []namedKey     // every key an entry named, in that order

	sunset      *time.Time
	sunsetValue string // sunset as its entry wrote it
}

// appliedEntry is what the state keeps of an entry.
type appliedEntry struct {
	hash string
	seq  int64
	sigs []RootSig // as Next checked them
}

// namedKey is a key that an entry authorized, or a pinned root that one
// retired.
type namedKey struct {
	kind, key string
	pub       *didkey.PublicKey
	n, seq    int64  // the entry that authorized it. It is valid for later records.
	lastSeq   *int64 // the last record it is valid for, nil while it is in force
}

// validAt reports whether the key may sign a record at seq.
func (k *namedKey) validAt(seq int64) bool {
	return seq > k.seq && (k.lastSeq == nil || seq <= *k.lastSeq)
}

// NewRegistryState is the state of a log without entries, for a registry of the
// given network and the roots pinned for it.
func NewRegistryState(network string, pins []RootPin) (*RegistryState, error) {
	if err := ValidateNetwork(network); err != nil {
		return nil, err
	}
	roots, err := checkPins(pins)
	if err != nil {
		return nil, err
	}
	return &RegistryState{network: network, pins: roots}, nil
}

// Held is what Next has to know about the records before an entry, those that
// are no entries included.
type Held struct {
	// Head is the highest seq the store holds, 0 when it is empty. A caller that
	// does not have the other records, such as one that replays a single DID's
	// log, gives the seq of the last record it has. It then cannot notice that
	// records came between a receiptRecovery and the end it was signed for.
	Head int64
	// SignedByKey is the highest seq whose receipt the entry's key signed, 0 if
	// none. It matters only when the entry retires a receipt key.
	SignedByKey int64
}

// Next checks e as the record at seq, stamped at, that follows the entries of s
// and the records of held, and returns the state after it. s stays as it is.
//
// The error is ErrSunsetChange for loosening a sunset that has passed,
// ErrCreatedAtOrder for a time not after the last entry's, and
// ErrRegistryEntry for anything else. The registry runs it before it writes an
// entry and every reader when it replays one, so the two agree. Two checks are
// left to a caller: that at is after the createdAt of the record before, when
// that one is no entry, and the receipt (VerifyEntryReceipt).
//
// at must be whole microseconds, as a line carries it. Another time is the
// caller's mistake, an error with no sentinel: the entry would be judged at a
// time that no reader can judge it at.
func (s *RegistryState) Next(e *SignedEntry, seq int64, at time.Time, held Held) (*RegistryState, error) {
	next, err := s.Preview(&e.Entry, seq, at, held)
	if err != nil {
		return nil, err
	}
	if n, want := len(e.Sigs), SignaturesNeeded(e.Entry.Kind); n != want {
		return nil, fmt.Errorf("%w: %d root signatures, %s takes %d", ErrRegistryEntry, n, e.Entry.Kind, want)
	}
	if err := s.VerifyRootSigs(e); err != nil {
		return nil, err
	}
	next.applied[len(next.applied)-1].sigs = slices.Clone(e.Sigs)
	return next, nil
}

// Preview is Next for an entry that no root has signed yet, or not all of them.
// It is for the tool that signs entries: whoever is asked to sign one sees what
// it would do, and does not sign one that could never be stored. The state it
// returns is no log's, because nothing says that the roots agree.
func (s *RegistryState) Preview(entry *RegistryEntry, seq int64, at time.Time, held Held) (*RegistryState, error) {
	if t, err := ParseCreatedAt(FormatCreatedAt(at)); err != nil || !t.Equal(at) {
		return nil, fmt.Errorf("no createdAt says %s: cut it to microseconds", at.UTC().Format(time.RFC3339Nano))
	}
	held.Head = max(held.Head, s.lastSeq())
	if err := s.checkPlace(entry, seq, at, held.Head); err != nil {
		return nil, err
	}
	value, pub, err := entry.read()
	if err != nil {
		return nil, err
	}

	next := *s
	next.at = at
	next.applied = append(slices.Clip(s.applied), appliedEntry{hash: entry.Hash(), seq: seq})
	next.keys = slices.Clone(s.keys)
	switch {
	case entry.Kind == KindSunset:
		err = next.changeSunset(entry.Value, value, at)
	case entry.Kind == KindReceiptRecovery:
		err = next.recoverReceipts(entry, pub, *value, seq, at, held.Head)
	case entry.LastSeq == nil:
		err = next.authorize(entry, entry.Kind, pub, seq)
	default:
		err = next.retire(s, entry, pub, seq, held.SignedByKey)
	}
	if err != nil {
		return nil, err
	}
	// As a recovery is never the first entry, this also makes that one authorize
	// a receipt key: without one, no record after it could have a receipt.
	if !next.anyInForce(KindReceiptKey) {
		return nil, fmt.Errorf("%w: it leaves no receipt key in force", ErrRegistryEntry)
	}
	for _, p := range s.pins {
		if p.ToN == entry.N && p.HashAtToN != next.Hash() {
			return nil, fmt.Errorf("%w: the pinned hash of entry %d is %s, this one's is %s",
				ErrRegistryEntry, entry.N, p.HashAtToN, next.Hash())
		}
	}
	return &next, nil
}

// checkPlace checks that e follows the last entry. Its n and prev bind it to
// one history, so an entry cannot be repeated, left out, reordered or put after
// a forged one. Were at to go back, a sunset that has passed could be loosened.
func (s *RegistryState) checkPlace(e *RegistryEntry, seq int64, at time.Time, head int64) error {
	switch {
	case e.Network != s.network:
		return fmt.Errorf("%w: it is for the network %s, this one is %q", ErrRegistryEntry, strictjson.Quote(e.Network), s.network)
	case e.N != s.N()+1:
		return fmt.Errorf("%w: it is number %d, the next one is %d", ErrRegistryEntry, e.N, s.N()+1)
	case e.Prev != s.Hash():
		return fmt.Errorf("%w: its prev is %s, entry %d hashes to %q", ErrRegistryEntry, strictjson.Quote(e.Prev), s.N(), s.Hash())
	case seq <= head:
		return fmt.Errorf("%w: its seq is %d, after a record at %d", ErrRegistryEntry, seq, head)
	case !at.After(s.at):
		return fmt.Errorf("%w: entry %d", ErrCreatedAtOrder, e.N)
	}
	return nil
}

// changeSunset puts a new sunset in force, or none. Earlier is always allowed,
// to any time. Later or none is allowed only while the old one is in the
// future, so a sunset that has passed stays for good.
func (s *RegistryState) changeSunset(value *string, t *time.Time, at time.Time) error {
	old := s.sunset
	switch {
	case old == nil && t == nil, old != nil && t != nil && t.Equal(*old):
		return fmt.Errorf("%w: that sunset is in force already", ErrRegistryEntry)
	case old != nil && (t == nil || t.After(*old)) && !at.Before(*old):
		return fmt.Errorf("%w: %s passed", ErrSunsetChange, s.sunsetValue)
	}
	s.sunset, s.sunsetValue = t, ""
	if t != nil {
		s.sunsetValue = *value
	}
	return nil
}

// authorize puts e's key in force as kind for the records after seq. A key has
// one purpose and one period, so one an entry has named does not come back.
// That the key is a pinned root is no reason to refuse it: pins are each
// reader's own, and two readers of one log must not disagree about it.
func (s *RegistryState) authorize(e *RegistryEntry, kind string, pub *didkey.PublicKey, seq int64) error {
	if slices.ContainsFunc(s.keys, func(k namedKey) bool { return k.key == *e.Key }) {
		return fmt.Errorf("%w: an earlier entry named that key", ErrRegistryEntry)
	}
	s.keys = append(s.keys, namedKey{kind: kind, key: *e.Key, pub: pub, n: e.N, seq: seq})
	return nil
}

// recoverReceipts retires every receipt key in force at e's lastSeq and puts e's
// key in their place, as a receipt key like any other. head is the highest seq
// the store holds and signedAt e's value.
//
// The entry's receipt is by the very key it adds, so nothing but the body the
// roots signed says where it belongs. It must come after all of the log they
// signed it for, with no record in between, and not before the time they signed
// it. Otherwise a thief of the key could move it to before a sunset, and vouch
// for records there.
func (s *RegistryState) recoverReceipts(e *RegistryEntry, pub *didkey.PublicKey, signedAt time.Time, seq int64, at time.Time, head int64) error {
	last := *e.LastSeq
	if last < head || last >= seq {
		return fmt.Errorf("%w: it was signed for a log that ends at %d, this one ends at %d and its own seq is %d",
			ErrRegistryEntry, last, head, seq)
	}
	if at.Before(signedAt) {
		return fmt.Errorf("%w: its createdAt is before %s, when it was signed", ErrRegistryEntry, *e.Value)
	}
	for i := range s.keys {
		if k := &s.keys[i]; k.kind == KindReceiptKey && k.lastSeq == nil {
			k.lastSeq = &last
		}
	}
	return s.authorize(e, KindReceiptKey, pub, seq)
}

// retire ends a key that is in force in before, the state e follows. lastSeq
// reaches every record the key signed, so a retirement strands none.
func (s *RegistryState) retire(before *RegistryState, e *RegistryEntry, pub *didkey.PublicKey, seq, highestSigned int64) error {
	i := slices.IndexFunc(s.keys, func(k namedKey) bool { return k.key == *e.Key && k.kind == e.Kind && k.lastSeq == nil })
	inForce := i >= 0
	switch e.Kind {
	case KindRootKey:
		_, inForce = before.rootInForce(*e.Key, e.N)
		highestSigned = before.lastSignedBy(*e.Key)
	case KindCheckpointKey:
		highestSigned = 0 // It signs no record.
	}
	if !inForce {
		return fmt.Errorf("%w: the %s it retires is not in force", ErrRegistryEntry, e.Kind)
	}
	last := *e.LastSeq
	if last >= seq || last < highestSigned {
		return fmt.Errorf("%w: lastSeq is %d, but the key signed up to seq %d and the entry's own seq is %d",
			ErrRegistryEntry, last, highestSigned, seq)
	}
	if i < 0 { // A pinned root that no entry had named.
		s.keys = append(s.keys, namedKey{kind: e.Kind, key: *e.Key, pub: pub})
		i = len(s.keys) - 1
	}
	s.keys[i].lastSeq = &last
	if e.Kind == KindRootKey && s.rootsInForce(e.N+1) < 2 {
		return fmt.Errorf("%w: it leaves fewer than two roots in force", ErrRegistryEntry)
	}
	return nil
}

// SignaturesNeeded is how many different roots sign an entry of that kind. One
// stolen root must not be able to change the set of roots, nor to replace the
// receipt keys by an entry that needs none of them, so those take two.
func SignaturesNeeded(kind string) int {
	if kind == KindRootKey || kind == KindReceiptRecovery {
		return 2
	}
	return 1
}

// VerifyRootSigs checks the signatures that e has, however many, as those of the
// entry after s: each is over e and by another root in force.
func (s *RegistryState) VerifyRootSigs(e *SignedEntry) error {
	msg := e.Entry.signingBytes()
	for i, sig := range e.Sigs {
		if slices.ContainsFunc(e.Sigs[:i], func(o RootSig) bool { return o.Root == sig.Root }) {
			return fmt.Errorf("%w: one root signed it twice", ErrRegistryEntry)
		}
		pub, ok := s.rootInForce(sig.Root, e.Entry.N)
		if !ok {
			return fmt.Errorf("%w: signature [%d] is by %s, no root in force at entry %d",
				ErrRegistryEntry, i, strictjson.Quote(sig.Root), e.Entry.N)
		}
		if err := pub.VerifyDomain(didkey.DomainRegistry, msg, sig.Sig); err != nil {
			return fmt.Errorf("%w: root signature [%d]: %w", ErrRegistryEntry, i, err)
		}
	}
	return nil
}

// rootInForce returns the root that key names if it may sign entry n, given
// the entries before n. One that an entry retired may not, whatever its pin
// says, and neither may one whose pin has ended, even when an entry added it: a
// new mirror's pins are what shuts out the holder of a stolen root. Otherwise
// its pin's window or the entry that added it lets it sign.
func (s *RegistryState) rootInForce(key string, n int64) (*didkey.PublicKey, bool) {
	var root *didkey.PublicKey
	for i := range s.keys {
		if k := &s.keys[i]; k.kind == KindRootKey && k.key == key {
			if k.lastSeq != nil {
				return nil, false
			}
			root = k.pub
		}
	}
	for _, p := range s.pins {
		if p.Key != key {
			continue
		}
		if p.ToN != 0 && n > p.ToN {
			return nil, false
		}
		if n >= p.FromN {
			root = p.pub
		}
	}
	return root, root != nil
}

// rootsInForce counts the roots that may sign entry n.
func (s *RegistryState) rootsInForce(n int64) int {
	keys := map[string]bool{}
	for _, p := range s.pins {
		keys[p.Key] = true
	}
	for _, k := range s.keys {
		keys[k.key] = true
	}
	count := 0
	for key := range keys {
		if _, ok := s.rootInForce(key, n); ok {
			count++
		}
	}
	return count
}

// lastSignedBy is the seq of the last entry that root signed, 0 if none.
func (s *RegistryState) lastSignedBy(root string) int64 {
	for _, a := range slices.Backward(s.applied) {
		if slices.ContainsFunc(a.sigs, func(sig RootSig) bool { return sig.Root == root }) {
			return a.seq
		}
	}
	return 0
}

// anyInForce reports whether a key of that kind is not retired.
func (s *RegistryState) anyInForce(kind string) bool {
	return slices.ContainsFunc(s.keys, func(k namedKey) bool { return k.kind == kind && k.lastSeq == nil })
}

// N is the number of the last entry, 0 before the first.
func (s *RegistryState) N() int64 { return int64(len(s.applied)) }

// Hash is the hash of the last entry, "" before the first.
func (s *RegistryState) Hash() string {
	h, _ := s.HashAt(s.N())
	return h
}

// HashAt is the hash of entry n, if the state has it.
func (s *RegistryState) HashAt(n int64) (string, bool) {
	if n < 1 || n > s.N() {
		return "", false
	}
	return s.applied[n-1].hash, true
}

// lastSeq is the seq of the last entry, 0 before the first.
func (s *RegistryState) lastSeq() int64 {
	if len(s.applied) == 0 {
		return 0
	}
	return s.applied[len(s.applied)-1].seq
}

// Sunset is the sunset in force, nil if there is none.
func (s *RegistryState) Sunset() *time.Time {
	if s.sunset == nil {
		return nil
	}
	t := *s.sunset
	return &t
}

// SunsetValue is the sunset in force as its entry, a receipt and an export line
// write it, nil if there is none.
func (s *RegistryState) SunsetValue() *string {
	if s.sunset == nil {
		return nil
	}
	v := s.sunsetValue
	return &v
}

// ReceiptKeyN returns the number of the entry that authorized didKey as a
// receipt key, if the key is valid for a record at seq. A key is not valid at
// the seq of the entry that authorizes it, not even when that entry's receipt is
// the key's own (VerifyEntryReceipt).
func (s *RegistryState) ReceiptKeyN(didKey string, seq int64) (int64, bool) {
	for i := range s.keys {
		if k := &s.keys[i]; k.kind == KindReceiptKey && k.key == didKey && k.validAt(seq) {
			return k.n, true
		}
	}
	return 0, false
}

// KeyStatus is a key that the entries named, and since when and up to where it
// is valid.
type KeyStatus struct {
	Kind, Key string
	N         int64  // the entry that authorized it, 0 for a pinned root that an entry retired
	LastSeq   *int64 // the last record it is valid for, nil while it is in force
}

// Keys returns every key that an entry named, in the order of the entries. It has
// no root that is only pinned: Roots returns those that sign.
func (s *RegistryState) Keys() []KeyStatus {
	out := make([]KeyStatus, 0, len(s.keys))
	for _, k := range s.keys {
		status := KeyStatus{Kind: k.kind, Key: k.key, N: k.n}
		if k.lastSeq != nil {
			last := *k.lastSeq
			status.LastSeq = &last
		}
		out = append(out, status)
	}
	return out
}

// Roots returns the did:keys that may sign the next entry: the pinned ones in the
// order of the pins, then those that an entry added.
func (s *RegistryState) Roots() []string {
	var out []string
	add := func(key string) {
		if _, ok := s.rootInForce(key, s.N()+1); ok && !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	for _, p := range s.pins {
		add(p.Key)
	}
	for _, k := range s.keys {
		if k.kind == KindRootKey {
			add(k.key)
		}
	}
	return out
}

// PinsReached reports whether the log has come to the end of every pinned
// window that has one. Until then an entry the operator knows of is missing, so
// a mirror serves nothing and a registry accepts nothing.
func (s *RegistryState) PinsReached() bool {
	return !slices.ContainsFunc(s.pins, func(p pinnedRoot) bool { return p.ToN > s.N() })
}
