package did

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/b64url"
	"github.com/DIMO-Network/node-services/did-directory/internal/strictjson"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// CreatedAtLayout is the one form of createdAt, in a line and in a receipt: UTC
// with exactly six digits of a second.
const CreatedAtLayout = "2006-01-02T15:04:05.000000Z"

// FormatCreatedAt writes t in that form. What is below a microsecond is cut
// off, so a time that is stored and signed has to be cut first.
func FormatCreatedAt(t time.Time) string { return t.UTC().Format(CreatedAtLayout) }

// ParseCreatedAt reads a createdAt. A string FormatCreatedAt would not give back
// is ErrCreatedAtFormat: time.Parse alone takes a comma for the point and an
// hour of one digit.
func ParseCreatedAt(s string) (time.Time, error) {
	t, err := time.Parse(CreatedAtLayout, s)
	if err != nil || FormatCreatedAt(t) != s {
		return time.Time{}, fmt.Errorf("%w: %s", ErrCreatedAtFormat, strictjson.Quote(s))
	}
	return t, nil
}

// OperationReceiptMessage is what a receipt key signs, under
// didkey.DomainReceipt, for an operation at seq: its DID and CID, its
// signature, the time the registry stamped on it and the sunset then in force.
// The CID does not cover the signature, so the message has the hash of it.
//
// Each field ends at a line break, so one that holds a line break, or is not in
// its one form, is refused. No message can then be read as another record's.
func OperationReceiptMessage(seq int64, did, cid, sig, createdAt string, sunset *string) ([]byte, error) {
	if strings.Contains(did, "\n") || strings.Contains(cid, "\n") {
		return nil, fmt.Errorf("%w: a line break in the did or the cid", ErrReceipt)
	}
	rawSig, err := b64url.Decode(sig)
	if err != nil {
		return nil, fmt.Errorf("%w: the operation's sig: %w", ErrReceipt, err)
	}
	if _, err := ParseCreatedAt(createdAt); err != nil {
		return nil, err
	}
	pqSunset := "none"
	if sunset != nil {
		if _, err := parseValue(*sunset); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrReceipt, err)
		}
		pqSunset = *sunset
	}
	return fmt.Appendf(nil, "seq=%d\ndid=%s\ncid=%s\nsig=%s\ncreatedAt=%s\npqSunset=%s\n",
		seq, did, cid, hash64(rawSig), createdAt, pqSunset), nil
}

// EntryReceiptMessage is what a receipt key signs, under didkey.DomainReceipt,
// for a registry entry. The hash is of the line as it is marshalled without a
// receipt, root signatures included.
func EntryReceiptMessage(l *EntryLine) ([]byte, error) {
	if _, err := ParseCreatedAt(l.CreatedAt); err != nil {
		return nil, err
	}
	bare := *l
	bare.Receipt = ""
	return fmt.Appendf(nil, "seq=%d\nentry=%d\nhash=%s\ncreatedAt=%s\n",
		l.Seq, l.Entry.N, hash64(mustMarshal(&bare)), l.CreatedAt), nil
}

// VerifyOperationReceipt checks l's receipt, where s holds the entries before
// l, and returns the number of the entry that authorized the key that signed it.
// l's pqSunset must be the one in force. It is ErrReceiptRevoked when the key
// was retired before l.Seq, ErrCreatedAtFormat when that is what is wrong with
// l, and ErrReceipt otherwise. A receipt or a sig that is a second spelling is
// ErrNonCanonical as well as ErrReceipt.
//
// The receipt vouches for the CID and the signature the line names. That the
// CID is the operation's, and that the rules allow it, is for the caller to
// check.
func (s *RegistryState) VerifyOperationReceipt(l *OpLine) (keyN int64, err error) {
	inForce := s.SunsetValue()
	if (l.PQSunset == nil) != (inForce == nil) || inForce != nil && *l.PQSunset != *inForce {
		return 0, fmt.Errorf("%w: the line's pqSunset is not the one in force", ErrReceipt)
	}
	msg, err := OperationReceiptMessage(l.Seq, l.DID, l.CID, l.Operation.Sig, l.CreatedAt, l.PQSunset)
	if err != nil {
		return 0, err
	}
	if err := checkReceiptForm(l.Receipt); err != nil {
		return 0, err
	}
	return s.verifyReceipt(l.Seq, msg, l.Receipt)
}

// VerifyEntryReceipt checks l's receipt, where Next made after from before and
// l, and returns the number of the entry that authorized the key that signed
// it. The errors are those of VerifyOperationReceipt. States that are not the
// ones around l are an error that says nothing about l.
//
// The key must be in force on both sides of the entry. So the key an entry
// retires cannot vouch for its own retirement, and the key one adds cannot
// vouch for itself, but for the two cases of SelfReceipted.
func VerifyEntryReceipt(before, after *RegistryState, l *EntryLine) (keyN int64, err error) {
	at, err := ParseCreatedAt(l.CreatedAt)
	if err != nil {
		return 0, err
	}
	// The signatures too: Next has checked those that after holds, not those that
	// l claims.
	if l.Entry.Prev != before.Hash() || l.Entry.Hash() != after.Hash() || l.Seq != after.lastSeq() || !at.Equal(after.at) ||
		!slices.Equal(l.Sigs, after.applied[after.N()-1].sigs) {
		return 0, errors.New("not the states around this entry's line")
	}
	msg, err := EntryReceiptMessage(l)
	if err != nil {
		return 0, err
	}
	if err := checkReceiptForm(l.Receipt); err != nil {
		return 0, err
	}
	if l.Entry.SelfReceipted() {
		added := after.keys[len(after.keys)-1]
		if added.pub.VerifyDomain(didkey.DomainReceipt, msg, l.Receipt) != nil {
			return 0, fmt.Errorf("%w: the key that entry %d authorizes did not sign it", ErrReceipt, l.Entry.N)
		}
		return added.n, nil
	}
	// A key that after has as valid at this very seq was authorized at a lower
	// one and is not retired, or it would have a lastSeq below this seq. So it
	// was in force before the entry too.
	return after.verifyReceipt(l.Seq, msg, l.Receipt)
}

// VouchedFor reports whether l's receipt is for just what l says, and by a key
// that s has in force at l's seq. A record that the registry did not write is not
// vouched for, unless somebody else has a receipt key. Whether l has its place in
// the log is for VerifyOperationReceipt and VerifyEntryReceipt to say.
func (s *RegistryState) VouchedFor(l Line) bool {
	var msg []byte
	var err error
	var receipt string
	if l.Entry != nil {
		receipt = l.Entry.Receipt
		msg, err = EntryReceiptMessage(l.Entry)
	} else {
		receipt = l.Op.Receipt
		// The message names the operation by its CID.
		if cid, cerr := ComputeCID(&l.Op.Operation); cerr != nil || cid != l.Op.CID {
			return false
		}
		msg, err = OperationReceiptMessage(l.Op.Seq, l.Op.DID, l.Op.CID, l.Op.Operation.Sig, l.Op.CreatedAt, l.Op.PQSunset)
	}
	if err != nil || checkReceiptForm(receipt) != nil {
		return false
	}
	_, err = s.verifyReceipt(l.Seq(), msg, receipt)
	return err == nil
}

// SelfReceipted reports whether e's receipt is by the key that e authorizes, and
// by no other: on entry 1, as no key comes before it, and on a recovery, which
// is for a log whose receipt keys can no longer sign (KindReceiptRecovery).
func (e *RegistryEntry) SelfReceipted() bool {
	return e.N == 1 || e.Kind == KindReceiptRecovery
}

// checkReceiptForm refuses a receipt that is not in the one encoding a
// signature has. A missing one passes, and then no key verifies it.
func checkReceiptForm(receipt string) error {
	if _, err := b64url.Decode(receipt); err != nil {
		return fmt.Errorf("%w: its encoding: %w", ErrReceipt, err)
	}
	return nil
}

// verifyReceipt checks receipt over msg, for the record at seq, against the
// receipt keys of s. The keys valid at seq come first. The others are tried
// only to tell a retired key from one that never was a receipt key.
func (s *RegistryState) verifyReceipt(seq int64, msg []byte, receipt string) (int64, error) {
	signer := func(valid bool) *namedKey {
		for i := range s.keys {
			k := &s.keys[i]
			if k.kind == KindReceiptKey && k.validAt(seq) == valid &&
				k.pub.VerifyDomain(didkey.DomainReceipt, msg, receipt) == nil {
				return k
			}
		}
		return nil
	}
	if k := signer(true); k != nil {
		return k.n, nil
	}
	switch k := signer(false); {
	case k == nil:
		return 0, fmt.Errorf("%w: no receipt key of this registry signed it for seq %d", ErrReceipt, seq)
	case seq <= k.seq:
		return 0, fmt.Errorf("%w: its key is valid only after seq %d", ErrReceipt, k.seq)
	default:
		return 0, fmt.Errorf("%w: its last one was %d, this is %d", ErrReceiptRevoked, *k.lastSeq, seq)
	}
}
