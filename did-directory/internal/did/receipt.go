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
		if _, err := parseSunset(*sunset); err != nil {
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
// vouch for itself, but for the two cases of selfReceipted.
func VerifyEntryReceipt(before, after *RegistryState, l *EntryLine) (keyN int64, err error) {
	at, err := ParseCreatedAt(l.CreatedAt)
	if err != nil {
		return 0, err
	}
	// The signatures too: their number decides whose receipt is right, and Next
	// has checked those that after holds, not those that l claims.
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
	if l.selfReceipted() {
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

// selfReceipted reports whether l's receipt is by the key that l authorizes, and
// by no other. l must be a line that RegistryState.Next accepted.
//
// Entry 1 is one case, as no key comes before it. The other is a recovery: a
// receipt key that two roots authorize. Without it, a log whose receipt keys
// are all lost, or were replaced by a thief with one root, could never take
// another entry. Two roots together could replace every pin as well, so this
// gives nobody anything new. Next allows two signatures under a receiptKey
// entry only when it authorizes.
func (l *EntryLine) selfReceipted() bool {
	return l.Entry.N == 1 || l.Entry.Kind == KindReceiptKey && len(l.Sigs) == 2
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
