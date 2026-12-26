package repo

import (
	"errors"
	"fmt"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
)

// Head is the current state of one record key after replaying a log.
type Head struct {
	// Seq is the commit that last created or updated the record.
	Seq int64
	// Live is false once the record has been tombstoned.
	Live bool
	// TombstoneSeq is the tombstone commit, when Live is false.
	TombstoneSeq int64
}

// VerifyLog checks an org's whole commit log offline: every commit passes
// VerifyNext after the one before it, the first after nothing, and the
// operations replay without contradiction (a create only where nothing is
// live, an update or tombstone only over something live). It returns the state
// of every record key touched.
func VerifyLog(did string, log []Committed, keys KeySchedule) (map[string]Head, error) {
	heads := map[string]Head{}
	var seq int64
	var prev string
	for i := range log {
		c := &log[i]
		cid, err := VerifyNext(did, seq, prev, c, keys)
		if err != nil {
			return nil, err
		}
		key := c.Collection + "/" + c.RKey
		head, exists := heads[key]
		switch c.Op {
		case OpCreate:
			if exists && head.Live {
				return nil, fmt.Errorf("seq %d: create over live record %s", c.Seq, key)
			}
			heads[key] = Head{Seq: c.Seq, Live: true}
		case OpUpdate:
			if !exists || !head.Live {
				return nil, fmt.Errorf("seq %d: update of %s, which is not live", c.Seq, key)
			}
			heads[key] = Head{Seq: c.Seq, Live: true}
		case OpTombstone:
			if !exists || !head.Live {
				return nil, fmt.Errorf("seq %d: tombstone of %s, which is not live", c.Seq, key)
			}
			heads[key] = Head{Seq: head.Seq, Live: false, TombstoneSeq: c.Seq}
		}
		seq, prev = c.Seq, cid
	}
	return heads, nil
}

// VerifyNext checks c as the commit that follows seq and prevCID in did's log
// (0 and "" for the first): it is did's, its seq is the next one and its prev
// names prevCID, its alg and signature are those of the #dimo_org key in force
// at its committedAt (keys, so a rotation does not invalidate what the old key
// signed), it hashes to the CID it is served with, its record key is
// addressable, and its operation has the shape its op says, with the record in
// canonical form. It returns c's CID.
//
// It does not replay: whether a create lands where nothing is live needs the
// log before it, which VerifyLog has and a follower of an org's feed does not.
func VerifyNext(did string, seq int64, prevCID string, c *Committed, keys KeySchedule) (string, error) {
	if c.DID != did {
		return "", fmt.Errorf("seq %d: commit belongs to %s, not %s", c.Seq, c.DID, did)
	}
	if c.Seq != seq+1 {
		return "", fmt.Errorf("seq %d follows seq %d", c.Seq, seq)
	}
	if c.Prev != prevCID {
		return "", fmt.Errorf("seq %d: prev is %q, want %q", c.Seq, c.Prev, prevCID)
	}
	if err := ValidateTID(c.Rev); err != nil {
		return "", fmt.Errorf("seq %d: %w", c.Seq, err)
	}
	if c.Collection == "" {
		return "", fmt.Errorf("seq %d: collection is empty", c.Seq)
	}
	if err := delegation.ValidateRKey(c.RKey); err != nil {
		return "", fmt.Errorf("seq %d: %w", c.Seq, err)
	}
	candidates := keys.At(c.CommittedAt)
	if len(candidates) == 0 {
		return "", fmt.Errorf("seq %d: no #dimo_org key in force at %s", c.Seq, c.CommittedAt.Format(time.RFC3339Nano))
	}
	var sigErr error
	for _, didKey := range candidates {
		pub, err := didkey.Decode(didKey)
		if err != nil {
			return "", fmt.Errorf("seq %d: decode did:key: %w", c.Seq, err)
		}
		err = verify(&c.Commit, pub)
		if err == nil {
			sigErr = nil
			break
		}
		// Around a rotation the two keys may have different algorithms. Only
		// the key whose algorithm c names can say what is wrong with its
		// signature, so its answer is kept over another's mismatch.
		if sigErr == nil || errors.Is(sigErr, didkey.ErrAlgMismatch) {
			sigErr = err
		}
	}
	if sigErr != nil {
		return "", fmt.Errorf("seq %d: %w", c.Seq, sigErr)
	}
	cid, err := c.Commit.CID()
	if err != nil {
		return "", fmt.Errorf("seq %d: %w", c.Seq, err)
	}
	if c.CID != "" && c.CID != cid {
		return "", fmt.Errorf("seq %d: served CID %s does not match content %s", c.Seq, c.CID, cid)
	}
	switch c.Op {
	case OpCreate, OpUpdate:
		if len(c.Record) == 0 {
			return "", fmt.Errorf("seq %d: %s without a record", c.Seq, c.Op)
		}
	case OpTombstone:
		if len(c.Record) != 0 {
			return "", fmt.Errorf("seq %d: tombstone carries a record", c.Seq)
		}
	default:
		return "", fmt.Errorf("seq %d: unknown op %q", c.Seq, c.Op)
	}
	if len(c.Record) != 0 {
		canon, err := Canonical(c.Record)
		if err != nil {
			return "", fmt.Errorf("seq %d: record: %w", c.Seq, err)
		}
		if string(canon) != string(c.Record) {
			return "", fmt.Errorf("seq %d: record is not in canonical form", c.Seq)
		}
	}
	return cid, nil
}
