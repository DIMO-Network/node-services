package orgfeed

import (
	"encoding/json"
	"fmt"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// Entry is one message on the stream: a commit as the org signed it or, for a
// private control opening (Private), only its place in the log.
type Entry struct {
	repo.Committed
	// Redacted marks an entry that carries only the org, seq, prev,
	// collection and CID: no record key, record, signature or author. It
	// cannot be verified on its own. The next signed commit names its CID as
	// prev, which is what confirms it.
	Redacted bool `json:"redacted,omitempty"`
}

// MarshalJSON encodes a redacted entry as exactly its place in the log: did,
// seq, prev, collection, cid and redacted. Any other entry encodes as the
// commit it carries. Decoding is the default.
func (e Entry) MarshalJSON() ([]byte, error) {
	if !e.Redacted {
		return json.Marshal(e.Committed)
	}
	return json.Marshal(struct {
		DID        string `json:"did"`
		Seq        int64  `json:"seq"`
		Prev       string `json:"prev"`
		Collection string `json:"collection"`
		CID        string `json:"cid"`
		Redacted   bool   `json:"redacted"`
	}{e.DID, e.Seq, e.Prev, e.Collection, e.CID, true})
}

// Redacts reports whether a collection's commits may go on the stream
// redacted: control openings, which name the vehicle in their record key and
// carry the salt that opens the vehicle's control commitment (design decision
// 21). No other collection is ever redacted.
func Redacts(collection string) bool {
	return collection == delegation.CollectionVehicleControl
}

// Private reports whether c goes on the stream redacted: a control opening
// its controller has not marked public (control.Opening.Public). One whose
// record does not read as an opening is private too.
func Private(c *repo.Committed) bool {
	if !Redacts(c.Collection) {
		return false
	}
	var o control.Opening
	if len(c.Record) == 0 || json.Unmarshal(c.Record, &o) != nil {
		return true
	}
	return !o.Public
}

// FeedEntry is c as the stream carries it: whole, or redacted when Private.
func FeedEntry(c repo.Committed) Entry {
	if !Private(&c) {
		return Entry{Committed: c}
	}
	cid := c.CID
	if cid == "" {
		cid, _ = c.Commit.CID()
	}
	return Entry{Committed: repo.Committed{
		Commit: repo.Commit{DID: c.DID, Seq: c.Seq, Prev: c.Prev, Collection: c.Collection},
		CID:    cid,
	}, Redacted: true}
}

// checkRedaction refuses a redaction of a collection that is never redacted,
// or one that carries what a redaction drops: either is not what a host
// sends.
func checkRedaction(e *Entry) error {
	switch {
	case !Redacts(e.Collection):
		return fmt.Errorf("%w: %s seq %d: %s commits are never redacted", ErrInvalid, e.DID, e.Seq, e.Collection)
	case e.CID == "":
		return fmt.Errorf("%w: %s seq %d: a redaction without a CID", ErrInvalid, e.DID, e.Seq)
	case len(e.Record) != 0 || e.Alg != "" || e.Sig != "" || e.RKey != "" || e.Rev != "" || e.CommittedBy != "" || len(e.ApprovedBy) != 0:
		return fmt.Errorf("%w: %s seq %d: a redaction carrying what redaction drops", ErrInvalid, e.DID, e.Seq)
	}
	return nil
}

// Withheld is a private opening as a follower's Apply sees it: a tombstone of
// its record key, with no record, no signature and no alg. An index drops any public
// opening it held for that vehicle, and never holds a private one.
func Withheld(c *repo.Committed) repo.Committed {
	w := *c
	w.Op, w.Record, w.Alg, w.Sig = repo.OpTombstone, nil, "", ""
	return w
}
