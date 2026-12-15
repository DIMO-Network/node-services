package repo

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// VerifyNext checks one commit as the next in a log, without the rest of the
// log: what a follower of an org's feed holds is its last head, not history.
func TestVerifyNext(t *testing.T) {
	key := newKey(t)
	const did = "did:dimo:org"
	log := signedLog(t, key, did)
	keys := SingleKey(didKeyOf(t, key))

	var seq int64
	var prev string
	for i := range log {
		cid, err := VerifyNext(did, seq, prev, &log[i], keys)
		require.NoError(t, err, "seq %d", log[i].Seq)
		assert.Equal(t, log[i].CID, cid)
		seq, prev = log[i].Seq, cid
	}

	next := func(name string, at int, f func(c *Committed), want string) {
		t.Run(name, func(t *testing.T) {
			c := signedLog(t, key, did)[at]
			if f != nil {
				f(&c)
			}
			var pseq int64
			var pcid string
			if at > 0 {
				pseq, pcid = log[at-1].Seq, log[at-1].CID
			}
			_, err := VerifyNext(did, pseq, pcid, &c, keys)
			assert.ErrorContains(t, err, want)
		})
	}
	next("another org's commit", 0, func(c *Committed) { c.DID = "did:dimo:other" }, "belongs to")
	next("skips a seq", 2, func(c *Committed) { c.Seq = 4 }, "seq 4 follows seq 2")
	// signedLog re-signs with fresh TIDs, so its seq 2 names a different prev
	// than the first log's seq 1: a fork.
	next("forks", 1, nil, "prev is")
	next("signed by another key", 0, func(c *Committed) {
		require.NoError(t, Sign(context.Background(), keySigner{newKey(t)}, &c.Commit))
		c.CID, _ = c.Commit.CID()
	}, "invalid signature")
	next("served CID lies", 0, func(c *Committed) { c.CID = "bafyfake" }, "served CID")
	next("create without a record", 0, func(c *Committed) {
		c.Record = nil
		require.NoError(t, Sign(context.Background(), keySigner{key}, &c.Commit))
		c.CID, _ = c.Commit.CID()
	}, "create without a record")
	next("record not canonical", 0, func(c *Committed) {
		c.Record = json.RawMessage(`{"name": "Fleet"}`)
		require.NoError(t, Sign(context.Background(), keySigner{key}, &c.Commit))
		c.CID, _ = c.Commit.CID()
	}, "not in canonical form")
	next("unknown op", 0, func(c *Committed) {
		c.Op = "rename"
		require.NoError(t, Sign(context.Background(), keySigner{key}, &c.Commit))
		c.CID, _ = c.Commit.CID()
	}, "unknown op")
}
