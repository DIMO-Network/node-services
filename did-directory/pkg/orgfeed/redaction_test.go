package orgfeed

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// opening adds a control opening for vehicle: a record that never goes on the
// stream (decision 47).
func (c *chain) opening(vehicle string) repo.Committed {
	c.t.Helper()
	cm := c.nextIn(delegation.CollectionVehicleControl, vehicle,
		fmt.Sprintf(`{"controller":%q,"era":0,"salt":"c2VjcmV0"}`, c.did))
	c.head = cm
	c.all = append(c.all, cm)
	return cm
}

// The stream carries an opening as its place in the log and nothing else:
// not the vehicle, the salt or the signature.
func TestFeedEntryRedactsOpenings(t *testing.T) {
	c, _, _, _, _ := setup(t)
	c.add("a")
	op := c.opening("did:dimo:car")
	e := FeedEntry(op)
	assert.True(t, e.Redacted)
	assert.Equal(t, op.Seq, e.Seq)
	assert.Equal(t, op.Prev, e.Prev)
	assert.Equal(t, op.CID, e.CID)
	assert.Equal(t, delegation.CollectionVehicleControl, e.Collection)
	raw, err := json.Marshal(e)
	require.NoError(t, err)
	for _, secret := range []string{"did:dimo:car", "c2VjcmV0", op.Sig, op.Rev} {
		assert.NotContains(t, string(raw), secret)
	}
	tag := c.add("b")
	assert.False(t, FeedEntry(tag).Redacted)
}

// A redaction on the stream is a hint that the seq exists. The follower takes
// that commit whole from the org's host and verifies it. Apply sees it as a
// tombstone of its record key with no record or signature, so an index drops
// any public opening it held for that vehicle and never holds a private one.
func TestOpeningFetchedFromHostNotApplied(t *testing.T) {
	c, f, a, src, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	op := c.opening("did:dimo:car")
	three := c.add("b")
	src.logs[org] = c.all
	for _, cm := range []repo.Committed{one, op, three} {
		e := FeedEntry(cm)
		require.NoError(t, f.Receive(ctx, &e))
	}
	assert.Equal(t, []int64{1, 2, 3}, a.seqs)
	withheld := a.commits[1]
	assert.Equal(t, repo.OpTombstone, withheld.Op)
	assert.Equal(t, "did:dimo:car", withheld.RKey)
	assert.Empty(t, withheld.Record)
	assert.Empty(t, withheld.Sig)
	h, err := f.head(ctx, org)
	require.NoError(t, err)
	assert.Equal(t, Head{Seq: 3, CID: three.CID}, h)
}

// An opening the controller made public and later deleted, or made private
// again, does not stay in the follower's index.
func TestPublicOpeningWithdrawn(t *testing.T) {
	c, f, a, src, _ := setup(t)
	ctx := context.Background()
	pub := c.publicOpening("did:dimo:car")
	private := c.nextIn(delegation.CollectionVehicleControl, "did:dimo:car",
		fmt.Sprintf(`{"controller":%q,"era":0,"salt":"c2VjcmV0"}`, c.did))
	c.head, c.all = private, append(c.all, private)
	src.logs[org] = c.all
	for _, cm := range []repo.Committed{pub, private} {
		e := FeedEntry(cm)
		require.NoError(t, f.Receive(ctx, &e))
	}
	require.Len(t, a.commits, 2)
	assert.Contains(t, string(a.commits[0].Record), `"public":true`)
	assert.Equal(t, repo.OpTombstone, a.commits[1].Op, "made private again: the index drops it")
	assert.Equal(t, "did:dimo:car", a.commits[1].RKey)
}

// A redaction past the end of the log the org's host serves names a commit
// that does not exist. It is refused after one look at the host, and never
// retried.
func TestRedactionPastTheHostsLogRefused(t *testing.T) {
	c, f, a, src, _ := setup(t)
	ctx := context.Background()
	c.add("a")
	src.logs[org] = c.all
	junk := Entry{Committed: repo.Committed{Commit: repo.Commit{DID: org, Seq: 1_000_000, Prev: "x",
		Collection: delegation.CollectionVehicleControl}, CID: "bafyjunk"}, Redacted: true}
	assert.ErrorIs(t, f.Receive(ctx, &junk), ErrInvalid)
	assert.Equal(t, []int64{1}, a.seqs, "what the host does serve was taken on the way")
	assert.NoError(t, f.Halted(org))
}

// A redaction is unsigned, and the follower cannot tell from it what the
// commit was. So it never moves past one on its own: whoever sent it, the
// commit really at that seq is what applies.
func TestRedactionCannotHideACommit(t *testing.T) {
	c, f, a, src, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))
	two := c.add("b") // say, a tombstone someone wants hidden
	src.logs[org] = c.all

	// A redaction claiming seq 2, even one naming its real CID.
	disguised := Entry{Committed: repo.Committed{Commit: repo.Commit{DID: org, Seq: 2, Prev: one.CID,
		Collection: delegation.CollectionVehicleControl}, CID: two.CID}, Redacted: true}
	require.NoError(t, f.Receive(ctx, &disguised))
	assert.Equal(t, []int64{1, 2}, a.seqs, "the commit at seq 2 applied, as what it is")
	assert.NoError(t, f.Halted(org))
}

// The org's own host is the one that could lie about a seq. One that will
// not serve a commit whole stops the follower there: nothing past it applies.
func TestHostThatRedactsStopsTheFollower(t *testing.T) {
	c, f, a, src, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))
	op := c.opening("did:dimo:car")
	three := c.add("b")
	src.logs[org] = c.all
	src.redact = true

	e := FeedEntry(op)
	assert.ErrorIs(t, f.Receive(ctx, &e), ErrGap)
	assert.ErrorIs(t, f.Receive(ctx, ent(three)), ErrGap)
	assert.Equal(t, []int64{1}, a.seqs)

	f.Source = nil
	assert.ErrorIs(t, f.Receive(ctx, &e), ErrGap, "nor without a host to ask")
}

// Only openings are ever redacted. A redaction that claims any other
// collection, or that carries what a redaction drops, is refused.
func TestRedactionOfOtherCollectionsRefused(t *testing.T) {
	c, f, _, _, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))
	two := c.next("b", `{"name":"b"}`)
	hidden := FeedEntry(two)
	hidden.Redacted, hidden.Record, hidden.Sig, hidden.RKey = true, nil, "", ""
	assert.ErrorIs(t, f.Receive(ctx, &hidden), ErrInvalid)

	op := c.nextIn(delegation.CollectionVehicleControl, "did:dimo:car", `{"controller":"x","era":0,"salt":"s"}`)
	leaky := Entry{Committed: op, Redacted: true}
	assert.ErrorIs(t, f.Receive(ctx, &leaky), ErrInvalid, "a redaction carrying the record is not one")
}

// An opening is private unless its controller marked it public. A public one
// travels whole, and a follower applies it like any other commit; anything
// that does not read as an opening stays private.
func TestOpeningsArePrivateUnlessMarkedPublic(t *testing.T) {
	c, f, a, _, _ := setup(t)
	ctx := context.Background()
	private := c.opening("did:dimo:car1")
	assert.True(t, FeedEntry(private).Redacted)

	public := c.publicOpening("did:dimo:car2")
	e := FeedEntry(public)
	assert.False(t, e.Redacted)
	assert.Contains(t, string(e.Record), `"public":true`)

	odd := c.nextIn(delegation.CollectionVehicleControl, "did:dimo:car3", `{"public":"yes"}`)
	assert.True(t, FeedEntry(odd).Redacted, "a record that does not decode stays private")

	// A follower that sees a public opening on the stream needs nothing from
	// the host, and applies it.
	f.Source = nil
	f2 := &Follower{Keys: f.Keys, Apply: a.apply}
	one := newChain(t, org, c.key)
	one.add("a")
	pub := one.publicOpening("did:dimo:car4")
	require.NoError(t, f2.Receive(ctx, ent(one.all[0])))
	pe := FeedEntry(pub)
	require.NoError(t, f2.Receive(ctx, &pe))
	assert.Equal(t, []int64{1, 2}, a.seqs)
}

func (c *chain) publicOpening(vehicle string) repo.Committed {
	c.t.Helper()
	cm := c.nextIn(delegation.CollectionVehicleControl, vehicle,
		fmt.Sprintf(`{"controller":%q,"era":0,"public":true,"salt":"c2VjcmV0"}`, c.did))
	c.head = cm
	c.all = append(c.all, cm)
	return cm
}
