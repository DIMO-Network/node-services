package orgfeed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	dimocrypto "github.com/DIMO-Network/node-services/did-directory/internal/crypto"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const org = "did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa"

type keySigner struct{ key *ecdsa.PrivateKey }

func (s keySigner) SignDomain(ctx context.Context, _, domain string, data []byte) (string, error) {
	key, err := didkey.NewECDSASigner(s.key)
	if err != nil {
		return "", err
	}
	return key.SignDomain(ctx, domain, data)
}

func (s keySigner) PublicKey(context.Context, string) (string, error) {
	return dimocrypto.EncodeDIDKey(&s.key.PublicKey)
}

func newKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	didKey, err := dimocrypto.EncodeDIDKey(&key.PublicKey)
	require.NoError(t, err)
	return key, didKey
}

// chain builds an org's log as a host would: signed, chained, canonical.
type chain struct {
	t    *testing.T
	did  string
	key  *ecdsa.PrivateKey
	head repo.Committed
	all  []repo.Committed
	at   time.Time
}

func newChain(t *testing.T, did string, key *ecdsa.PrivateKey) *chain {
	return &chain{t: t, did: did, key: key, at: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

// next signs the commit after head without adding it to the chain.
func (c *chain) next(rkey string, record string) repo.Committed {
	c.t.Helper()
	return c.nextIn("network.dimo.org.tag", rkey, record)
}

func (c *chain) nextIn(collection, rkey string, record string) repo.Committed {
	c.t.Helper()
	cm := repo.Committed{Commit: repo.Commit{
		DID: c.did, Seq: c.head.Seq + 1, Prev: c.head.CID, Rev: repo.NewTID(), Op: repo.OpCreate,
		Collection: collection, RKey: rkey, Record: json.RawMessage(record),
		CommittedAt: c.at.Add(time.Duration(c.head.Seq) * time.Minute),
	}}
	require.NoError(c.t, repo.Sign(context.Background(), keySigner{c.key}, &cm.Commit))
	var err error
	cm.CID, err = cm.Commit.CID()
	require.NoError(c.t, err)
	return cm
}

// ent is a commit as the stream carries it, unredacted.
func ent(c repo.Committed) *Entry { return &Entry{Committed: c} }

// add signs the next commit and appends it.
func (c *chain) add(rkey string) repo.Committed {
	c.t.Helper()
	cm := c.next(rkey, fmt.Sprintf(`{"name":%q}`, rkey))
	c.head = cm
	c.all = append(c.all, cm)
	return cm
}

// staticKeys answers one schedule per org, and a fresher one once asked to
// refresh, as the directory does after a rotation.
type staticKeys struct {
	mu        sync.Mutex
	schedules map[string]repo.KeySchedule
	fresh     map[string]repo.KeySchedule
	refreshes int
}

func (k *staticKeys) Keys(_ context.Context, org string, refresh bool) (repo.KeySchedule, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if refresh {
		k.refreshes++
		if s, ok := k.fresh[org]; ok {
			k.schedules[org] = s
		}
	}
	s, ok := k.schedules[org]
	if !ok {
		return nil, errors.New("no key")
	}
	return s, nil
}

// logSource serves an org's log as the host's /commits does, a page at a time.
type logSource struct {
	mu    sync.Mutex
	logs  map[string][]repo.Committed
	page  int
	err   error
	calls int
	// redact serves openings redacted, as a host that will not let this
	// follower see them would.
	redact bool
}

func (s *logSource) Commits(_ context.Context, org string, after int64) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	var out []Entry
	for _, c := range s.logs[org] {
		if c.Seq > after {
			e := Entry{Committed: c}
			if s.redact {
				e = FeedEntry(c)
			}
			out = append(out, e)
		}
		if s.page > 0 && len(out) == s.page {
			break
		}
	}
	return out, nil
}

type applied struct {
	mu      sync.Mutex
	seqs    []int64
	commits []repo.Committed
	fail    error
}

func (a *applied) apply(_ context.Context, c *repo.Committed) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		err := a.fail
		a.fail = nil
		return err
	}
	a.seqs = append(a.seqs, c.Seq)
	a.commits = append(a.commits, *c)
	return nil
}

func setup(t *testing.T) (*chain, *Follower, *applied, *logSource, *staticKeys) {
	key, didKey := newKey(t)
	c := newChain(t, org, key)
	keys := &staticKeys{schedules: map[string]repo.KeySchedule{org: repo.SingleKey(didKey)}}
	src := &logSource{logs: map[string][]repo.Committed{}}
	a := &applied{}
	f := &Follower{Keys: keys, Source: src, Apply: a.apply}
	return c, f, a, src, keys
}

func TestReceiveInOrder(t *testing.T) {
	c, f, a, _, _ := setup(t)
	ctx := context.Background()
	for _, rk := range []string{"a", "b", "c"} {
		cm := c.add(rk)
		require.NoError(t, f.Receive(ctx, ent(cm)))
	}
	assert.Equal(t, []int64{1, 2, 3}, a.seqs)
	h, err := f.head(ctx, org)
	require.NoError(t, err)
	assert.Equal(t, Head{Seq: 3, CID: c.head.CID}, h)
}

// A republished commit, or one that arrives again after a newer one, is
// applied once.
func TestReceiveDuplicate(t *testing.T) {
	c, f, a, _, _ := setup(t)
	ctx := context.Background()
	one, two := c.add("a"), c.add("b")
	require.NoError(t, f.Receive(ctx, ent(one)))
	require.NoError(t, f.Receive(ctx, ent(one)))
	require.NoError(t, f.Receive(ctx, ent(two)))
	require.NoError(t, f.Receive(ctx, ent(one)))
	assert.Equal(t, []int64{1, 2}, a.seqs)
}

// Anyone who may publish on the stream can put a commit under any org's
// subject. One the org's key did not sign is refused, applies nothing and,
// above all, cannot halt the org: a forgery at the head's seq is not a fork.
func TestReceiveForgery(t *testing.T) {
	c, f, a, _, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))

	thief, _ := newKey(t)
	forger := newChain(t, org, thief)
	forger.head = one
	forged := forger.next("x", `{"name":"x"}`)
	assert.ErrorIs(t, f.Receive(ctx, ent(forged)), ErrUnverified)

	atHead := newChain(t, org, thief).next("y", `{"name":"y"}`) // seq 1, as the head
	assert.ErrorIs(t, f.Receive(ctx, ent(atHead)), ErrUnverified)

	assert.NoError(t, f.Halted(org))
	two := c.add("b")
	require.NoError(t, f.Receive(ctx, ent(two)))
	assert.Equal(t, []int64{1, 2}, a.seqs)
}

// A commit past a gap pulls what is missing from the org's host first, so
// the follower applies every commit, in order, once.
func TestReceiveFillsGapFromSource(t *testing.T) {
	c, f, a, src, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	c.add("b")
	c.add("c")
	four := c.add("d")
	src.logs[org] = c.all
	src.page = 1

	require.NoError(t, f.Receive(ctx, ent(one)))
	require.NoError(t, f.Receive(ctx, ent(four)))
	assert.Equal(t, []int64{1, 2, 3, 4}, a.seqs)
}

func TestReceiveGapWithoutSource(t *testing.T) {
	c, f, a, src, _ := setup(t)
	ctx := context.Background()
	c.add("a")
	two := c.add("b")

	src.err = errors.New("host down")
	assert.Error(t, f.Receive(ctx, ent(two)))
	assert.Empty(t, a.seqs)

	src.err = nil
	assert.ErrorIs(t, f.Receive(ctx, ent(two)), ErrGap, "the host has nothing to fill it with yet")

	src.logs[org] = c.all
	require.NoError(t, f.Receive(ctx, ent(two)))
	assert.Equal(t, []int64{1, 2}, a.seqs)

	f.Source = nil
	three := c.add("c")
	c.add("d")
	five := c.add("e")
	require.NoError(t, f.Receive(ctx, ent(three)))
	assert.ErrorIs(t, f.Receive(ctx, ent(five)), ErrGap)
}

// Two different commits, both signed by the org's key, at one seq: the key's
// holder equivocated. The follower halts the org rather than pick one.
func TestReceiveForkHalts(t *testing.T) {
	c, f, a, _, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))
	twoA := c.next("b", `{"name":"b"}`)
	twoB := c.next("b", `{"name":"other"}`)
	require.NoError(t, f.Receive(ctx, ent(twoA)))
	c.head = twoA

	assert.ErrorIs(t, f.Receive(ctx, ent(twoB)), ErrForked)
	assert.ErrorIs(t, f.Halted(org), ErrForked)
	three := c.add("c")
	assert.ErrorIs(t, f.Receive(ctx, ent(three)), ErrHalted)
	assert.Equal(t, []int64{1, 2}, a.seqs)
}

// A validly signed commit whose prev is not the head forks the log too.
func TestReceivePrevMismatchHalts(t *testing.T) {
	c, f, _, _, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))
	other := newChain(t, org, c.key)
	other.add("z") // another seq 1, signed by the same key
	two := other.add("b")
	assert.ErrorIs(t, f.Receive(ctx, ent(two)), ErrForked)
}

// After a rotation the cached schedule does not know the new key; the
// follower asks the directory again once before refusing.
func TestReceiveRefreshesKeysOnce(t *testing.T) {
	c, f, a, _, keys := setup(t)
	ctx := context.Background()
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))

	oldKey := keys.schedules[org][0].Key
	newPriv, newDIDKey := newKey(t)
	rotation := one.CommittedAt.Add(30 * time.Second)
	keys.fresh = map[string]repo.KeySchedule{org: {{Key: oldKey}, {Key: newDIDKey, From: rotation}}}
	c.key = newPriv
	two := c.add("b")
	require.NoError(t, f.Receive(ctx, ent(two)))
	assert.Equal(t, 1, keys.refreshes)
	assert.Equal(t, []int64{1, 2}, a.seqs)
}

// What the host serves to fill a gap is verified like what the stream
// carries; a host serving a forgery fills nothing and halts nothing.
func TestSourceForgeryRefused(t *testing.T) {
	c, f, a, src, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))
	thief, _ := newKey(t)
	forger := newChain(t, org, thief)
	forger.head = one
	src.logs[org] = []repo.Committed{one, forger.add("x")}
	c.add("b")
	three := c.add("c")

	assert.ErrorIs(t, f.Receive(ctx, ent(three)), ErrUnverified)
	assert.NoError(t, f.Halted(org))
	assert.Equal(t, []int64{1}, a.seqs)
}

func TestApplyFailureRetries(t *testing.T) {
	c, f, a, _, _ := setup(t)
	ctx := context.Background()
	one := c.add("a")
	a.fail = errors.New("index down")
	assert.Error(t, f.Receive(ctx, ent(one)))
	require.NoError(t, f.Receive(ctx, ent(one)))
	assert.Equal(t, []int64{1}, a.seqs)
}

// CatchUp brings an org up to its host's head with nothing on the stream: a
// follower starting after commits it never saw.
func TestCatchUp(t *testing.T) {
	c, f, a, src, _ := setup(t)
	ctx := context.Background()
	for _, rk := range []string{"a", "b", "c", "d", "e"} {
		c.add(rk)
	}
	src.logs[org] = c.all
	src.page = 2
	require.NoError(t, f.CatchUp(ctx, org))
	assert.Equal(t, []int64{1, 2, 3, 4, 5}, a.seqs)
	require.NoError(t, f.CatchUp(ctx, org))
	assert.Equal(t, []int64{1, 2, 3, 4, 5}, a.seqs)
}

// Heads persist through the caller's store, so a restarted follower resumes.
func TestHeadsPersist(t *testing.T) {
	c, f, a, _, _ := setup(t)
	ctx := context.Background()
	heads := &MemoryHeads{}
	f.Heads = heads
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))

	restarted := &Follower{Keys: f.Keys, Source: f.Source, Apply: a.apply, Heads: heads}
	two := c.add("b")
	require.NoError(t, restarted.Receive(ctx, ent(two)))
	require.NoError(t, restarted.Receive(ctx, ent(one)))
	assert.Equal(t, []int64{1, 2}, a.seqs)
}

// A halt survives a restart: it is kept with the head, and a follower that
// starts on the same heads refuses the org as the one that halted it did.
func TestHaltPersists(t *testing.T) {
	c, f, _, _, _ := setup(t)
	ctx := context.Background()
	heads := &MemoryHeads{}
	f.Heads = heads
	one := c.add("a")
	require.NoError(t, f.Receive(ctx, ent(one)))
	other := c.next("b", `{"name":"other"}`)
	two := c.add("c")
	require.NoError(t, f.Receive(ctx, ent(two)))
	assert.ErrorIs(t, f.Receive(ctx, ent(other)), ErrForked)

	restarted := &Follower{Keys: f.Keys, Source: f.Source, Heads: heads, Apply: f.Apply}
	assert.ErrorIs(t, restarted.Receive(ctx, ent(c.add("d"))), ErrHalted)
	assert.ErrorIs(t, restarted.CatchUp(ctx, org), ErrHalted)
}

// The follower keeps a lock for an org only while one of its commits is being
// taken: orgs named by junk leave nothing behind.
func TestLocksAreReleased(t *testing.T) {
	c, f, _, _, _ := setup(t)
	ctx := context.Background()
	require.NoError(t, f.Receive(ctx, ent(c.add("a"))))
	junk := ent(c.add("b"))
	junk.DID = "did:dimo:nobody"
	_ = f.Receive(ctx, junk)
	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Empty(t, f.locks)
}
