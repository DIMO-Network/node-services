package admit

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

// clock is a settable test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// relayDirectory serves the fixture's relay key and points the admitter at
// it through a key cache on clk.
func relayDirectory(t *testing.T, f *fixture, clk *clock, waiting func()) (*directory, *KeyCache) {
	t.Helper()
	dir := newDirectory(t, map[string]*ecdsa.PublicKey{relay + "#signing": &f.relayKey.PublicKey})
	kc := newKeyCache(client.New(dir.srv.URL), time.Minute, nil, clk.now, waiting)
	f.admit.Keys = kc
	return dir, kc
}

// A batch of 100 events from one source resolves the source's DID once, and
// the next batch within the TTL not at all.
func TestKeyCache_OneGETPerSource(t *testing.T) {
	f := newFixture(t)
	clk := &clock{t: f.now}
	dir, _ := relayDirectory(t, f, clk, nil)
	good := f.signed(f.event(car)).json()
	parts := make([]string, 100)
	for i := range parts {
		parts[i] = good
	}
	body := []byte("[" + strings.Join(parts, ",") + "]")

	_, err := f.admit.Admit(context.Background(), relay, body)
	require.NoError(t, err)
	assert.Equal(t, int32(1), dir.gets.Load())
	_, err = f.admit.Admit(context.Background(), relay, body)
	require.NoError(t, err)
	assert.Equal(t, int32(1), dir.gets.Load())
}

// A cached document expires after the TTL and is fetched again, so a key the
// source revoked stops verifying within the TTL.
func TestKeyCache_TTLExpiryRefetches(t *testing.T) {
	f := newFixture(t)
	clk := &clock{t: f.now}
	dir, kc := relayDirectory(t, f, clk, nil)
	kid := relay + "#signing"

	_, err := kc.Key(context.Background(), kid)
	require.NoError(t, err)
	clk.add(53 * time.Second) // the TTL less its 10% jitter, and a second
	_, err = kc.Key(context.Background(), kid)
	require.NoError(t, err)
	assert.Equal(t, int32(1), dir.gets.Load(), "fresh within the TTL")

	dir.setKeys(t, nil)       // the key is revoked
	clk.add(14 * time.Second) // past the TTL plus its 10% jitter
	_, err = kc.Key(context.Background(), kid)
	assert.ErrorIs(t, err, provenance.ErrUnknownKey)
	assert.Equal(t, int32(2), dir.gets.Load())
}

// A DID the directory refuses (404) is remembered for the negative TTL, 10s.
func TestKeyCache_NotFoundIsNegativeCached(t *testing.T) {
	f := newFixture(t)
	clk := &clock{t: f.now}
	dir, kc := relayDirectory(t, f, clk, nil)
	dir.status.Store(http.StatusNotFound)
	kid := relay + "#signing"

	for range 3 {
		_, err := kc.Key(context.Background(), kid)
		require.ErrorIs(t, err, client.ErrNotFound)
	}
	assert.Equal(t, int32(1), dir.gets.Load())

	dir.status.Store(0) // registered since
	clk.add(9 * time.Second)
	_, err := kc.Key(context.Background(), kid)
	require.ErrorIs(t, err, client.ErrNotFound)
	clk.add(time.Second)
	_, err = kc.Key(context.Background(), kid)
	require.NoError(t, err)
	assert.Equal(t, int32(2), dir.gets.Load())
}

// An outage is never remembered: each check asks again.
func TestKeyCache_OutageIsNotCached(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		f := newFixture(t)
		clk := &clock{t: f.now}
		dir, kc := relayDirectory(t, f, clk, nil)
		dir.status.Store(int32(status))
		for range 3 {
			_, err := kc.Key(context.Background(), relay+"#signing")
			var se *client.StatusError
			require.ErrorAs(t, err, &se)
		}
		assert.Equal(t, int32(3), dir.gets.Load(), status)
	}
}

// A kid the cached document does not list is rechecked once the document is
// older than the negative TTL, so a key the source just added verifies within
// 10s rather than the full TTL.
func TestKeyCache_UnknownKeyRechecksAfterNegativeTTL(t *testing.T) {
	f := newFixture(t)
	clk := &clock{t: f.now}
	dir, kc := relayDirectory(t, f, clk, nil)
	added := newKey(t)
	kid := relay + "#added"

	_, err := kc.Key(context.Background(), kid)
	require.ErrorIs(t, err, provenance.ErrUnknownKey)
	dir.setKeys(t, map[string]*ecdsa.PublicKey{relay + "#signing": &f.relayKey.PublicKey, kid: &added.PublicKey})
	clk.add(5 * time.Second)
	_, err = kc.Key(context.Background(), kid)
	require.ErrorIs(t, err, provenance.ErrUnknownKey)
	assert.Equal(t, int32(1), dir.gets.Load())

	clk.add(5 * time.Second)
	_, err = kc.Key(context.Background(), kid)
	require.NoError(t, err)
	assert.Equal(t, int32(2), dir.gets.Load())
	_, err = kc.Key(context.Background(), relay+"#signing")
	require.NoError(t, err)
	assert.Equal(t, int32(2), dir.gets.Load(), "the refreshed document serves the other kid")
}

// Concurrent misses on one DID share one directory read.
func TestKeyCache_ConcurrentMissesCollapse(t *testing.T) {
	f := newFixture(t)
	clk := &clock{t: f.now}
	const n = 8
	var waiting sync.WaitGroup
	waiting.Add(n)
	dir, kc := relayDirectory(t, f, clk, waiting.Done)
	dir.hang.Store(true)

	errs := make(chan error, n)
	for range n {
		go func() {
			_, err := kc.Key(context.Background(), relay+"#signing")
			errs <- err
		}()
	}
	waitFor(t, &waiting) // every caller has joined the read
	dir.release()
	for range n {
		require.NoError(t, <-errs)
	}
	assert.Equal(t, int32(1), dir.gets.Load())
}

// did:key identifiers never reach the directory.
func TestKeyCache_DIDKeyIsLocal(t *testing.T) {
	f := newFixture(t)
	clk := &clock{t: f.now}
	dir, kc := relayDirectory(t, f, clk, nil)
	_, err := kc.Key(context.Background(), f.machine.KID)
	require.NoError(t, err)
	assert.Zero(t, dir.gets.Load())
}

// The cache is bounded, and dropping makes room from expired entries first.
func TestKeyCache_Bounded(t *testing.T) {
	f := newFixture(t)
	clk := &clock{t: f.now}
	dir, kc := relayDirectory(t, f, clk, nil)
	kc.docs.setMax(4)
	_, err := kc.Key(context.Background(), relay+"#signing")
	require.NoError(t, err)
	for i := range 3 { // unknown DIDs: 404, negative-cached
		_, err := kc.Key(context.Background(), fmt.Sprintf("did:dimo:gone%d#signing", i))
		require.ErrorIs(t, err, client.ErrNotFound)
	}
	assert.Equal(t, 4, kc.docs.len())

	clk.add(11 * time.Second) // the refusals expire, the relay's document does not
	_, err = kc.Key(context.Background(), "did:dimo:gone9#signing")
	require.ErrorIs(t, err, client.ErrNotFound)
	assert.Equal(t, 2, kc.docs.len(), "expired entries go first")
	gets := dir.gets.Load()
	_, err = kc.Key(context.Background(), relay+"#signing")
	require.NoError(t, err)
	assert.Equal(t, gets, dir.gets.Load(), "the live document was kept")

	for i := range 10 { // all live: the cache still stays within its bound
		_, _ = kc.Key(context.Background(), fmt.Sprintf("did:dimo:more%d#signing", i))
		assert.LessOrEqual(t, kc.docs.len(), 4)
	}
}

// waitFor waits for wg, failing the test rather than hanging when the code
// under test never reaches the hook.
func waitFor(t *testing.T, wg *sync.WaitGroup) {
	t.Helper()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("callers never reached the shared read")
	}
}

// Directory reads take from the upstream limiter; a wait for the global turn
// that would outlast its bound is an outage, not cached.
func TestKeyCache_UpstreamLimited(t *testing.T) {
	f := newFixture(t)
	dir := newDirectory(t, map[string]*ecdsa.PublicKey{relay + "#signing": &f.relayKey.PublicKey})
	kc := NewKeyCache(client.New(dir.srv.URL), time.Minute, NewPacer(rate.Every(time.Hour), 1, 1000, 1000, 100))
	_, err := kc.Key(context.Background(), relay+"#signing")
	require.NoError(t, err, "the burst admits the first read")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err = kc.Key(ctx, "did:dimo:other#signing")
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Equal(t, int32(1), dir.gets.Load(), "the limited read never reached the directory")
	assert.Equal(t, 1, kc.docs.len(), "an outage is not cached")
}

// A shared directory read whose leader gives up while it waits on the pace
// still answers the follower that is waiting for it.
func TestKeyCache_LeaderLeavingDoesNotFailFollower(t *testing.T) {
	f := newFixture(t)
	dir := newDirectory(t, map[string]*ecdsa.PublicKey{relay + "#signing": &f.relayKey.PublicKey})
	p := NewPacer(rate.Every(300*time.Millisecond), 1, 1000, 1000, 100)
	require.True(t, p.global.Allow(), "spend the burst: the next read waits ~300 ms")
	joined := make(chan struct{}, 2)
	kc := newKeyCache(client.New(dir.srv.URL), time.Minute, p, time.Now, func() { joined <- struct{}{} })

	leaderCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	leader := make(chan error, 1)
	go func() {
		_, err := kc.Key(leaderCtx, relay+"#signing")
		leader <- err
	}()
	<-joined
	follower := make(chan error, 1)
	go func() {
		_, err := kc.Key(context.Background(), relay+"#signing")
		follower <- err
	}()
	<-joined
	assert.ErrorIs(t, <-leader, context.DeadlineExceeded)
	require.NoError(t, <-follower, "the follower gets the shared read")
	assert.Equal(t, int32(1), dir.gets.Load())
}

// The directory read of a DID is shared by every relay that needs it. A relay
// whose share of the pace is spent waits on that share alone, before it
// starts or joins the read: another relay reading the same DID is neither
// held behind the share nor failed by it.
func TestKeyCache_SpentShareDoesNotHoldOtherRelays(t *testing.T) {
	const relayA = "did:dimo:relaya"
	ctxA := withSource(context.Background(), relayA)
	ctxB := withSource(context.Background(), relay)

	t.Run("relay A would lead the read", func(t *testing.T) {
		f := newFixture(t)
		dir := newDirectory(t, map[string]*ecdsa.PublicKey{relay + "#signing": &f.relayKey.PublicKey})
		// Global pace ample; each relay one call a second, burst 1.
		p := NewPacer(10_000, 10_000, rate.Every(time.Second), 1, 100)
		require.True(t, p.sources.get(relayA).Allow(), "relay A spends its share")
		kc := NewKeyCache(client.New(dir.srv.URL), time.Minute, p)

		doneA := make(chan error, 1)
		go func() {
			_, err := kc.Key(ctxA, relay+"#signing")
			doneA <- err
		}()
		time.Sleep(50 * time.Millisecond) // relay A is waiting on its share
		start := time.Now()
		_, err := kc.Key(ctxB, relay+"#signing")
		require.NoError(t, err)
		assert.Less(t, time.Since(start), 300*time.Millisecond, "relay B is not held behind relay A's share")
		select {
		case err := <-doneA:
			t.Fatalf("relay A finished before its share refilled (err %v)", err)
		default:
		}
		require.NoError(t, <-doneA, "relay A gets the document once its share refills")
		assert.Equal(t, int32(1), dir.gets.Load(), "relay A finds relay B's read cached")
	})

	t.Run("relay A joins relay B's read", func(t *testing.T) {
		f := newFixture(t)
		dir := newDirectory(t, map[string]*ecdsa.PublicKey{relay + "#signing": &f.relayKey.PublicKey})
		p := NewPacer(rate.Every(300*time.Millisecond), 1, rate.Every(time.Hour), 1, 100)
		require.True(t, p.global.Allow(), "spend the global burst: relay B's read waits ~300 ms")
		require.True(t, p.sources.get(relayA).Allow(), "relay A spends its share")
		joined := make(chan struct{}, 2)
		kc := newKeyCache(client.New(dir.srv.URL), time.Minute, p, time.Now, func() { joined <- struct{}{} })

		doneB := make(chan error, 1)
		go func() {
			_, err := kc.Key(ctxB, relay+"#signing")
			doneB <- err
		}()
		<-joined // relay B leads the read
		ctx, cancel := context.WithTimeout(ctxA, 100*time.Millisecond)
		defer cancel()
		_, err := kc.Key(ctx, relay+"#signing")
		require.ErrorIs(t, err, ErrUnavailable, "relay A's spent share fails relay A")
		require.NoError(t, <-doneB, "relay B gets its read")
		assert.Equal(t, int32(1), dir.gets.Load())
		assert.Equal(t, 1, kc.docs.len())
	})
}

// A directory read that waits for its global turn still gets its full read
// timeout once the wait ends.
func TestKeyCache_ReadGetsFullTimeoutAfterPaceWait(t *testing.T) {
	p := NewPacer(rate.Every(300*time.Millisecond), 1, 1000, 1000, 100)
	require.True(t, p.global.Allow(), "spend the burst: the read waits ~300 ms")
	var (
		left        time.Duration
		hasDeadline bool
	)
	d := newDocCache(func(ctx context.Context, _ string) (string, error) {
		var dl time.Time
		dl, hasDeadline = ctx.Deadline()
		left = time.Until(dl)
		return "doc", nil
	}, time.Minute, time.Now, nil)
	d.upstream = p
	start := time.Now()
	doc, err := d.Resolve(withSource(context.Background(), relay), "did:dimo:x")
	require.NoError(t, err)
	assert.Equal(t, "doc", doc)
	assert.GreaterOrEqual(t, time.Since(start), 250*time.Millisecond, "the read waited for its global turn")
	require.True(t, hasDeadline)
	assert.Greater(t, left, keyReadTimeout-100*time.Millisecond, "the read timeout starts after the wait")
}
