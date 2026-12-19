package admit

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"golang.org/x/sync/singleflight"
)

const (
	// DefaultKeyTTL is how long a resolved DID document is reused: the same
	// bound on a key revocation as the grant TTL puts on a grant revocation.
	DefaultKeyTTL = time.Minute
	// keyRefusalTTL is how long the directory refusing a DID (unknown,
	// deactivated, unusable) is remembered, and how stale a cached document
	// may be before a kid it does not list sends din back to the directory.
	keyRefusalTTL = 10 * time.Second
	// keyReadTimeout bounds one directory read, counted from the end of its
	// wait for a global turn. The read is shared by every admission waiting
	// on it, so it does not stop when one of them gives up; without a bound
	// of its own a hung directory would hold them all for the client's 30
	// seconds.
	keyReadTimeout = 5 * time.Second
	// maxKeyDocs bounds the DIDs the cache holds.
	maxKeyDocs = 10_000
)

// KeyCache is provenance.Keys over the directory, caching each DID's
// document, so a batch of events from one source costs one directory read
// rather than one per event (and one more per DID producer). It is safe for
// concurrent use.
//
//   - A document is reused for the TTL, give or take 10%.
//   - The directory refusing a DID (400, 404, 410, 422) is remembered for 10
//     seconds.
//   - Anything else (429, 401/403/407 from a proxy, 5xx, a timeout) is an
//     outage and never remembered.
//   - A kid the cached document does not list is checked against the
//     directory again once the document is 10 seconds old, so a key the
//     source just added verifies within 10 seconds.
//   - Concurrent misses on one DID share one read.
//
// did:key identifiers are decoded locally and never reach the directory.
type KeyCache struct {
	keys     provenance.Keys
	docs     docStore
	upstream *Pacer
}

// docStore is the part of docCache that KeyCache reaches past the Resolver
// interface; docCache's type parameter (the directory's DID document type)
// cannot be named outside did-directory.
type docStore interface {
	// recheck drops did's cached document when it is at least keyRefusalTTL
	// old, and reports whether it did.
	recheck(did string) bool
	setMax(n int)
	len() int
}

// NewKeyCache returns a KeyCache over the directory dir, reusing documents
// for ttl (DefaultKeyTTL when zero). Directory reads are paced by upstream
// (the Admitter's Upstream; nil = no pacing): each caller that misses takes a
// turn from its own relay's share, and the read itself one global turn.
func NewKeyCache(dir *client.Client, ttl time.Duration, upstream *Pacer) *KeyCache {
	return newKeyCache(dir, ttl, upstream, time.Now, nil)
}

// newKeyCache is NewKeyCache with a clock and a hook called by each caller
// once it waits on a directory read, for tests.
func newKeyCache(dir *client.Client, ttl time.Duration, upstream *Pacer, now func() time.Time, waiting func()) *KeyCache {
	d := newDocCache(dir.Resolve, ttl, now, waiting)
	d.upstream = upstream
	return &KeyCache{keys: provenance.DIDKeys{Directory: d}, docs: d, upstream: upstream}
}

// Key implements provenance.Keys.
func (k *KeyCache) Key(ctx context.Context, kid string) (*didkey.PublicKey, error) {
	pub, err := k.keys.Key(ctx, kid)
	if errors.Is(err, provenance.ErrUnknownKey) {
		if id, _, ok := strings.Cut(kid, "#"); ok && !strings.HasPrefix(id, "did:key:") && k.docs.recheck(id) {
			return k.keys.Key(ctx, kid)
		}
	}
	return pub, err
}

var _ provenance.Keys = (*KeyCache)(nil)

// docCache caches what resolve answers per DID. D is the directory's DID
// document type, inferred from the resolve function.
type docCache[D any] struct {
	resolve  func(ctx context.Context, did string) (D, error)
	upstream *Pacer
	ttl      time.Duration
	now      func() time.Time
	waiting  func()
	reads    singleflight.Group

	mu      sync.Mutex
	entries map[string]docEntry[D]
	limit   int
}

// docEntry is one answer: a document, or the directory's refusal.
type docEntry[D any] struct {
	doc       D
	err       error
	fetchedAt time.Time
	until     time.Time
}

func newDocCache[D any](resolve func(context.Context, string) (D, error), ttl time.Duration, now func() time.Time, waiting func()) *docCache[D] {
	if ttl <= 0 {
		ttl = DefaultKeyTTL
	}
	return &docCache[D]{resolve: resolve, ttl: ttl, now: now, waiting: waiting, entries: map[string]docEntry[D]{}, limit: maxKeyDocs}
}

// Resolve implements provenance.Resolver.
func (c *docCache[D]) Resolve(ctx context.Context, did string) (D, error) {
	var zero D
	if e, ok := c.cached(did); ok {
		return e.doc, e.err
	}
	// The caller's own relay share, on its own ctx, before it starts or
	// joins the read: the read is keyed on the DID alone, so it may serve
	// callers from other relays, and none of them may wait on this one's
	// share.
	if err := c.upstream.takeShare(ctx); err != nil {
		return zero, err
	}
	ch := c.reads.DoChan(did, func() (any, error) {
		// A read that finished after this caller missed has filled the cache.
		if e, ok := c.cached(did); ok {
			return e, nil
		}
		return c.fetch(ctx, did)
	})
	if c.waiting != nil {
		c.waiting()
	}
	select {
	case res := <-ch:
		if res.Err != nil {
			return zero, res.Err
		}
		e := res.Val.(docEntry[D])
		return e.doc, e.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

func (c *docCache[D]) cached(did string) (docEntry[D], bool) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[did]
	if !ok || !now.Before(e.until) {
		return docEntry[D]{}, false
	}
	return e, true
}

// fetch reads did from the directory. A document or a refusal is cached and
// returned as an entry; an outage is returned as the error, uncached.
func (c *docCache[D]) fetch(ctx context.Context, did string) (docEntry[D], error) {
	// The shared read's global turn, detached from the leader and bounded on
	// its own; the read then gets its full timeout, so a long wait does not
	// leave it too little time to answer.
	if err := c.upstream.takeGlobal(ctx); err != nil {
		return docEntry[D]{}, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyReadTimeout)
	defer cancel()
	doc, err := c.resolve(ctx, did)
	now := c.now()
	// Jittered, so the documents one batch fills do not all expire together.
	e := docEntry[D]{doc: doc, fetchedAt: now, until: now.Add(jittered(c.ttl))}
	switch {
	case err == nil:
	case directoryRefused(err):
		e.err, e.until = err, now.Add(keyRefusalTTL)
	default:
		return docEntry[D]{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[did]; !ok && len(c.entries) >= c.limit {
		makeRoom(c.entries, c.limit, now, func(e docEntry[D]) time.Time { return e.until })
	}
	c.entries[did] = e
	return e, nil
}

func (c *docCache[D]) recheck(did string) bool {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[did]
	if !ok || now.Sub(e.fetchedAt) < keyRefusalTTL {
		return false
	}
	delete(c.entries, did)
	return true
}

func (c *docCache[D]) setMax(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.limit = n
}

func (c *docCache[D]) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// directoryRefused reports whether err is the directory answering that it
// will not resolve the DID: malformed (400), unknown (404), deactivated (410)
// or unusable (422). Such a DID is the source's fault and will not start
// working on a retry. Any other status, 4xx included, is not taken as final:
// din reaches the directory through Cloudflare and Traefik, and a 401, 403 or
// 407 from one of them is din's problem, not the relay's.
func directoryRefused(err error) bool {
	if errors.Is(err, client.ErrNotFound) || errors.Is(err, client.ErrGone) {
		return true
	}
	var se *client.StatusError
	return errors.As(err, &se) && (se.Status == http.StatusBadRequest || se.Status == http.StatusUnprocessableEntity)
}

// makeRoom drops m's entries that expired by now and, when that leaves it at
// least limit, arbitrary live entries until it holds 90% of limit, so a cache
// full of live entries does not sweep on every insert.
func makeRoom[K comparable, V any](m map[K]V, limit int, now time.Time, until func(V) time.Time) {
	for k, v := range m {
		if !now.Before(until(v)) {
			delete(m, k)
		}
	}
	target := limit * 9 / 10
	if len(m) < limit {
		return
	}
	for k := range m {
		if len(m) <= target {
			break
		}
		delete(m, k)
	}
}
