package orghost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nodeReg is node's registration as node-control sends it: its dauth on
// dauth.<node>.example, asserting the shared dauth DID and dids.
func nodeReg(node string, dids ...string) store.IssuerRegistration {
	iss := "https://dauth." + node + ".example/signin"
	return store.IssuerRegistration{NodeID: node, DauthIssuer: iss, JWKSURL: iss + "/keys",
		IssuerDIDs: append([]string{store.SharedIssuerDID}, dids...), UpdatedBy: "did:dimo:nc"}
}

const (
	n1Issuer = "https://dauth.n1.example/signin"
	din1DID  = "did:dimo:din1"
)

// flakyIssuers is an IssuerStore whose lists fail while a test says so.
type flakyIssuers struct {
	store.IssuerStore
	mu  sync.Mutex
	err error
}

func (f *flakyIssuers) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *flakyIssuers) ListIssuers(ctx context.Context) ([]store.IssuerRegistration, error) {
	f.mu.Lock()
	err := f.err
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return f.IssuerStore.ListIssuers(ctx)
}

// testClock is a clock a test moves.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// flakyRegistry is a loaded registry holding n1, over a store that can fail
// and a pinned clock.
func flakyRegistry(t *testing.T) (*IssuerRegistry, *flakyIssuers, *testClock) {
	t.Helper()
	st := &flakyIssuers{IssuerStore: store.NewMemoryStore()}
	_, err := st.PutIssuer(t.Context(), nodeReg("n1", din1DID))
	require.NoError(t, err)
	clock := newTestClock()
	r := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)
	r.now = clock.now
	require.NoError(t, r.Reload(t.Context()))
	return r, st, clock
}

func TestValidateRegistration(t *testing.T) {
	const static = "https://auth.test"
	reserved := map[string]bool{"did:dimo:nc": true, "did:dimo:dimo": true}
	dids := []string{"did:dimo:dauth", "did:dimo:din1", "did:dimo:vt1"}

	for name, reg := range map[string]store.IssuerRegistration{
		"BYO":     {NodeID: "n1", DauthIssuer: "https://dauth.nodes.acme.com/signin", JWKSURL: "https://dauth.nodes.acme.com/signin/keys", IssuerDIDs: dids},
		"managed": {NodeID: "acme-fleet", DauthIssuer: "https://dauth.acme-fleet.dimonodes.net/signin", JWKSURL: "https://dauth.acme-fleet.dimonodes.net/signin/keys", IssuerDIDs: dids},
		"port":    {NodeID: "1", DauthIssuer: "https://dauth.n1.example:8443/signin", JWKSURL: "https://dauth.n1.example:8443/signin/keys", IssuerDIDs: dids[:1]},
	} {
		assert.NoError(t, ValidateRegistration(reg, static, reserved), name)
	}

	valid := func() store.IssuerRegistration { return nodeReg("n1", "did:dimo:din1") }
	check := func(field, value string, mutate func(r *store.IssuerRegistration)) {
		t.Helper()
		reg := valid()
		mutate(&reg)
		err := ValidateRegistration(reg, static, reserved)
		assert.ErrorIs(t, err, ErrInvalid, "%s %q", field, value)
		assert.ErrorContains(t, err, field, "%s %q", field, value)
	}
	for _, id := range []string{"", "N1", "a_b", "-a", "a-", "a.b", "n1\n", strings.Repeat("a", 64)} {
		check("nodeId", id, func(r *store.IssuerRegistration) { r.NodeID = id })
	}
	for _, iss := range []string{
		"", "http://dauth.n1.example/signin", "https://dauth.n1.example/signin/", "https://DAUTH.n1.example/signin",
		"https://dauth.n1.example:443/signin", "https://u@dauth.n1.example/signin", "https://auth.test/other", "https://auth.test:8443/x",
		"https://dauth.n1.example/" + strings.Repeat("a", maxIssuerURLLength),
	} {
		check("dauthIssuer", iss, func(r *store.IssuerRegistration) { r.DauthIssuer = iss })
	}
	for _, u := range []string{
		"", "http://dauth.n1.example/signin/keys", "https://evil.example/signin/keys",
		"https://dauth.n1.example:8443/keys", "https://dauth.n1.example/keys?x=1", "https://dauth.n1.example/keys/",
	} {
		check("jwksURL", u, func(r *store.IssuerRegistration) { r.JWKSURL = u })
	}
	for _, d := range [][]string{
		nil, {}, {"did:dimo:a", "did:dimo:b", "did:dimo:c", "did:dimo:d", "did:dimo:e"},
		{longDID(maxDIDLength + 1)}, {"did:dimo:a", "did:dimo:a"}, {"din1"}, {"did:dimo:nc"},
	} {
		check("issuerDIDs", strings.Join(d, ","), func(r *store.IssuerRegistration) { r.IssuerDIDs = d })
	}
}

func TestIssuerRegistry_LookupAndDIDs(t *testing.T) {
	r := NewIssuerRegistry(store.NewMemoryStore(), zerolog.Nop(), RegistryReloadInterval)
	prev, err := r.Put(t.Context(), nodeReg("n1", din1DID))
	require.NoError(t, err)
	assert.Nil(t, prev)

	reg, ok := r.Lookup(n1Issuer)
	require.True(t, ok, "a write here is loaded at once")
	assert.Equal(t, "n1", reg.NodeID)
	_, ok = r.Lookup(n1Issuer + "/")
	assert.False(t, ok, "iss is compared exactly")
	assert.True(t, r.NodeHolds("n1", din1DID))
	assert.False(t, r.NodeHolds("n1", "did:dimo:alice"))
	assert.False(t, r.NodeHolds("n2", din1DID), "another node's DID")
	assert.False(t, r.NodeHolds("", din1DID))
}

// Two replicas: a node removed through one stops being trusted by the other at
// its next reload.
func TestIssuerRegistry_ReloadDropsDeleted(t *testing.T) {
	ctx := t.Context()
	st := store.NewMemoryStore()
	a := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)
	b := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)
	_, err := a.Put(ctx, nodeReg("n1", din1DID))
	require.NoError(t, err)
	require.NoError(t, b.Reload(ctx))
	_, ok := b.Lookup(n1Issuer)
	require.True(t, ok)

	old, err := a.Delete(ctx, "n1")
	require.NoError(t, err)
	assert.Equal(t, "n1", old.NodeID)
	_, ok = a.Lookup(n1Issuer)
	assert.False(t, ok)
	_, ok = b.Lookup(n1Issuer)
	assert.True(t, ok, "until b reloads")
	require.NoError(t, b.Reload(ctx))
	_, ok = b.Lookup(n1Issuer)
	assert.False(t, ok)
	assert.False(t, b.NodeHolds("n1", din1DID))
}

func TestIssuerRegistry_ReloadFailureKeepsSnapshot(t *testing.T) {
	r, st, clock := flakyRegistry(t)
	down := errors.New("db down")
	st.fail(down)
	clock.advance(60 * time.Second)
	assert.ErrorIs(t, r.Reload(t.Context()), down)
	_, ok := r.Lookup(n1Issuer)
	assert.True(t, ok)
	assert.False(t, r.Stale())
}

// A replica that cannot read the registry cannot know who was removed from it,
// so it stops trusting every registered issuer.
func TestIssuerRegistry_StaleSnapshotFailsClosed(t *testing.T) {
	r, st, clock := flakyRegistry(t)
	st.fail(errors.New("db down"))
	clock.advance(150 * time.Second)
	require.Error(t, r.Reload(t.Context()))
	assert.False(t, r.Stale())
	_, ok := r.Lookup(n1Issuer)
	assert.True(t, ok)

	clock.advance(time.Second)
	assert.True(t, r.Stale())
	_, ok = r.Lookup(n1Issuer)
	assert.False(t, ok)
	assert.False(t, r.NodeHolds("n1", din1DID))

	st.fail(nil)
	require.NoError(t, r.Reload(t.Context()))
	assert.False(t, r.Stale())
	_, ok = r.Lookup(n1Issuer)
	assert.True(t, ok)
	assert.True(t, r.NodeHolds("n1", din1DID))
}

// heldIssuers holds its first list, after reading the rows, until released.
type heldIssuers struct {
	store.IssuerStore
	held          atomic.Bool
	read, release chan struct{}
}

func (h *heldIssuers) ListIssuers(ctx context.Context) ([]store.IssuerRegistration, error) {
	regs, err := h.IssuerStore.ListIssuers(ctx)
	// Not a sync.Once, whose Do would hold every later list too and so do the
	// registry's serialising for it.
	if h.held.CompareAndSwap(false, true) {
		close(h.read)
		<-h.release
	}
	return regs, err
}

// A periodic reload whose rows were read before a delete must not put the
// deleted issuer back over the delete's own reload.
func TestIssuerRegistry_ReloadsDontInterleave(t *testing.T) {
	mem := store.NewMemoryStore()
	_, err := mem.PutIssuer(t.Context(), nodeReg("n1", din1DID))
	require.NoError(t, err)
	st := &heldIssuers{IssuerStore: mem, read: make(chan struct{}), release: make(chan struct{})}
	r := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)

	var wg sync.WaitGroup
	wg.Go(func() { assert.NoError(t, r.Reload(context.Background())) })
	<-st.read
	wg.Go(func() {
		_, err := r.Delete(context.Background(), "n1")
		assert.NoError(t, err)
	})
	require.Eventually(t, func() bool {
		regs, _ := mem.ListIssuers(context.Background())
		return len(regs) == 0
	}, 5*time.Second, time.Millisecond, "the delete is stored")
	time.Sleep(20 * time.Millisecond) // let an unserialised reload finish first
	close(st.release)
	wg.Wait()
	_, ok := r.Lookup(n1Issuer)
	assert.False(t, ok)
	assert.False(t, r.Stale())
}

// listHook is an IssuerStore that calls hook in each list.
type listHook struct {
	store.IssuerStore
	hook func(ctx context.Context)
}

func (l *listHook) ListIssuers(ctx context.Context) ([]store.IssuerRegistration, error) {
	l.hook(ctx)
	return l.IssuerStore.ListIssuers(ctx)
}

// A snapshot is as old as the start of its query: a delete that lands while a
// slow query runs may be missing from it.
func TestIssuerRegistry_AgeCountsFromTheQuerysStart(t *testing.T) {
	clock := newTestClock()
	st := &listHook{IssuerStore: store.NewMemoryStore(), hook: func(context.Context) { clock.advance(9 * time.Second) }}
	r := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)
	r.now = clock.now
	g := prometheus.NewRegistry()
	require.NoError(t, r.RegisterMetrics(g))
	require.NoError(t, r.Reload(t.Context()))
	assert.Equal(t, float64(9), gaugeValue(t, g, "orghost_issuer_registry_snapshot_age_seconds"))
	clock.advance(RegistryStaleAfter*RegistryReloadInterval - 9*time.Second)
	assert.False(t, r.Stale())
	clock.advance(time.Second)
	assert.True(t, r.Stale())
}

// A database that hangs fails the reload in time for the next one, and for the
// staleness it must not outlast.
func TestIssuerRegistry_ReloadHasADeadline(t *testing.T) {
	assert.Less(t, registryReloadTimeout, RegistryReloadInterval)
	var deadline time.Time
	st := &listHook{IssuerStore: store.NewMemoryStore(), hook: func(ctx context.Context) { deadline, _ = ctx.Deadline() }}
	r := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)
	before := time.Now()
	require.NoError(t, r.Reload(context.Background()))
	require.False(t, deadline.IsZero(), "a reload has a deadline of its own")
	assert.WithinRange(t, deadline, before, time.Now().Add(registryReloadTimeout))
}

func TestIssuerRegistry_NewIsStaleUntilLoaded(t *testing.T) {
	st := store.NewMemoryStore()
	_, err := st.PutIssuer(t.Context(), nodeReg("n1", din1DID))
	require.NoError(t, err)
	r := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)
	assert.True(t, r.Stale())
	_, ok := r.Lookup(n1Issuer)
	assert.False(t, ok)
	require.NoError(t, r.Reload(t.Context()))
	assert.False(t, r.Stale())
	_, ok = r.Lookup(n1Issuer)
	assert.True(t, ok)
}

func gaugeValue(t *testing.T, g prometheus.Gatherer, name string) float64 {
	t.Helper()
	families, err := g.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() == name {
			require.Len(t, f.GetMetric(), 1)
			return f.GetMetric()[0].GetGauge().GetValue()
		}
	}
	t.Fatalf("no metric %s", name)
	return 0
}

func TestIssuerRegistry_Metrics(t *testing.T) {
	const age = "orghost_issuer_registry_snapshot_age_seconds"
	fresh := NewIssuerRegistry(store.NewMemoryStore(), zerolog.Nop(), RegistryReloadInterval)
	g := prometheus.NewRegistry()
	require.NoError(t, fresh.RegisterMetrics(g))
	assert.Equal(t, float64(-1), gaugeValue(t, g, age), "never loaded")

	r, st, clock := flakyRegistry(t)
	g = prometheus.NewRegistry()
	require.NoError(t, r.RegisterMetrics(g))
	st.fail(errors.New("db down"))
	require.Error(t, r.Reload(t.Context()))
	require.Error(t, r.Reload(t.Context()))
	assert.Equal(t, float64(2), testutil.ToFloat64(r.reloadFailures))
	clock.advance(42 * time.Second)
	assert.Equal(t, float64(42), gaugeValue(t, g, age))
	n, err := testutil.GatherAndCount(g, "orghost_issuer_registry_reload_failures_total")
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	assert.Error(t, r.RegisterMetrics(g), "twice on one registerer is an error, not a panic")
}

func TestIssuerRegistry_ListReadsStore(t *testing.T) {
	st := store.NewMemoryStore()
	a := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)
	b := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)
	_, err := a.Put(t.Context(), nodeReg("n1", din1DID))
	require.NoError(t, err)
	regs, err := b.List(t.Context())
	require.NoError(t, err)
	require.Len(t, regs, 1)
	assert.Equal(t, "n1", regs[0].NodeID)
}

func TestIssuerRegistry_NilIsEmpty(t *testing.T) {
	var r *IssuerRegistry
	_, ok := r.Lookup(n1Issuer)
	assert.False(t, ok)
	assert.False(t, r.NodeHolds("n1", din1DID))
	assert.False(t, r.Stale())
}

// lockedBuffer is a log sink a test reads while the host writes it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// lines decodes the JSON log lines written so far.
func (l *lockedBuffer) lines(t *testing.T) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for line := range strings.Lines(l.b.String()) {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &m), line)
		out = append(out, m)
	}
	return out
}

// Run says once that registered issuers are being refused, and once that they
// no longer are.
func TestIssuerRegistry_RunReloadsAndReports(t *testing.T) {
	var buf lockedBuffer
	st := &flakyIssuers{IssuerStore: store.NewMemoryStore()}
	r := NewIssuerRegistry(st, zerolog.New(&buf), 5*time.Millisecond)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	count := func(level string) int {
		n := 0
		for _, l := range buf.lines(t) {
			if l["level"] == level {
				n++
			}
		}
		return n
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		require.Eventually(t, ok, 10*time.Second, time.Millisecond, what)
	}
	_, err := st.PutIssuer(ctx, nodeReg("n1", din1DID))
	require.NoError(t, err)
	eventually("a row written elsewhere is picked up", func() bool { _, ok := r.Lookup(n1Issuer); return ok })
	st.fail(errors.New("db down"))
	eventually("stale is reported", func() bool { return count("error") > 0 })
	warned := count("warn")
	eventually("each failure warns", func() bool { return count("warn") >= warned+3 })
	assert.Equal(t, 1, count("error"), "stale is reported once")
	st.fail(nil)
	eventually("recovery is reported", func() bool { return count("info") > 0 })
	eventually("and the issuer is back", func() bool { _, ok := r.Lookup(n1Issuer); return ok })
}
