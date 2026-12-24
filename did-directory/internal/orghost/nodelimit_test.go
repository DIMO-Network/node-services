package orghost

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	dirconfig "github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// limitedHost is a host with nodes n1 to n3 registered, on a clock the test
// moves, and the directory reads each request makes counted.
type limitedHost struct {
	*registryHost
	nodes map[string]*nodeDauth
	cars  int
}

func newLimitedHost(t *testing.T, buf *lockedBuffer, opts ...func(*Options)) *limitedHost {
	t.Helper()
	regs := []store.IssuerRegistration{nodeReg("n1", din1DID, "did:dimo:vt1"), nodeReg("n2", "did:dimo:din2"), nodeReg("n3", "did:dimo:din3")}
	h := &limitedHost{registryHost: newRegistryHost(t, regs, append([]func(*Options){logTo(buf)}, opts...)...), nodes: map[string]*nodeDauth{}}
	h.clock = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	for _, r := range regs {
		h.nodes[r.NodeID] = h.serveNode(r.NodeID)
	}
	return h
}

// ask calls /authorize over a vehicle not asked about before, so an admitted
// request reads the directory once. It returns the status and Retry-After.
func (h *limitedHost) ask(token string) (int, int) {
	h.t.Helper()
	h.cars++
	body, err := json.Marshal(AuthorizeRequest{Caller: renter, Vehicle: fmt.Sprintf("did:dimo:car%d", h.cars), Abilities: []string{"telemetry:read"}})
	require.NoError(h.t, err)
	req := httptest.NewRequest(http.MethodPost, "/authorize", bytes.NewReader(body))
	require.NoError(h.t, h.issuer.present(req, token))
	resp, err := h.app.Test(req, -1)
	require.NoError(h.t, err)
	defer func() { _ = resp.Body.Close() }()
	after, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
	return resp.StatusCode, after
}

func (h *limitedHost) node(node, did string) string { return h.nodes[node].identity(h.t, did) }

func (h *limitedHost) static() string { return h.issuer.identity(h.t, dauthDID) }

// admitted asserts the request was evaluated: there is no such car, so 403.
func (h *limitedHost) admitted(token, why string) {
	h.t.Helper()
	status, _ := h.ask(token)
	require.Equal(h.t, http.StatusForbidden, status, why)
}

func (h *limitedHost) limited(token, why string) {
	h.t.Helper()
	calls := h.directory.calls
	status, after := h.ask(token)
	require.Equal(h.t, http.StatusTooManyRequests, status, why)
	assert.GreaterOrEqual(h.t, after, 1, why)
	assert.Equal(h.t, calls, h.directory.calls, "%s: refused before the directory is read", why)
}

// One node over its rate is refused alone, whichever of its DIDs it calls as.
func TestNodeLimit_OneNodeIsLimitedAlone(t *testing.T) {
	var buf lockedBuffer
	h := newLimitedHost(t, &buf, func(o *Options) { o.NodeRatePerSecond, o.NodeBurst, o.AllNodesRatePerSecond = 2, 3, 50 })
	for _, did := range []string{din1DID, dauthDID, "did:dimo:vt1"} {
		h.admitted(h.node("n1", did), "within the burst")
	}
	assert.Equal(t, 3, h.directory.calls, "an admitted request reads the directory")
	for _, did := range []string{din1DID, dauthDID, "did:dimo:vt1", din1DID} {
		h.limited(h.node("n1", did), "the node's DIDs share its budget")
	}
	h.admitted(h.node("n2", dauthDID), "n2, whose dauth is the same DID")
	for range 60 {
		h.admitted(h.static(), "DIMO's own issuers are not limited")
	}
	// Nor does n1 get round its limit by signing its din in at DIMO's dauth.
	calls := h.directory.calls
	for range 20 {
		status, _ := h.ask(h.issuer.identity(t, din1DID))
		assert.Equal(t, http.StatusForbidden, status)
	}
	assert.Equal(t, calls, h.directory.calls, "refused before the directory is read")

	h.clock = h.clock.Add(500 * time.Millisecond)
	h.admitted(h.node("n1", din1DID), "two a second")
	h.limited(h.node("n1", din1DID), "and no more")

	limitLines := 0
	for _, l := range buf.lines(t) {
		if l["message"] == "registered node is over its rate on /authorize" {
			limitLines++
			assert.Equal(t, "n1", l["node"])
			assert.Equal(t, false, l["all_nodes"])
		}
	}
	assert.Equal(t, 1, limitLines, "said once a minute, however many are refused")
}

// All nodes together are held to the total, and DIMO's own issuers are not.
func TestNodeLimit_TotalLeavesRoomForStaticIssuers(t *testing.T) {
	var buf lockedBuffer
	h := newLimitedHost(t, &buf, func(o *Options) { o.NodeRatePerSecond, o.NodeBurst, o.AllNodesRatePerSecond = 3, 3, 3 })
	for range 3 {
		h.admitted(h.node("n1", din1DID), "n1")
		h.admitted(h.node("n2", "did:dimo:din2"), "n2")
	}
	h.admitted(h.node("n3", "did:dimo:din3"), "the total is spent, but n3 has had none of it")
	h.limited(h.node("n3", "did:dimo:din3"), "and gets no more")
	for range 20 {
		h.admitted(h.static(), "DIMO's own issuers have the rest")
	}
	h.clock = h.clock.Add(time.Second)
	h.admitted(h.node("n3", "did:dimo:din3"), "refilled")
}

// A node over its own rate takes nothing from the total.
func TestNodeLimit_RefusedRequestsDoNotSpendTheTotal(t *testing.T) {
	l := newNodeLimits(1, 1, 2)
	now := time.Now()
	for i := range 50 {
		ok, _, total := l.allow("n1", now)
		assert.Equal(t, i == 0, ok)
		assert.False(t, total)
	}
	for _, n := range []string{"n2", "n3", "n4"} {
		ok, _, _ := l.allow(n, now)
		assert.True(t, ok, n)
	}
	assert.Zero(t, l.all.common, "four requests of the total's four")
}

// Nodes that ask for all they may cannot take a quieter node's share of the
// total, and together get no more than the total.
func TestNodeLimit_BusyNodesDoNotStarveAnother(t *testing.T) {
	l := newNodeLimits(0, 0, 0)
	now := time.Now()
	const seconds = 60
	quiet, asked, busy := 0, 0, 0
	for ms := range seconds * 1000 {
		at := now.Add(time.Duration(ms) * time.Millisecond)
		if ms%10 == 0 {
			for i := range 6 {
				if ok, _, _ := l.allow(fmt.Sprintf("busy%d", i), at); ok {
					busy++
				}
			}
		}
		// Comes late, and stays under an equal share, 100/7.
		if ms > 5000 && ms%200 == 1 {
			asked++
			if ok, _, _ := l.allow("quiet", at); ok {
				quiet++
			}
		}
	}
	assert.Equal(t, asked, quiet, "all of the quiet node's requests pass")
	total := DefaultAllNodesRatePerSecond*seconds + 2*DefaultAllNodesRatePerSecond
	assert.LessOrEqual(t, busy+quiet, total+7, "a burst, the rate, and one request for each node that turns up")
	assert.Greater(t, busy+quiet, total-DefaultAllNodesRatePerSecond, "none of the total is wasted")

	ok, wait := true, time.Duration(0)
	for ok {
		ok, wait = l.all.allow("busy0", now.Add(seconds*time.Second))
	}
	assert.Positive(t, wait)
	assert.LessOrEqual(t, wait, time.Second)
}

// countedProofs counts what reaches the proof store.
type countedProofs struct {
	store.ProofStore
	recorded int
}

func (c *countedProofs) RecordProof(ctx context.Context, p store.Proof, now time.Time, perSubject int) error {
	c.recorded++
	return c.ProofStore.RecordProof(ctx, p, now, perSubject)
}

// What a node may not do is refused before its proof is recorded, which takes
// the database.
func TestNodeLimit_RefusedRequestsDoNotReachTheProofStore(t *testing.T) {
	var buf lockedBuffer
	h := newLimitedHost(t, &buf, func(o *Options) { o.NodeRatePerSecond, o.NodeBurst = 1, 2 })
	proofs := &countedProofs{ProofStore: store.NewMemoryProofs(0)}
	h.auth.UseProofStore(proofs, DefaultProofsPerSubject, []string{dauthDID})
	h.admitted(h.node("n1", din1DID), "within the burst")
	h.admitted(h.node("n1", din1DID), "within the burst")
	for range 5 {
		h.limited(h.node("n1", din1DID), "over it")
	}
	status, body, err := h.send(http.MethodGet, "/me/roles", h.node("n2", dauthDID), nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, "issuer_scope", body["code"])
	assert.Equal(t, 2, proofs.recorded)

	// Somebody without the node's credentials spends none of its rate.
	for range 5 {
		status, _ := h.ask("not a token")
		assert.Equal(t, http.StatusUnauthorized, status)
	}
	h.clock = h.clock.Add(time.Second)
	h.admitted(h.node("n1", din1DID), "one a second")
}

// A node only asks, so past its live proofs there is no second share for it.
func TestNodeLimit_NodesHaveOneShareOfProofs(t *testing.T) {
	var buf lockedBuffer
	h := newLimitedHost(t, &buf)
	h.auth.UseProofStore(store.NewMemoryProofs(0), 2, []string{dauthDID})
	for range 2 {
		h.admitted(h.node("n1", din1DID), "within its share")
	}
	h.limited(h.node("n1", din1DID), "past it")
	h.admitted(h.node("n2", "did:dimo:din2"), "another node")
}

// The defaults leave at least half of the directory's limit to DIMO's own
// issuers, and no value turns a limit off.
func TestNodeLimit_Defaults(t *testing.T) {
	assert.LessOrEqual(t, 2*DefaultAllNodesRatePerSecond, dirconfig.DefaultRateLimitRPS)
	assert.LessOrEqual(t, 2*(2*DefaultAllNodesRatePerSecond), dirconfig.DefaultRateLimitBurst)
	assert.LessOrEqual(t, DefaultNodeRatePerSecond, DefaultAllNodesRatePerSecond)
	for _, v := range []int{0, -1} {
		l := newNodeLimits(v, v, v)
		now := time.Now()
		passed := 0
		for range 1000 {
			if ok, _, _ := l.allow("n1", now); ok {
				passed++
			}
		}
		assert.Equal(t, DefaultNodeBurst, passed)
	}
}

// late is the share of the time that a car's answer is missing, on a node whose
// replicas each remember one for a minute, give or take a tenth, and ask again
// when the host says they may.
func late(l *nodeLimits, cars, replicas int) float64 {
	const warmUp, seconds = 180, 900
	r := rand.New(rand.NewPCG(1, 1))
	start := time.Now()
	type asker struct{ next, until float64 } // seconds from the start
	askers := make([]asker, cars*replicas)
	missing := 0.0
	const step = 0.25
	for now := 0.0; now < seconds; now += step {
		for i := range askers {
			a := &askers[(i+int(now*977))%len(askers)]
			if now >= a.until && now >= warmUp {
				missing += step
			}
			if now < a.next {
				continue
			}
			ok, wait, _ := l.allow("n1", start.Add(time.Duration(now*float64(time.Second))))
			if ok {
				a.until = now + 54 + 12*r.Float64()
				a.next = a.until
			} else {
				a.next = now + float64(retryAfterSeconds(wait))
			}
		}
	}
	return missing / (seconds - warmUp) / float64(len(askers))
}

// The defaults are enough for as many cars as DIMO's relay connects to one node by
// default (MAX_VEHICLES_PER_NODE), each with a webhook: both replicas of vt ask
// about every one of them, and both of din.
func TestNodeLimit_DefaultsCarryANode(t *testing.T) {
	const cars, replicas = 1000, 2 + 2
	assert.Less(t, late(newNodeLimits(0, 0, 0), cars, replicas), 0.01)
	perDID := cars * 2 * int((proofMaxAge+proofSkew)/time.Minute)
	assert.Greater(t, DefaultProofsPerSubject, perDID, "each of vt's and din's DIDs signs for its two replicas")
}
