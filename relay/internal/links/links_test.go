package links

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/DIMO-Network/node-services/relay/internal/nodes"
	"github.com/DIMO-Network/node-services/relay/internal/worldtest"
)

var (
	did    = worldtest.DID
	wallet = worldtest.Wallet
)

const acme = "https://nodes.acme.com"

func TestSendable(t *testing.T) {
	node := nodes.Info{ID: "acme", Hostname: "nodes.acme.com", ConnectCode: "c"}
	ok := Link{NodeID: "acme", Address: acme, State: Linked}
	assert.True(t, Sendable(ok, node))
	for name, l := range map[string]Link{
		"no address":                       {NodeID: "acme", State: Linked},
		"another node's address":           {NodeID: "acme", Address: "https://b.example", State: Linked},
		"another node's code":              {NodeID: "b", Address: acme, State: Linked},
		"stopped":                          {NodeID: "acme", Address: acme, State: Stopped},
		"without a grant":                  {NodeID: "acme", Address: acme, State: Linked, RefusedSince: new(time.Time)},
		"a node that took over a hostname": {NodeID: "acme-old", Address: acme, State: Linked},
	} {
		assert.False(t, Sendable(l, node), name)
	}
	assert.False(t, Sendable(Link{State: Linked, Address: "https://"}, nodes.Info{}), "no node")
	for _, a := range []string{acme + "/", acme + ":443", "HTTPS://nodes.acme.com", "https://Nodes.acme.com", acme + "/x", acme + "?a", acme + "#a", "http://nodes.acme.com",
		"https://u@nodes.acme.com", " " + acme, "https://10.0.0.1", "https://localhost", "https://nodes.acme.com."} {
		assert.Empty(t, PublishedAddress(StorageServiceType, a), a)
	}
	assert.Empty(t, PublishedAddress("Other", acme))
	assert.Equal(t, acme, PublishedAddress(StorageServiceType, acme))
}

func TestShown(t *testing.T) {
	node := nodes.Info{ID: "a", Hostname: "nodes.acme.com"}
	for _, tt := range []struct {
		l             Link
		known         bool
		state, reason string
	}{
		{Link{NodeID: "a", Address: acme, State: Linked}, true, "sending", ""},
		{Link{NodeID: "a", State: Linked}, true, "waiting-address", ""},
		{Link{NodeID: "a", Address: "https://b.example", State: Linked}, true, "elsewhere", ""},
		{Link{NodeID: "a", State: Stopped, Reason: NoGrant}, true, "stopped", NoGrant},
		{Link{NodeID: "a", Address: acme, State: Linked, RefusedSince: new(time.Time)}, true, "stopped", NoGrant},
		{Link{NodeID: "a", Address: acme, State: Linked}, false, "stopped", NodeGone},
	} {
		n := node
		if !tt.known {
			n = nodes.Info{}
		}
		state, reason := Shown(tt.l, n, tt.known)
		assert.Equal(t, [2]string{tt.state, tt.reason}, [2]string{state, reason})
	}
}

func open(t *testing.T, url string, l Limits) *Store {
	t.Helper()
	s, err := Open(t.Context(), url, l)
	require.NoError(t, err)
	t.Cleanup(s.Close)
	return s
}

func newStore(t *testing.T) *Store {
	t.Helper()
	return open(t, pgtest.URL(t), Limits{PerNode: 100, Total: 200})
}

func link(token uint64, node string) Link {
	return Link{TokenID: token, VehicleDID: did("car" + string(rune('a'+token))), NodeID: node, Address: acme, Controller: did("fleet"), Owner: wallet(1)}
}

func connect(t *testing.T, s *Store, l Link) Link {
	t.Helper()
	out, _, err := s.Connect(t.Context(), l)
	require.NoError(t, err)
	return out
}

func get(t *testing.T, s *Store, token uint64) (Link, bool) {
	t.Helper()
	all, err := s.All(t.Context())
	require.NoError(t, err)
	for _, l := range all {
		if l.TokenID == token {
			return l, true
		}
	}
	return Link{}, false
}

func TestStore_Connect(t *testing.T) {
	s := newStore(t)
	first := connect(t, s, link(1, "a"))
	assert.Equal(t, Linked, first.State)
	assert.False(t, first.LinkedAt.IsZero())

	// The same choice again loses nothing.
	again := connect(t, s, link(1, "a"))
	assert.Equal(t, first.Since(), again.Since())
	assert.Equal(t, first.CreatedAt, again.CreatedAt)
	assert.True(t, again.ConnectedAt.After(first.ConnectedAt), "a delivery that left the vehicle out looks again")

	// The document names another address than at that time: what was recorded until
	// now was for that one.
	l := link(1, "a")
	l.Address = "https://elsewhere.example"
	elsewhere := connect(t, s, l)
	assert.True(t, elsewhere.Since().After(again.Since()))
	first = connect(t, s, link(1, "a"))

	// Any other choice starts from now.
	moved := connect(t, s, link(1, "b"))
	assert.True(t, moved.Since().After(first.Since()))
	l = link(1, "b")
	l.Owner = wallet(2)
	sold := connect(t, s, l)
	assert.True(t, sold.Since().After(moved.Since()))
	require.NoError(t, s.StopOwner(t.Context(), sold))
	back := connect(t, s, l)
	assert.True(t, back.Since().After(sold.Since()), "a link that was stopped")
	assert.Equal(t, Linked, back.State)
	assert.Empty(t, back.Reason)
}

func TestStore_ConnectConflicts(t *testing.T) {
	s := newStore(t)
	connect(t, s, link(1, "a"))
	same := link(2, "a")
	same.VehicleDID = link(1, "a").VehicleDID
	_, _, err := s.Connect(t.Context(), same)
	assert.ErrorIs(t, err, ErrDIDTaken)

	// The DID has a new controller, who is not locked out by the row the earlier
	// one made.
	same.Controller = did("buyer")
	connect(t, s, same)
	_, ok := get(t, s, 1)
	assert.False(t, ok)

	// A stopped row doesn't keep it either.
	l, _ := get(t, s, 2)
	require.NoError(t, s.StopOwner(t.Context(), l))
	third := same
	third.TokenID = 3
	connect(t, s, third)
}

func TestStore_Limits(t *testing.T) {
	s := open(t, pgtest.URL(t), Limits{PerNode: 2, Total: 3})
	connect(t, s, link(1, "a"))
	connect(t, s, link(2, "a"))
	_, _, err := s.Connect(t.Context(), link(3, "a"))
	assert.ErrorIs(t, err, ErrNodeFull)
	connect(t, s, link(2, "a")) // its own place
	connect(t, s, link(3, "b"))
	_, _, err = s.Connect(t.Context(), link(4, "b"))
	assert.ErrorIs(t, err, ErrRelayFull)
}

func TestStore_DeleteNeedsItsPerson(t *testing.T) {
	s := newStore(t)
	connect(t, s, link(1, "a"))
	for _, who := range [][2]string{{"", ""}, {did("stranger"), ""}, {"", wallet(9)}, {did("stranger"), wallet(9)}} {
		ok, err := s.Delete(t.Context(), 1, who[0], who[1])
		require.NoError(t, err)
		assert.False(t, ok, who)
	}
	ok, err := s.Delete(t.Context(), 1, did("fleet"), "")
	require.NoError(t, err)
	assert.True(t, ok)
	connect(t, s, link(1, "a"))
	ok, err = s.Delete(t.Context(), 1, "", wallet(1))
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestStore_SetAddressLosesToANewerWrite(t *testing.T) {
	s := newStore(t)
	old := connect(t, s, link(1, "a"))
	require.NoError(t, s.StartFeed(t.Context(), 0))
	require.NoError(t, s.Apply(t.Context(), []Change{{DID: old.VehicleDID, Address: ""}}, 1))
	require.NoError(t, s.SetAddress(t.Context(), old, "https://stale.example"))
	l, _ := get(t, s, 1)
	assert.Empty(t, l.Address)
	require.NoError(t, s.SetAddress(t.Context(), l, acme))
	l, _ = get(t, s, 1)
	assert.Equal(t, acme, l.Address)
	assert.True(t, l.AddressAt.After(old.AddressAt))
}

func TestStore_WithoutAGrantForADayStops(t *testing.T) {
	s := newStore(t)
	l := connect(t, s, link(1, "a"))
	now := func() Link { t.Helper(); out, _ := get(t, s, 1); return out }
	missing := func(limit time.Duration) Link {
		t.Helper()
		require.NoError(t, s.GrantMissing(t.Context(), l, limit))
		return now()
	}
	first := missing(0)
	assert.Equal(t, Linked, first.State, "the first time never stops")
	require.NotNil(t, first.RefusedSince)
	// The node took what was on the way. That says nothing about the grant.
	require.NoError(t, s.Delivered(t.Context(), "a", []string{l.VehicleDID}))
	assert.Equal(t, first.RefusedSince, missing(time.Hour).RefusedSince)
	assert.NotNil(t, now().LastSentAt)

	// Given again: it counts from now, and the day starts anew.
	require.NoError(t, s.GrantFound(t.Context(), first))
	again := now()
	assert.Nil(t, again.RefusedSince)
	assert.True(t, again.Since().After(l.Since()))
	second := missing(0)
	assert.Equal(t, Linked, second.State)
	require.NoError(t, s.GrantFound(t.Context(), first))
	assert.Equal(t, second.RefusedSince, now().RefusedSince, "asked before it was taken back")
	time.Sleep(2 * time.Millisecond)
	got := missing(0)
	assert.Equal(t, Stopped, got.State)
	assert.Equal(t, NoGrant, got.Reason)
	require.NoError(t, s.GrantFound(t.Context(), second))
	assert.Equal(t, Stopped, now().State)

	// Whoever connects again has a grant: what was asked before says nothing.
	connect(t, s, link(1, "a"))
	assert.Nil(t, missing(0).RefusedSince)
	l = now()
	assert.Equal(t, Linked, missing(0).State, "and the day starts anew")
}

// There was no grant, and nothing is sent until a newer choice: connecting again is
// one, for the same node too.
func TestStore_ConnectWithoutAGrantStartsFromNow(t *testing.T) {
	s := newStore(t)
	first := connect(t, s, link(1, "a"))
	require.NoError(t, s.GrantMissing(t.Context(), first, time.Hour))
	again := connect(t, s, link(1, "a"))
	assert.Nil(t, again.RefusedSince)
	assert.True(t, again.Since().After(first.Since()))
	assert.Equal(t, again.Since(), connect(t, s, link(1, "a")).Since(), "that is over")
}

// A link whose grant nobody saw for an hour is one without a grant, unless it was
// connected or seen meanwhile, or nobody could look.
func TestStore_GrantsUnseen(t *testing.T) {
	s := newStore(t)
	require.NoError(t, s.StartFeed(t.Context(), 0))
	back := func(table, column string, d time.Duration) {
		t.Helper()
		_, err := s.pool.Exec(t.Context(), `UPDATE `+table+` SET `+column+` = `+column+` - $1::interval`, d)
		require.NoError(t, err)
	}
	stopped := func() int64 {
		t.Helper()
		n, err := s.GrantsOK(t.Context(), time.Hour)
		require.NoError(t, err)
		return n
	}
	link1 := func() Link {
		t.Helper()
		l, ok := get(t, s, 1)
		require.True(t, ok)
		return l
	}
	first := connect(t, s, link(1, "a"))
	back("links", "grant_ok_at", 59*time.Minute)
	assert.Zero(t, stopped())
	back("links", "grant_ok_at", 2*time.Minute)
	assert.EqualValues(t, 1, stopped())
	since := link1().RefusedSince
	require.NotNil(t, since)
	assert.Zero(t, stopped())
	assert.Equal(t, since, link1().RefusedSince, "else a day without a grant never ends")

	// Seen again, or connected again: another hour.
	require.NoError(t, s.GrantFound(t.Context(), link1()))
	assert.Zero(t, stopped())
	assert.Nil(t, link1().RefusedSince)
	back("links", "grant_ok_at", 2*time.Hour)
	connect(t, s, link(1, "a"))
	assert.Zero(t, stopped())
	back("links", "grant_ok_at", 2*time.Hour)
	require.NoError(t, s.GrantsSeen(t.Context(), []int64{1}))
	assert.Zero(t, stopped())

	// Nobody looked for a day, and nothing was sent.
	last := link1()
	back("links", "grant_ok_at", 24*time.Hour)
	back("checks", "grants_ok_at", 24*time.Hour)
	assert.Zero(t, stopped())
	assert.Equal(t, last.Since(), link1().Since())
	assert.True(t, last.Since().After(first.Since()))
	back("links", "grant_ok_at", 61*time.Minute)
	assert.EqualValues(t, 1, stopped(), "that was once")

	// Every pass comes late, and none sees the grant.
	connect(t, s, link(1, "a"))
	n := int64(0)
	for range 3 {
		back("links", "grant_ok_at", 61*time.Minute)
		back("checks", "grants_ok_at", 61*time.Minute)
		n += stopped()
	}
	assert.EqualValues(t, 1, n)
}

// The time without a pass counts by half an hour whatever its length: a little under
// the hour is not worth more than a little over it.
func TestStore_GrantsUnseenAfterAGap(t *testing.T) {
	s := newStore(t)
	require.NoError(t, s.StartFeed(t.Context(), 0))
	back := func(table, column string, d time.Duration) {
		t.Helper()
		_, err := s.pool.Exec(t.Context(), `UPDATE `+table+` SET `+column+` = `+column+` - $1::interval`, d)
		require.NoError(t, err)
	}
	stopped := func() int64 {
		t.Helper()
		n, err := s.GrantsOK(t.Context(), time.Hour)
		require.NoError(t, err)
		return n
	}
	// Seen three minutes before the last complete pass ended, and not in the first one
	// after the gap.
	for _, gap := range []time.Duration{31 * time.Minute, 45 * time.Minute, 54 * time.Minute, 58 * time.Minute, time.Hour, 61 * time.Minute, 2 * time.Hour} {
		t.Run(fmt.Sprint(gap), func(t *testing.T) {
			connect(t, s, link(1, "a"))
			require.Zero(t, stopped())
			back("links", "grant_ok_at", 3*time.Minute+gap)
			back("checks", "grants_ok_at", gap)
			assert.Zero(t, stopped(), "one unanswered question after the gap")
			// Nobody ever answers for it: the next pass that is as late stops it.
			back("links", "grant_ok_at", gap)
			back("checks", "grants_ok_at", gap)
			assert.EqualValues(t, 1, stopped(), "the second")
		})
	}
	// Passes that come in time get nothing.
	connect(t, s, link(1, "a"))
	n := int64(0)
	for i := range 4 {
		back("links", "grant_ok_at", 29*time.Minute)
		back("checks", "grants_ok_at", 29*time.Minute)
		if n += stopped(); i < 2 {
			assert.Zero(t, n, "after %d minutes", 29*(i+1))
		}
	}
	assert.EqualValues(t, 1, n)
}

// The day that a link without a grant has begins with the org host's first no. That
// nobody could answer about it before is no such word.
func TestStore_UnansweredIsNoDayWithoutAGrant(t *testing.T) {
	s := newStore(t)
	require.NoError(t, s.StartFeed(t.Context(), 0))
	back := func(column string, d time.Duration) {
		t.Helper()
		_, err := s.pool.Exec(t.Context(), `UPDATE links SET `+column+` = `+column+` - $1::interval`, d)
		require.NoError(t, err)
	}
	now := func() Link { t.Helper(); out, _ := get(t, s, 1); return out }
	l := connect(t, s, link(1, "a"))
	back("grant_ok_at", 61*time.Minute)
	n, err := s.GrantsOK(t.Context(), time.Hour)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	back("refused_since", 25*time.Hour)
	unanswered := now().RefusedSince
	require.NotNil(t, unanswered)

	require.NoError(t, s.GrantMissing(t.Context(), l, 24*time.Hour))
	first := now()
	assert.Equal(t, Linked, first.State, "the first no")
	assert.Equal(t, unanswered, first.RefusedSince, "nothing was sent since then, and nothing is")
	require.NoError(t, s.GrantMissing(t.Context(), l, 24*time.Hour))
	assert.Equal(t, Linked, now().State, "a minute later")
	back("no_since", 25*time.Hour)
	require.NoError(t, s.GrantMissing(t.Context(), l, 24*time.Hour))
	assert.Equal(t, Stopped, now().State, "a day of it")
	assert.Equal(t, NoGrant, now().Reason)

	// A grant in between ends the day, and so does connecting again.
	for _, again := range []func(){
		func() { require.NoError(t, s.GrantFound(t.Context(), now())) },
		func() { l = connect(t, s, link(1, "a")) },
	} {
		l = connect(t, s, link(1, "a"))
		require.NoError(t, s.GrantMissing(t.Context(), l, 24*time.Hour))
		back("no_since", 25*time.Hour)
		again()
		require.NoError(t, s.GrantMissing(t.Context(), l, 24*time.Hour))
		assert.Equal(t, Linked, now().State)
	}
	// A no alone is as it was: at once nothing is sent, and after the day it is over.
	l = connect(t, s, link(1, "a"))
	require.NoError(t, s.GrantMissing(t.Context(), l, 24*time.Hour))
	require.NotNil(t, now().RefusedSince)
	back("refused_since", 25*time.Hour)
	back("no_since", 25*time.Hour)
	require.NoError(t, s.GrantMissing(t.Context(), l, 24*time.Hour))
	assert.Equal(t, Stopped, now().State)
}

// When a vehicle last sent is about the node it sends to now.
func TestStore_LastSentIsThisNodes(t *testing.T) {
	s := newStore(t)
	l := connect(t, s, link(1, "a"))
	require.NoError(t, s.Delivered(t.Context(), "a", []string{l.VehicleDID}))
	assert.NotNil(t, connect(t, s, link(1, "a")).LastSentAt)
	moved := connect(t, s, link(1, "b"))
	assert.Nil(t, moved.LastSentAt)
	assert.Equal(t, l.CreatedAt, moved.CreatedAt)

	require.NoError(t, s.Delivered(t.Context(), "b", []string{l.VehicleDID}))
	other := link(1, "b")
	other.VehicleDID = link(2, "b").VehicleDID
	assert.Nil(t, connect(t, s, other).LastSentAt, "a vehicle that starts again")
}

func TestStore_Proofs(t *testing.T) {
	url := pgtest.URL(t)
	a, b := open(t, url, Limits{1, 1}), open(t, url, Limits{1, 1}) // two pods
	require.NoError(t, a.UseProof(t.Context(), "k", "1", time.Hour))
	assert.ErrorIs(t, b.UseProof(t.Context(), "k", "1", time.Hour), ErrReplayed)
	require.NoError(t, b.UseProof(t.Context(), "other", "1", -time.Second))
	require.NoError(t, a.ForgetProofs(t.Context()))
	assert.ErrorIs(t, b.UseProof(t.Context(), "k", "1", time.Hour), ErrReplayed)
	require.NoError(t, b.UseProof(t.Context(), "other", "1", time.Hour))
}

func TestStore_OneLeader(t *testing.T) {
	url := pgtest.URL(t)
	a, b := open(t, url, Limits{1, 1}), open(t, url, Limits{1, 1})
	in, out, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		led, err := a.Lead(t.Context(), func(context.Context) { close(in); <-out })
		assert.NoError(t, err)
		assert.True(t, led)
	}()
	<-in
	led, err := b.Lead(t.Context(), func(context.Context) { t.Error("two leaders") })
	require.NoError(t, err)
	assert.False(t, led)
	close(out)
	<-done
	require.Eventually(t, func() bool {
		led, err := b.Lead(t.Context(), func(context.Context) {})
		return err == nil && led
	}, 5*time.Second, 10*time.Millisecond)
}

// A leader whose connection is gone holds no lock any more: its jobs end, and the
// other pod takes over.
func TestStore_LeaderLosesTheLock(t *testing.T) {
	old := leadPing
	leadPing = 20 * time.Millisecond
	t.Cleanup(func() { leadPing = old })
	url := pgtest.URL(t)
	a, b := open(t, url, Limits{1, 1}), open(t, url, Limits{1, 1})
	in, done := make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := a.Lead(t.Context(), func(ctx context.Context) { close(in); <-ctx.Done() })
		done <- err
	}()
	<-in
	_, err := b.pool.Exec(t.Context(), `SELECT pg_terminate_backend(pid) FROM pg_locks
		WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`)
	require.NoError(t, err)
	select {
	case err := <-done:
		assert.ErrorContains(t, err, "leader lock lost")
	case <-time.After(5 * time.Second):
		t.Fatal("its jobs go on without the lock")
	}
	led, err := b.Lead(t.Context(), func(context.Context) {})
	require.NoError(t, err)
	assert.True(t, led)
}

// The server is to notice soon that a leader's machine is gone. It is told for this
// one session, which any user may do.
func TestLock_NoticesALostMachine(t *testing.T) {
	s := open(t, pgtest.URL(t), Limits{1, 1})
	conn, err := s.pool.Acquire(t.Context())
	require.NoError(t, err)
	defer conn.Release()
	got, err := lock(t.Context(), conn.Conn())
	require.NoError(t, err)
	require.True(t, got)
	var after time.Duration
	for setting, times := range map[string]int{"tcp_keepalives_idle": 1, "tcp_keepalives_interval": 3} {
		var seconds int
		require.NoError(t, conn.QueryRow(t.Context(), `SELECT setting::int FROM pg_settings WHERE name = $1 AND context = 'user'`, setting).Scan(&seconds))
		require.Positive(t, seconds)
		after += time.Duration(seconds*times) * time.Second
	}
	var count int
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT setting::int FROM pg_settings WHERE name = 'tcp_keepalives_count'`).Scan(&count))
	assert.Equal(t, 3, count)
	assert.LessOrEqual(t, after, MaxCheckAge/10)
}

func TestStore_Purge(t *testing.T) {
	s := newStore(t)
	connect(t, s, link(1, "a"))
	connect(t, s, link(2, "a"))
	l, _ := get(t, s, 1)
	require.NoError(t, s.StopOwner(t.Context(), l))
	require.NoError(t, s.Purge(t.Context(), time.Hour))
	_, ok := get(t, s, 1)
	assert.True(t, ok)
	time.Sleep(2 * time.Millisecond)
	require.NoError(t, s.Purge(t.Context(), 0))
	_, ok = get(t, s, 1)
	assert.False(t, ok)
	_, ok = get(t, s, 2)
	assert.True(t, ok)
}

type clock struct{ ahead atomic.Int64 }

func (c *clock) now() time.Time { return time.Now().Add(time.Duration(c.ahead.Load())) }

func newSet(t *testing.T, w *worldtest.World, s *Store) (*Set, *clock) {
	t.Helper()
	c := &clock{}
	list := &nodes.List{URL: w.NodeControl.URL, HTTP: http.DefaultClient, Now: time.Now}
	require.NoError(t, list.Refresh(t.Context()))
	set := &Set{Store: s, Nodes: list, Now: c.now}
	require.NoError(t, set.Reload(t.Context()))
	return set, c
}

func TestSet_Routes(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	w.SetNodes(worldtest.Node{ID: "a", Hostname: "nodes.acme.com", ConnectCode: "c"}, worldtest.Node{ID: "b", Hostname: "b.example", ConnectCode: "c"})
	one := connect(t, s, link(1, "a"))
	connect(t, s, link(2, "a"))
	connect(t, s, link(3, "b")) // its address names a
	connect(t, s, link(4, "gone"))
	set, _ := newSet(t, w, s)

	r, ok := set.ByToken("a", 1)
	assert.True(t, ok)
	assert.Equal(t, one.VehicleDID, r.VehicleDID)
	assert.Equal(t, one.Since(), r.Since)
	assert.Equal(t, one.ConnectedAt, r.Connected)
	for _, no := range []struct {
		node  string
		token uint64
	}{{"b", 1}, {"a", 3}, {"b", 3}, {"gone", 4}, {"a", 5}} {
		_, ok := set.ByToken(no.node, no.token)
		assert.False(t, ok, no)
	}
	first, ok := set.Earliest("a")
	assert.True(t, ok)
	assert.Equal(t, one.Since(), first)
	_, ok = set.Earliest("b")
	assert.False(t, ok)
	_, ok = set.Earliest("gone")
	assert.False(t, ok)
}

// The relay was off for less than an hour. It sends nothing before the owners and
// the addresses are checked again, and from then on as ever.
func TestSet_ChecksBeforeItSends(t *testing.T) {
	for column, check := range map[string]func(s *Store) error{
		"owners_ok_at":  func(s *Store) error { return s.OwnersOK(t.Context()) },
		"address_ok_at": func(s *Store) error { return s.AddressesOK(t.Context()) },
		"grants_ok_at":  func(s *Store) error { _, err := s.GrantsOK(t.Context(), MaxCheckAge); return err },
	} {
		t.Run(column, func(t *testing.T) {
			w, s := worldtest.New(t), newStore(t)
			require.NoError(t, s.StartFeed(t.Context(), 0))
			ago := func(d time.Duration) {
				_, err := s.pool.Exec(t.Context(), `UPDATE checks SET `+column+` = now() - $1::interval`, d)
				require.NoError(t, err)
			}
			ago(50 * time.Minute)
			set, _ := newSet(t, w, s)
			require.Error(t, set.Fresh())
			require.NoError(t, check(s))
			require.NoError(t, set.Reload(t.Context()))
			require.NoError(t, set.Fresh())
			ago(50 * time.Minute)
			require.NoError(t, set.Reload(t.Context()))
			require.NoError(t, set.Fresh(), "while it runs it goes on for an hour")
			ago(61 * time.Minute)
			require.NoError(t, set.Reload(t.Context()))
			require.Error(t, set.Fresh())
		})
	}
}

// A check ends while a pod reads. What the pod knows of the links is then no older
// than what it knows of the check.
func TestSet_ReadsTheChecksFirst(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	w.SetNodes(worldtest.Node{ID: "a", Hostname: "nodes.acme.com", ConnectCode: "c"})
	require.NoError(t, s.StartFeed(t.Context(), 0))
	l := connect(t, s, link(1, "a"))
	set, _ := newSet(t, w, s)
	tx, err := s.pool.Begin(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, err = tx.Exec(t.Context(), `LOCK TABLE checks`)
	require.NoError(t, err)
	read := make(chan error, 1)
	go func() { read <- set.Reload(t.Context()) }()
	time.Sleep(200 * time.Millisecond) // it waits for the checks
	require.NoError(t, s.StopOwner(t.Context(), l))
	require.NoError(t, tx.Commit(t.Context()))
	require.NoError(t, <-read)
	set.mu.RLock()
	defer set.mu.RUnlock()
	assert.Equal(t, Stopped, set.byToken[1].State)
}

// Two reads of the links overlap, and the one that began first ends last. It knows
// less, and changes nothing.
func TestSet_OlderReadEndsLast(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	w.SetNodes(worldtest.Node{ID: "a", Hostname: "nodes.acme.com", ConnectCode: "c"})
	set, _ := newSet(t, w, s)
	connect(t, s, link(1, "a"))
	// While the node list is read again, whoever has read a link waits for it.
	reading, read := make(chan struct{}), make(chan struct{})
	set.Nodes.Now = func() time.Time { close(reading); <-read; return time.Now() }
	refreshed, older, newer := make(chan error, 1), make(chan error, 1), make(chan error, 1)
	go func() { refreshed <- set.Nodes.Refresh(t.Context()) }()
	<-reading
	go func() { older <- set.Reload(t.Context()) }()
	began := func(n uint64) func() bool {
		return func() bool { set.mu.RLock(); defer set.mu.RUnlock(); return set.load >= n }
	}
	require.Eventually(t, began(2), 5*time.Second, time.Millisecond)
	time.Sleep(200 * time.Millisecond) // it has read the link
	_, err := s.Delete(t.Context(), 1, "", wallet(1))
	require.NoError(t, err)
	go func() { newer <- set.Reload(t.Context()) }()
	// The newer one has none to look up, so it is done but for the metrics.
	require.Eventually(t, func() bool {
		if !set.mu.TryRLock() {
			return true
		}
		set.mu.RUnlock()
		return false
	}, 5*time.Second, time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	close(read)
	for _, c := range []chan error{refreshed, newer, older} {
		require.NoError(t, <-c)
	}
	set.mu.RLock()
	defer set.mu.RUnlock()
	assert.Empty(t, set.byToken, "it is disconnected")
}

// The relay stops by itself when it can't tell any more: the links not reread
// for 5 minutes, or a check not completed for an hour.
func TestLinks_ReloadFailureStopsSending(t *testing.T) {
	old := waitStep
	waitStep = time.Millisecond
	t.Cleanup(func() { waitStep = old })
	w, s := worldtest.New(t), newStore(t)
	set, c := newSet(t, w, s)
	assert.Error(t, set.Fresh(), "no check was ever made")
	require.NoError(t, s.StartFeed(t.Context(), 0))
	require.NoError(t, set.Reload(t.Context()))
	require.NoError(t, set.Wait(t.Context()))

	c.ahead.Store(int64(MaxReloadAge + time.Second))
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	assert.ErrorIs(t, set.Wait(ctx), context.DeadlineExceeded)
	resumed := make(chan error, 1)
	go func() { resumed <- set.Wait(t.Context()) }()
	require.NoError(t, set.Reload(t.Context()))
	require.NoError(t, <-resumed)

	for _, column := range []string{"owners_ok_at", "address_ok_at", "grants_ok_at"} {
		_, err := s.pool.Exec(t.Context(), `UPDATE checks SET `+column+` = now() - interval '61 minutes'`)
		require.NoError(t, err)
		require.NoError(t, set.Reload(t.Context()))
		assert.Error(t, set.Fresh(), column)
		require.NoError(t, s.OwnersOK(t.Context()))
		require.NoError(t, s.AddressesOK(t.Context()))
		_, err = s.GrantsOK(t.Context(), MaxCheckAge)
		require.NoError(t, err)
		require.NoError(t, set.Reload(t.Context()))
		assert.NoError(t, set.Fresh())
	}
}

func newDirectory(w *worldtest.World, s *Store) *Directory {
	return &Directory{URL: w.Directory.URL, HTTP: &http.Client{Timeout: 5 * time.Second}, Store: s, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), PageSize: 2}
}

func TestFeed(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	d := newDirectory(w, s)
	w.PublishAddress(did("before"), acme)
	require.NoError(t, d.Follow(t.Context()))
	c, ok, err := s.Checks(t.Context())
	require.NoError(t, err)
	require.True(t, ok)
	assert.EqualValues(t, 1, c.FeedSeq, "starts at the head")

	l := link(1, "a")
	l.Address = ""
	l = connect(t, s, l)
	now := func() Link { got, _ := get(t, s, 1); return got }
	follow := func() Link { t.Helper(); require.NoError(t, d.Follow(t.Context())); return now() }

	w.PublishAddress(l.VehicleDID, acme)
	added := follow()
	assert.Equal(t, acme, added.Address)
	assert.True(t, added.Since().After(l.Since()))
	w.PublishAddress(l.VehicleDID, "https://b.example")
	assert.Equal(t, "https://b.example", follow().Address)
	w.Publish(l.VehicleDID, map[string]worldtest.Service{"dimo_storage": {Type: "Other", Endpoint: acme}, "x": {Type: StorageServiceType, Endpoint: acme}})
	assert.Empty(t, follow().Address)

	// Many lines in many pages; the last says it. Others' lines do nothing.
	for _, a := range []string{acme, "", acme, "https://b.example", acme} {
		w.PublishAddress(l.VehicleDID, a)
		w.PublishAddress(did("nobody"), a)
	}
	assert.Equal(t, acme, follow().Address)

	// Taken away and put back between two looks: what was recorded meanwhile was not
	// for this node, so it counts from now. Also over the edge of a page.
	for _, others := range []int{0, 1} {
		for range others {
			w.PublishAddress(did("nobody"), acme)
		}
		was := now()
		w.PublishAddress(l.VehicleDID, "")
		w.PublishAddress(l.VehicleDID, acme)
		back := follow()
		assert.Equal(t, acme, back.Address)
		assert.True(t, back.Since().After(was.Since()))
	}
	d.PageSize = 3
	was := now()
	for _, a := range []string{"", acme, acme} {
		w.PublishAddress(l.VehicleDID, a)
	}
	assert.True(t, follow().Since().After(was.Since()), "and something else in the document changed after that")
	was = now()
	w.PublishAddress(l.VehicleDID, acme)
	w.PublishAddress(l.VehicleDID, acme)
	assert.Equal(t, was.Since(), follow().Since(), "only something else changed")

	w.Transfer(l.VehicleDID)
	assert.Empty(t, follow().Address)
	w.PublishAddress(l.VehicleDID, acme)
	assert.Equal(t, acme, follow().Address)

	// Down: nothing changes, and the cursor waits.
	w.Down("directory", true)
	w.PublishAddress(l.VehicleDID, "")
	require.Error(t, d.Follow(t.Context()))
	assert.Equal(t, acme, now().Address)
	w.Down("directory", false)
	d = newDirectory(w, s) // a restart
	assert.Empty(t, follow().Address)

	w.Tombstone(l.VehicleDID)
	got := follow()
	assert.Equal(t, Stopped, got.State)
	assert.Equal(t, VehicleDeleted, got.Reason)
}

// A directory restored from a backup gives its old numbers out again.
func TestFeed_DirectoryWentBack(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	d := newDirectory(w, s)
	l := link(1, "a")
	w.PublishAddress(l.VehicleDID, acme)
	for range 5 {
		w.PublishAddress(did("other"), "")
	}
	require.NoError(t, d.Follow(t.Context()))
	connect(t, s, l)
	w.Restore(1)
	w.PublishAddress(l.VehicleDID, "") // number 2 again, which the cursor is past
	require.NoError(t, d.Follow(t.Context()))
	got, _ := get(t, s, 1)
	assert.Empty(t, got.Address)
	w.PublishAddress(l.VehicleDID, acme)
	require.NoError(t, d.Follow(t.Context()))
	got, _ = get(t, s, 1)
	assert.Equal(t, acme, got.Address)
}

func TestSweep(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	d := newDirectory(w, s)
	require.NoError(t, s.StartFeed(t.Context(), 0))
	for i := uint64(1); i <= 4; i++ {
		connect(t, s, link(i, "a"))
	}
	w.PublishAddress(link(1, "").VehicleDID, acme)
	w.PublishAddress(link(2, "").VehicleDID, "https://b.example")
	w.Tombstone(link(3, "").VehicleDID)
	_, err := s.pool.Exec(t.Context(), `UPDATE checks SET address_ok_at = now() - interval '2 hours'`)
	require.NoError(t, err)

	require.ErrorContains(t, d.Sweep(t.Context()), "1 of 4", "4 has no document")
	c, _, _ := s.Checks(t.Context())
	assert.Greater(t, c.AddressAge, time.Hour, "not a complete check")
	for token, want := range map[uint64]string{1: acme, 2: "https://b.example", 3: "", 4: acme} {
		l, _ := get(t, s, token)
		assert.Equal(t, want, l.Address, token)
	}
	w.PublishAddress(link(4, "").VehicleDID, "")
	require.NoError(t, d.Sweep(t.Context()))
	c, _, _ = s.Checks(t.Context())
	assert.Less(t, c.AddressAge, time.Hour)
}

func TestDirectory_BadAnswers(t *testing.T) {
	old := maxPage
	maxPage = 2 << 20
	t.Cleanup(func() { maxPage = old })
	s := newStore(t)
	for name, h := range map[string]http.HandlerFunc{
		"endless": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Registry-Seq", "9")
			b := make([]byte, 1<<20)
			for i := range b {
				b[i] = ' '
			}
			for r.Context().Err() == nil {
				if _, err := w.Write(b); err != nil {
					return
				}
			}
		},
		"another DID": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Registry-Seq", "x")
			_, _ = w.Write([]byte(`{"id":"did:dimo:other","service":[]}`))
		},
		"a redirect": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/x", http.StatusFound) },
	} {
		w := worldtest.New(t)
		w.Directory.Config.Handler = h
		d := newDirectory(w, s)
		_, err := d.Address(t.Context(), did("x"))
		assert.Error(t, err, name)
		assert.False(t, errors.Is(err, ErrDeleted))
		assert.Error(t, d.Follow(t.Context()), name)
	}
}

// The node list outlives the pods.
func TestStore_KeptNodes(t *testing.T) {
	url := pgtest.URL(t)
	s := open(t, url, Limits{})
	kept := func(want string, age time.Duration) {
		t.Helper()
		list, is, err := s.KeptNodes(t.Context())
		require.NoError(t, err)
		if want == "" {
			assert.Nil(t, list)
			return
		}
		assert.JSONEq(t, want, string(list))
		assert.InDelta(t, age, is, float64(10*time.Second))
	}
	kept("", 0)
	const older, newer = `[{"id":"a","hostname":"nodes.acme.com"}]`, `[]`
	require.NoError(t, s.KeepNodes(t.Context(), []byte(newer), time.Minute))
	// The other pod's answer is older, and was written last.
	require.NoError(t, s.KeepNodes(t.Context(), []byte(older), time.Hour))
	kept(newer, time.Minute)
	require.NoError(t, s.KeepNodes(t.Context(), []byte(older), 0))
	kept(older, 0)

	// A version that doesn't know the table ran for two days, or the database was
	// restored: the list has its real age.
	_, err := s.pool.Exec(t.Context(), `UPDATE node_list SET at = now() - interval '48 hours'`)
	require.NoError(t, err)
	kept(older, 48*time.Hour)
	// The database's clock was put back.
	_, err = s.pool.Exec(t.Context(), `UPDATE node_list SET at = now() + interval '1 day'`)
	require.NoError(t, err)
	kept("", 0)
	require.NoError(t, s.KeepNodes(t.Context(), []byte(newer), time.Minute))
	kept(newer, time.Minute)

	// A database from before this table.
	_, err = s.pool.Exec(t.Context(), `DROP TABLE node_list`)
	require.NoError(t, err)
	_, _, err = s.KeptNodes(t.Context())
	require.Error(t, err)
	s = open(t, url, Limits{})
	kept("", 0)
}
