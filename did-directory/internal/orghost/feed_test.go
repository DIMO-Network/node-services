package orghost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/orgfeed"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/DIMO-Network/node-services/internal/testenv"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const feedReaderDID = "did:dimo:feedreader"

// sink records what the publisher sends, as the stream would store it.
type sink struct {
	mu   sync.Mutex
	msgs []sent
	ids  map[string]bool
	fail error
}

type sent struct {
	subject, id string
	commit      orgfeed.Entry
}

func (s *sink) Publish(_ context.Context, subject, msgID string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	if s.ids == nil {
		s.ids = map[string]bool{}
	}
	if s.ids[msgID] {
		return nil // the stream's duplicate window
	}
	s.ids[msgID] = true
	var e orgfeed.Entry
	if err := json.Unmarshal(data, &e); err != nil {
		return err
	}
	s.msgs = append(s.msgs, sent{subject: subject, id: msgID, commit: e})
	return nil
}

func (s *sink) seqs() []int64 { return s.seqsOf("") }

// seqsOf is the seqs sent for org, or for every org when org is empty: a
// sweep over a shared test database publishes other tests' orgs too.
func (s *sink) seqsOf(org string) []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []int64
	for _, m := range s.msgs {
		if org == "" || m.commit.DID == org {
			out = append(out, m.commit.Seq)
		}
	}
	return out
}

func (h *host) feedOrg(name string) string {
	h.t.Helper()
	org := newOrgDID()
	h.publish(org)
	status, body := h.do(http.MethodPost, "/orgs/"+org, org, nil)
	require.Equal(h.t, http.StatusCreated, status, body)
	return org
}

func (h *host) tag(org, rkey string) {
	h.t.Helper()
	status, body := h.do(http.MethodPut, "/orgs/"+org+"/network.dimo.org.tag/"+rkey, org, `{"name":"`+rkey+`"}`)
	require.Equal(h.t, http.StatusCreated, status, body)
}

// A feed reader fills a follower's gaps (orgfeed.HostSource), so it reads any
// org's log on this host without being a member of any. Nobody else does.
func TestFeedReaderReadsCommits(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHostWith(t, st, nil, func(o *Options) { o.FeedReaders = []string{feedReaderDID} })
			org := h.feedOrg("a")
			h.tag(org, "fleet")

			status, body := h.do(http.MethodGet, "/orgs/"+org+"/commits", feedReaderDID, nil)
			require.Equal(t, http.StatusOK, status, body)
			assert.Len(t, body["commits"], 1)

			status, body = h.do(http.MethodGet, "/orgs/"+org+"/commits", "did:dimo:stranger", nil)
			assert.Equal(t, http.StatusForbidden, status, body)
			status, body = h.do(http.MethodGet, "/orgs/did:dimo:nowhere/commits", feedReaderDID, nil)
			assert.Equal(t, http.StatusNotFound, status, body)
			// Reading the log is all a feed reader may do.
			status, body = h.do(http.MethodGet, "/orgs/"+org+"/network.dimo.org.tag/fleet", feedReaderDID, nil)
			assert.Equal(t, http.StatusForbidden, status, body)
		})
	}
}

// Every commit the host appends reaches the feed, once, under this host's
// subject, as the org signed it.
func TestPublisherPublishesEveryCommit(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			s := &sink{}
			p := &Publisher{Store: st, Sink: s, HostID: "dimo-cloud", Log: zerolog.Nop()}
			h.repo.OnAppend = p.Notify
			org := h.feedOrg("a")
			h.tag(org, "a")
			h.tag(org, "b")
			h.tag(org, "c")

			require.NoError(t, p.PublishOrg(t.Context(), org))
			assert.Equal(t, []int64{1, 2, 3}, s.seqs())
			want, err := orgfeed.Subject("dimo-cloud", &s.msgs[0].commit.Committed)
			require.NoError(t, err)
			assert.Equal(t, want, s.msgs[0].subject)
			assert.Equal(t, s.msgs[0].commit.CID, s.msgs[0].id)
			log, err := st.Commits(t.Context(), org, 0, 10)
			require.NoError(t, err)
			assert.Equal(t, orgfeed.Entry{Committed: log[2]}, s.msgs[2].commit, "byte for byte what /commits serves")
			seq, err := st.PublishedSeq(t.Context(), org)
			require.NoError(t, err)
			assert.Equal(t, int64(3), seq)

			require.NoError(t, p.PublishOrg(t.Context(), org))
			assert.Len(t, s.msgs, 3, "nothing past the published seq is sent again")
		})
	}
}

// ownStores is stores with a Postgres schema of the test's own. A publisher
// that sweeps publishes every org's commits, so one in another test run on the
// same database would take this test's.
func ownStores(t *testing.T) map[string]store.Store {
	t.Helper()
	dbURL := testenv.Want(t, store.TestDatabaseURLEnv)
	if dbURL == "" {
		return stores(t)
	}
	admin, err := pgxpool.New(t.Context(), dbURL)
	require.NoError(t, err)
	t.Cleanup(admin.Close)
	schema := fmt.Sprintf("orghost_feed_%d", time.Now().UnixNano())
	_, err = admin.Exec(t.Context(), "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	u, err := url.Parse(dbURL)
	require.NoError(t, err)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	t.Setenv(store.TestDatabaseURLEnv, u.String())
	return stores(t)
}

// While the feed is unreachable the store keeps the commits; the sweep
// publishes them once it is back. A self-hosted host whose link to the hub
// drops loses nothing.
func TestPublisherCatchesUp(t *testing.T) {
	for name, st := range ownStores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			s := &sink{fail: errors.New("hub unreachable")}
			p := &Publisher{Store: st, Sink: s, HostID: "acme", Sweep: 20 * time.Millisecond, Log: zerolog.Nop()}
			h.repo.OnAppend = p.Notify
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go p.Run(ctx)

			org := h.feedOrg("a")
			h.tag(org, "a")
			h.tag(org, "b")
			time.Sleep(50 * time.Millisecond)
			seq, err := st.PublishedSeq(t.Context(), org)
			require.NoError(t, err)
			assert.Zero(t, seq)

			s.mu.Lock()
			s.fail = nil
			s.mu.Unlock()
			require.Eventually(t, func() bool { return len(s.seqsOf(org)) == 2 }, 5*time.Second, 10*time.Millisecond)
			assert.Equal(t, []int64{1, 2}, s.seqsOf(org))
		})
	}
}

// A commit is published on its own notice, without waiting for the sweep.
func TestPublisherPublishesOnNotice(t *testing.T) {
	st := store.NewMemoryStore()
	h := newHost(t, st)
	s := &sink{}
	p := &Publisher{Store: st, Sink: s, HostID: "acme", Sweep: time.Hour, Log: zerolog.Nop()}
	h.repo.OnAppend = p.Notify
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go p.Run(ctx)
	org := h.feedOrg("a")
	h.tag(org, "a")
	require.Eventually(t, func() bool { return len(s.seqs()) == 1 }, 2*time.Second, 10*time.Millisecond)
}

// An org whose DID cannot be a subject token is skipped, and does not hold up
// the others.
func TestPublisherSkipsUnpublishableOrg(t *testing.T) {
	st := store.NewMemoryStore()
	const bad = "did:dimo:Bad.Org"
	require.NoError(t, st.CreateOrg(t.Context(), store.Org{DID: bad, KeyEnc: []byte("k")}))
	c := repo.Committed{Commit: repo.Commit{DID: bad, Seq: 1, Rev: repo.NewTID(), Op: repo.OpCreate,
		Collection: "network.dimo.org.tag", RKey: "a", Record: json.RawMessage(`{"name":"a"}`), Sig: "sig"}}
	c.CID, _ = c.Commit.CID()
	require.NoError(t, st.AppendAfter(t.Context(), store.Head{}, c))
	h := newHost(t, st)
	s := &sink{}
	p := &Publisher{Store: st, Sink: s, HostID: "h", Log: zerolog.Nop()}
	org := h.feedOrg("a")
	h.tag(org, "a")
	assert.Error(t, p.SweepAll(t.Context()))
	assert.Equal(t, []int64{1}, s.seqs())
}

// A control opening goes on the feed redacted (decision 47). A feed reader
// reads it whole, since a follower must verify the commit at every seq before
// it moves past it; nobody else who is not the org does.
func TestOpeningsOnTheFeed(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHostWith(t, st, nil, func(o *Options) { o.FeedReaders = []string{feedReaderDID} })
			s := &sink{}
			p := &Publisher{Store: st, Sink: s, HostID: "dimo-cloud", Log: zerolog.Nop()}
			org := h.feedOrg("a")
			const car = "did:dimo:car1"
			h.control(car, org)
			h.tag(org, "fleet")

			require.NoError(t, p.PublishOrg(t.Context(), org))
			require.Len(t, s.msgs, 2)
			op := s.msgs[0].commit
			assert.True(t, op.Redacted)
			assert.Empty(t, op.Record)
			assert.Empty(t, op.RKey)
			assert.NotContains(t, s.msgs[0].subject, "car1")

			// A controller may mark an opening public; that one travels whole.
			const car2 = "did:dimo:car2"
			salt, err := control.NewSalt()
			require.NoError(t, err)
			status, resp := h.do(http.MethodPut, "/orgs/"+org+"/"+delegation.CollectionVehicleControl+"/"+car2, org,
				control.Opening{Controller: org, Salt: salt, Public: true})
			require.Equal(t, http.StatusCreated, status, resp)
			require.NoError(t, p.PublishOrg(t.Context(), org))
			require.Len(t, s.msgs, 3)
			assert.False(t, s.msgs[2].commit.Redacted)
			assert.Equal(t, car2, s.msgs[2].commit.RKey)

			status, body := h.get("/orgs/"+org+"/commits", feedReaderDID)
			require.Equal(t, http.StatusOK, status, string(body))
			assert.Contains(t, string(body), car)
			assert.NotContains(t, string(body), `"redacted"`)
			status, _ = h.get("/orgs/"+org+"/commits", "did:dimo:stranger")
			assert.Equal(t, http.StatusForbidden, status)
		})
	}
}
