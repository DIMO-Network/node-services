package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/DIMO-Network/node-services/internal/testenv"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func stores(t *testing.T) map[string]Store {
	t.Helper()
	out := map[string]Store{"memory": NewMemoryStore()}
	if url := testenv.Want(t, TestDatabaseURLEnv); url != "" {
		pg, err := NewPostgresStore(context.Background(), url, zerolog.Nop())
		require.NoError(t, err)
		t.Cleanup(func() { _ = pg.Close() })
		out["postgres"] = pg
	}
	return out
}

var orgCounter atomic.Int64

// newOrg registers a fresh org so cases never see each other's rows, even on
// a Postgres database that keeps them between runs.
func newOrg(t *testing.T, s Store) string {
	t.Helper()
	did := fmt.Sprintf("did:dimo:test%d-%d", time.Now().UnixNano(), orgCounter.Add(1))
	require.NoError(t, s.CreateOrg(context.Background(), Org{DID: did, KeyEnc: []byte("sealed")}))
	return did
}

// commit builds an unsigned commit after head. The store does not check
// signatures, so none is needed here; the repository layer signs.
func commit(org string, head Head, op, coll, rkey, record, by string) repo.Committed {
	c := repo.Committed{Commit: repo.Commit{
		DID: org, Seq: head.Seq + 1, Prev: head.CID, Rev: repo.NewTID(), Op: op,
		Collection: coll, RKey: rkey, CommittedBy: by,
		CommittedAt: time.Now().UTC().Truncate(time.Microsecond),
		Sig:         "sig",
	}}
	if record != "" {
		c.Record = json.RawMessage(record)
	}
	c.CID, _ = c.Commit.CID()
	return c
}

func TestStore_Orgs(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			did := newOrg(t, s)

			org, err := s.GetOrg(ctx, did)
			require.NoError(t, err)
			assert.Equal(t, did, org.DID)
			assert.Equal(t, []byte("sealed"), org.KeyEnc)
			assert.False(t, org.CreatedAt.IsZero())

			assert.ErrorIs(t, s.CreateOrg(ctx, Org{DID: did, KeyEnc: []byte("other")}), ErrOrgExists)
			_, err = s.GetOrg(ctx, "did:dimo:nobody")
			assert.True(t, IsNotFound(err))
			_, err = s.Head(ctx, "did:dimo:nobody")
			assert.True(t, IsNotFound(err))
			_, err = s.Commits(ctx, "did:dimo:nobody", 0, 10)
			assert.True(t, IsNotFound(err))
			_, err = s.List(ctx, "did:dimo:nobody", "c", "", 10)
			assert.True(t, IsNotFound(err))

			head, err := s.Head(ctx, did)
			require.NoError(t, err)
			assert.Equal(t, Head{}, head)
		})
	}
}

func TestStore_Log(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			did := newOrg(t, s)
			const coll = "network.dimo.org.tag"

			head, _ := s.Head(ctx, did)
			c1 := commit(did, head, repo.OpCreate, coll, "fleet", `{"name":"Fleet"}`, "did:dimo:alice")
			require.NoError(t, s.AppendAfter(ctx, head, c1))

			// The head moved; the same expected head is refused.
			c1b := commit(did, head, repo.OpCreate, coll, "other", `{"name":"Other"}`, "")
			assert.True(t, IsHeadChanged(s.AppendAfter(ctx, head, c1b)))

			head, err := s.Head(ctx, did)
			require.NoError(t, err)
			assert.Equal(t, Head{Seq: 1, CID: c1.CID, Rev: c1.Rev}, head)

			cur, err := s.Current(ctx, did, coll, "fleet")
			require.NoError(t, err)
			assert.Equal(t, "at://"+did+"/"+coll+"/fleet", cur.URI)
			assert.JSONEq(t, `{"name":"Fleet"}`, string(cur.Record))
			assert.Equal(t, int64(1), cur.Seq)
			assert.Equal(t, c1.CID, cur.CID)
			assert.Equal(t, "did:dimo:alice", cur.CommittedBy)
			assert.Equal(t, c1.CommittedAt, cur.CommittedAt)
			assert.Nil(t, cur.ApprovedBy)
			assert.True(t, cur.Live())

			// Update replaces the body and moves the record's seq.
			c2 := commit(did, head, repo.OpUpdate, coll, "fleet", `{"description":"All","name":"Fleet"}`, "did:dimo:alice")
			c2.ApprovedBy = []string{"did:dimo:bob"}
			c2.CID, _ = c2.Commit.CID()
			require.NoError(t, s.AppendAfter(ctx, head, c2))
			head, _ = s.Head(ctx, did)
			cur, err = s.Current(ctx, did, coll, "fleet")
			require.NoError(t, err)
			assert.Equal(t, int64(2), cur.Seq)
			assert.JSONEq(t, `{"description":"All","name":"Fleet"}`, string(cur.Record))
			assert.Equal(t, []string{"did:dimo:bob"}, cur.ApprovedBy)

			// A second record, then list.
			c3 := commit(did, head, repo.OpCreate, coll, "airport", `{"name":"Airport"}`, "")
			require.NoError(t, s.AppendAfter(ctx, head, c3))
			head, _ = s.Head(ctx, did)
			list, err := s.List(ctx, did, coll, "", 10)
			require.NoError(t, err)
			require.Len(t, list, 2)
			assert.Equal(t, "airport", list[0].RKey)
			assert.Equal(t, "fleet", list[1].RKey)
			list, err = s.List(ctx, did, coll, "airport", 10)
			require.NoError(t, err)
			require.Len(t, list, 1)
			assert.Equal(t, "fleet", list[0].RKey)
			list, err = s.List(ctx, did, coll, "", 1)
			require.NoError(t, err)
			require.Len(t, list, 1)
			list, err = s.List(ctx, did, "network.dimo.delegation", "", 10)
			require.NoError(t, err)
			assert.Empty(t, list)

			// Tombstone: the record keeps its body but leaves the listing.
			c4 := commit(did, head, repo.OpTombstone, coll, "fleet", "", "did:dimo:bob")
			require.NoError(t, s.AppendAfter(ctx, head, c4))
			head, _ = s.Head(ctx, did)
			cur, err = s.Current(ctx, did, coll, "fleet")
			require.NoError(t, err)
			assert.False(t, cur.Live())
			assert.Equal(t, int64(2), cur.Seq)
			assert.JSONEq(t, `{"description":"All","name":"Fleet"}`, string(cur.Record))
			require.NotNil(t, cur.Tombstone)
			assert.Equal(t, Tombstone{At: c4.CommittedAt, By: "did:dimo:bob", Seq: 4, CID: c4.CID}, *cur.Tombstone)
			list, err = s.List(ctx, did, coll, "", 10)
			require.NoError(t, err)
			require.Len(t, list, 1)
			assert.Equal(t, "airport", list[0].RKey)

			// Re-create after a tombstone clears it.
			c5 := commit(did, head, repo.OpCreate, coll, "fleet", `{"name":"Fleet again"}`, "")
			require.NoError(t, s.AppendAfter(ctx, head, c5))
			cur, err = s.Current(ctx, did, coll, "fleet")
			require.NoError(t, err)
			assert.True(t, cur.Live())
			assert.Equal(t, int64(5), cur.Seq)

			_, err = s.Current(ctx, did, coll, "missing")
			assert.True(t, IsNotFound(err))

			// The log comes back whole, in order, byte for byte.
			log, err := s.Commits(ctx, did, 0, 100)
			require.NoError(t, err)
			require.Len(t, log, 5)
			for i, want := range []repo.Committed{c1, c2, c3, c4, c5} {
				assert.Equal(t, want, log[i], "seq %d", i+1)
			}
			log, err = s.Commits(ctx, did, 3, 1)
			require.NoError(t, err)
			require.Len(t, log, 1)
			assert.Equal(t, int64(4), log[0].Seq)

			// Appending to an org that does not exist is refused.
			ghost := commit("did:dimo:ghost", Head{}, repo.OpCreate, coll, "x", `{}`, "")
			assert.True(t, IsNotFound(s.AppendAfter(ctx, Head{}, ghost)))
		})
	}
}

// Concurrent writers to one org must each end up with a distinct seq and an
// unbroken prev chain, whichever store is underneath.
func TestStore_ConcurrentAppendsKeepOneChain(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			did := newOrg(t, s)
			const writers, perWriter = 8, 20

			var wg sync.WaitGroup
			for w := range writers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range perWriter {
						rkey := fmt.Sprintf("w%d-%d", w, i)
						for {
							head, err := s.Head(ctx, did)
							require.NoError(t, err)
							c := commit(did, head, repo.OpCreate, "network.dimo.org.tag", rkey, `{"name":"x"}`, "")
							err = s.AppendAfter(ctx, head, c)
							if IsHeadChanged(err) {
								continue
							}
							require.NoError(t, err)
							break
						}
					}
				}()
			}
			wg.Wait()

			log, err := s.Commits(ctx, did, 0, 0)
			require.NoError(t, err)
			require.Len(t, log, writers*perWriter)
			prev := ""
			for i, c := range log {
				assert.Equal(t, int64(i+1), c.Seq)
				assert.Equal(t, prev, c.Prev)
				prev = c.CID
			}
			list, err := s.List(ctx, did, "network.dimo.org.tag", "", 0)
			require.NoError(t, err)
			assert.Len(t, list, writers*perWriter)
		})
	}
}

// append commits a record after the org's current head.
func appendRecord(t *testing.T, s Store, org, op, coll, rkey, record, by string) repo.Committed {
	t.Helper()
	ctx := context.Background()
	head, err := s.Head(ctx, org)
	require.NoError(t, err)
	c := commit(org, head, op, coll, rkey, record, by)
	require.NoError(t, s.AppendAfter(ctx, head, c))
	return c
}

// The resolver queries read the current view: live records only, except roles,
// found by the fields the evaluator asks by, across repositories where the
// evaluator does not say which one.
func TestStore_ResolverQueries(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			org, other := newOrg(t, s), newOrg(t, s)
			tag := "at://" + org + "/network.dimo.org.tag/fleet"
			// Custody and exclusives are read across repositories, so the vehicles
			// and holder are minted per run or a persistent database would answer
			// with an earlier run's rows.
			car, van, renter := org+"-car", org+"-van", org+"-renter"
			const alice = "did:dimo:alice"
			const memberships, custody, roles, delegations = "network.dimo.org.tagMembership", "network.dimo.org.custody", "network.dimo.org.role", "network.dimo.delegation"
			day := func(d int) string { return fmt.Sprintf("2026-01-%02dT00:00:00Z", d) }

			// Two intervals for the car, one for the van that ended, and one for
			// the car that was tombstoned.
			appendRecord(t, s, org, repo.OpCreate, memberships, "m1", `{"tag":"`+tag+`","vehicle":"`+car+`","joinedAt":"`+day(1)+`","leftAt":"`+day(5)+`"}`, alice)
			appendRecord(t, s, org, repo.OpCreate, memberships, "m2", `{"tag":"`+tag+`","vehicle":"`+car+`","joinedAt":"`+day(10)+`"}`, "")
			appendRecord(t, s, org, repo.OpCreate, memberships, "m3", `{"tag":"`+tag+`","vehicle":"`+van+`","joinedAt":"`+day(1)+`","leftAt":"`+day(3)+`"}`, "")
			appendRecord(t, s, org, repo.OpCreate, memberships, "m4", `{"tag":"`+tag+`","vehicle":"`+car+`","joinedAt":"`+day(6)+`","leftAt":"`+day(7)+`"}`, "")
			appendRecord(t, s, org, repo.OpTombstone, memberships, "m4", "", "")

			ms, err := s.Memberships(ctx, org, tag, car)
			require.NoError(t, err)
			require.Len(t, ms, 2)
			assert.Equal(t, "m1", ms[0].RKey)
			assert.Equal(t, alice, ms[0].CommittedBy)
			assert.Equal(t, "m2", ms[1].RKey)
			ms, err = s.Memberships(ctx, org, tag, "did:dimo:nobody")
			require.NoError(t, err)
			assert.Empty(t, ms)
			_, err = s.Memberships(ctx, "did:dimo:nowhere", tag, car)
			assert.True(t, IsNotFound(err))

			at := func(d int) time.Time { return time.Date(2026, 1, d, 0, 0, 0, 0, time.UTC) }
			for d, want := range map[int]int{1: 2, 3: 1, 5: 0, 6: 0, 12: 1} {
				n, err := s.TagSize(ctx, org, tag, at(d))
				require.NoError(t, err)
				assert.Equal(t, want, n, "day %d", d)
			}

			// Custody is found by vehicle and holder within one repository.
			appendRecord(t, s, org, repo.OpCreate, custody, "c1", `{"vehicle":"`+car+`","holder":"`+renter+`","from":"`+day(10)+`","until":"`+day(12)+`"}`, alice)
			appendRecord(t, s, other, repo.OpCreate, custody, "c2", `{"vehicle":"`+car+`","holder":"`+renter+`","from":"`+day(20)+`"}`, "")
			appendRecord(t, s, org, repo.OpCreate, custody, "c3", `{"vehicle":"`+van+`","holder":"`+renter+`","from":"`+day(10)+`"}`, "")
			appendRecord(t, s, org, repo.OpCreate, custody, "c4", `{"vehicle":"`+car+`","holder":"`+renter+`","from":"`+day(1)+`","until":"`+day(2)+`"}`, "")
			appendRecord(t, s, org, repo.OpTombstone, custody, "c4", "", "")
			cs, err := s.Custody(ctx, org, car, renter)
			require.NoError(t, err)
			require.Len(t, cs, 1)
			assert.Equal(t, "c1", cs[0].RKey)
			cs, err = s.Custody(ctx, other, car, renter)
			require.NoError(t, err)
			require.Len(t, cs, 1)
			assert.Equal(t, "c2", cs[0].RKey)

			// Roles come back tombstoned or not; the evaluator reads the tombstone.
			role := func(to string) string {
				return `{"@type":"Set","assigner":"` + org + `","assignee":"` + to + `","permission":[{"target":"` + tag + `","@type":"AssetCollection","action":["dimo:tag.write"]}],"dcterms:issued":"` + day(1) + `"}`
			}
			appendRecord(t, s, org, repo.OpCreate, roles, "r1", role(alice), "")
			appendRecord(t, s, org, repo.OpCreate, roles, "r2", role(alice), "")
			appendRecord(t, s, org, repo.OpTombstone, roles, "r2", "", "")
			appendRecord(t, s, org, repo.OpCreate, roles, "r3", role("did:dimo:bob"), "")
			rs, err := s.Roles(ctx, org, alice)
			require.NoError(t, err)
			require.Len(t, rs, 2)
			assert.True(t, rs[0].Live())
			assert.False(t, rs[1].Live())
			rs, err = s.Roles(ctx, other, alice)
			require.NoError(t, err)
			assert.Empty(t, rs)

			// Parties.
			_, err = s.GetParty(ctx, org)
			assert.True(t, IsNotFound(err))
			require.NoError(t, s.SetParty(ctx, Party{DID: org, Kind: KindOrg}))
			require.NoError(t, s.SetParty(ctx, Party{DID: org, Kind: KindOrg, Operator: true}))
			p, err := s.GetParty(ctx, org)
			require.NoError(t, err)
			assert.Equal(t, KindOrg, p.Kind)
			assert.True(t, p.Operator)
			assert.False(t, p.SetAt.IsZero())
		})
	}
}

func TestStore_AuthoredAndDelegationsOver(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			did := newOrg(t, s)
			tag := "at://" + did + "/network.dimo.org.tag/fleet"
			before := time.Now().UTC().Add(-time.Second)

			head, _ := s.Head(ctx, did)
			c1 := commit(did, head, repo.OpCreate, "network.dimo.delegation", "a", `{"permission":[{"target":"`+tag+`"}],"assignee":"did:dimo:x"}`, "did:dimo:alice")
			require.NoError(t, s.AppendAfter(ctx, head, c1))
			head, _ = s.Head(ctx, did)
			c2 := commit(did, head, repo.OpCreate, "network.dimo.delegation", "b", `{"permission":[{"target":"did:dimo:v"}],"assignee":"did:dimo:y"}`, "did:dimo:alice")
			require.NoError(t, s.AppendAfter(ctx, head, c2))
			head, _ = s.Head(ctx, did)
			c3 := commit(did, head, repo.OpCreate, "network.dimo.org.tag", "fleet", `{"name":"Fleet"}`, "did:dimo:bob")
			require.NoError(t, s.AppendAfter(ctx, head, c3))
			// Bob updates a, so its current version is his.
			head, _ = s.Head(ctx, did)
			c4 := commit(did, head, repo.OpUpdate, "network.dimo.delegation", "a", `{"permission":[{"target":"`+tag+`"}],"assignee":"did:dimo:z"}`, "did:dimo:bob")
			require.NoError(t, s.AppendAfter(ctx, head, c4))

			over, err := s.DelegationsOver(ctx, did, tag)
			require.NoError(t, err)
			require.Len(t, over, 1)
			assert.Equal(t, "a", over[0].RKey)
			assert.Equal(t, "did:dimo:bob", over[0].CommittedBy)
			over, err = s.DelegationsOver(ctx, did, "at://"+did+"/network.dimo.org.tag/other")
			require.NoError(t, err)
			assert.Empty(t, over)
			_, err = s.DelegationsOver(ctx, "did:dimo:nobody", tag)
			assert.True(t, IsNotFound(err))

			byAlice, _, err := s.Authored(ctx, did, "did:dimo:alice", before, 0)
			require.NoError(t, err)
			require.Len(t, byAlice, 1, "a is now bob's version")
			assert.Equal(t, "b", byAlice[0].RKey)
			byBob, _, err := s.Authored(ctx, did, "did:dimo:bob", before, 0)
			require.NoError(t, err)
			assert.Len(t, byBob, 2)
			byBob, _, err = s.Authored(ctx, did, "did:dimo:bob", time.Now().UTC().Add(time.Hour), 0)
			require.NoError(t, err)
			assert.Empty(t, byBob)

			// Tombstoned records are not authored anything any more.
			head, _ = s.Head(ctx, did)
			c5 := commit(did, head, repo.OpTombstone, "network.dimo.delegation", "b", "", "")
			require.NoError(t, s.AppendAfter(ctx, head, c5))
			byAlice, _, err = s.Authored(ctx, did, "did:dimo:alice", before, 0)
			require.NoError(t, err)
			assert.Empty(t, byAlice)
		})
	}
}

func TestStore_Pending(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			did := newOrg(t, s)

			assert.True(t, IsNotFound(s.AddPending(ctx, Pending{ID: "p0", Org: "did:dimo:nobody", Record: []byte(`{}`)})))
			_, _, err := s.ListPending(ctx, "did:dimo:nobody", PendingPlace{})
			assert.True(t, IsNotFound(err))

			at := time.Now().UTC().Truncate(time.Microsecond)
			p1 := Pending{ID: "p1", Org: did, Collection: "network.dimo.delegation", RKey: "a", Record: []byte(`{"x":1}`),
				CommittedBy: "did:dimo:alice", Reasons: []string{"grants live ability command:unlock"}, CreatedAt: at}
			p2 := Pending{ID: "p2", Org: did, Collection: "network.dimo.org.tagMembership", RKey: "b", Record: []byte(`{"y":2}`),
				CommittedBy: "", Reasons: []string{"tag would cover 501 vehicles"}, CreatedAt: at.Add(time.Second)}
			require.NoError(t, s.AddPending(ctx, p2))
			require.NoError(t, s.AddPending(ctx, p1))

			got, err := s.GetPending(ctx, did, "p1")
			require.NoError(t, err)
			assert.Equal(t, p1, *got)
			_, err = s.GetPending(ctx, did, "p3")
			assert.True(t, IsNotFound(err))

			list, _, err := s.ListPending(ctx, did, PendingPlace{})
			require.NoError(t, err)
			require.Len(t, list, 2)
			assert.Equal(t, "p1", list[0].ID, "oldest first")
			assert.Equal(t, "p2", list[1].ID)

			require.NoError(t, s.DeletePending(ctx, did, "p1"))
			assert.True(t, IsNotFound(s.DeletePending(ctx, did, "p1")))
			list, _, err = s.ListPending(ctx, did, PendingPlace{})
			require.NoError(t, err)
			require.Len(t, list, 1)
			assert.Equal(t, "p2", list[0].ID)
		})
	}
}

func TestStore_DelegationsWithBasis(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			owner := newOrg(t, s)
			dealer := newOrg(t, s)
			root := "at://" + owner + "/network.dimo.delegation/consent"
			delegations := "network.dimo.delegation"

			head, _ := s.Head(ctx, owner)
			require.NoError(t, s.AppendAfter(ctx, head, commit(owner, head, repo.OpCreate, delegations, "consent", `{"dimo:basis":[],"assignee":"`+dealer+`"}`, "")))
			// Two descendants in the dealer's repository, one of them later
			// tombstoned; a record with another basis; a role naming the root.
			head, _ = s.Head(ctx, dealer)
			require.NoError(t, s.AppendAfter(ctx, head, commit(dealer, head, repo.OpCreate, delegations, "a", `{"dimo:basis":["`+root+`"],"assignee":"did:dimo:x"}`, "")))
			head, _ = s.Head(ctx, dealer)
			require.NoError(t, s.AppendAfter(ctx, head, commit(dealer, head, repo.OpCreate, delegations, "b", `{"dimo:basis":["at://did:dimo:other/network.dimo.delegation/k","`+root+`"],"assignee":"did:dimo:y"}`, "")))
			head, _ = s.Head(ctx, dealer)
			require.NoError(t, s.AppendAfter(ctx, head, commit(dealer, head, repo.OpCreate, delegations, "c", `{"dimo:basis":["`+root+`"],"assignee":"did:dimo:z"}`, "")))
			head, _ = s.Head(ctx, dealer)
			require.NoError(t, s.AppendAfter(ctx, head, commit(dealer, head, repo.OpTombstone, delegations, "c", "", "")))
			head, _ = s.Head(ctx, dealer)
			require.NoError(t, s.AppendAfter(ctx, head, commit(dealer, head, repo.OpCreate, delegations, "d", `{"dimo:basis":["at://did:dimo:other/network.dimo.delegation/k"],"assignee":"did:dimo:w"}`, "")))
			head, _ = s.Head(ctx, dealer)
			require.NoError(t, s.AppendAfter(ctx, head, commit(dealer, head, repo.OpCreate, "network.dimo.org.role", "r", `{"dimo:basis":["`+root+`"],"assignee":"did:dimo:v"}`, "")))

			// Whoever else names the root has no part in what the dealer was given.
			other := newOrg(t, s)
			head, _ = s.Head(ctx, other)
			require.NoError(t, s.AppendAfter(ctx, head, commit(other, head, repo.OpCreate, delegations, "o", `{"dimo:basis":["`+root+`"],"assignee":"did:dimo:u"}`, "")))

			got, err := s.DelegationsWithBasis(ctx, dealer, root)
			require.NoError(t, err)
			keys := []string{}
			for _, st := range got {
				keys = append(keys, st.RKey)
			}
			assert.ElementsMatch(t, []string{"a", "b"}, keys)
			for _, st := range got {
				assert.Equal(t, "at://"+dealer+"/"+delegations+"/"+st.RKey, st.URI)
			}
			got, err = s.DelegationsWithBasis(ctx, dealer, "at://"+owner+"/network.dimo.delegation/nothing")
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	}
}

func TestStore_Assigned(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a, b := newOrg(t, s), newOrg(t, s)
			member := a + "-member"
			roles, delegations := "network.dimo.org.role", "network.dimo.delegation"
			add := func(org, op, coll, rkey, record string) {
				t.Helper()
				head, err := s.Head(ctx, org)
				require.NoError(t, err)
				require.NoError(t, s.AppendAfter(ctx, head, commit(org, head, op, coll, rkey, record, "")))
			}
			add(a, repo.OpCreate, roles, "r1", `{"assignee":"`+member+`"}`)
			add(a, repo.OpCreate, roles, "r2", `{"assignee":"did:dimo:someone"}`)
			add(b, repo.OpCreate, roles, "r3", `{"assignee":"`+member+`"}`)
			add(b, repo.OpTombstone, roles, "r3", "")
			add(b, repo.OpCreate, delegations, "d1", `{"assignee":"`+member+`"}`)

			got, _, err := s.Assigned(ctx, roles, member, Place{})
			require.NoError(t, err)
			uris := []string{}
			for _, st := range got {
				uris = append(uris, st.URI)
			}
			assert.ElementsMatch(t, []string{"at://" + a + "/" + roles + "/r1", "at://" + b + "/" + roles + "/r3"}, uris,
				"both repositories, tombstones included")
			for _, st := range got {
				assert.Equal(t, st.RKey == "r3", !st.Live())
			}

			got, _, err = s.Assigned(ctx, delegations, member, Place{})
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, "d1", got[0].RKey)

			got, _, err = s.Assigned(ctx, roles, "did:dimo:nobody", Place{})
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	}
}

// AssignedOver leaves out only a delegation that names another vehicle: a tag,
// an inherited scope or a tombstone is the evaluator's to judge.
func TestStore_AssignedOver(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a, b := newOrg(t, s), newOrg(t, s)
			relay, carA, carB := a+"-relay", a+"-carA", a+"-carB"
			coll := "network.dimo.delegation"
			add := func(org, op, coll, rkey, record string) {
				t.Helper()
				head, err := s.Head(ctx, org)
				require.NoError(t, err)
				require.NoError(t, s.AppendAfter(ctx, head, commit(org, head, op, coll, rkey, record, "")))
			}
			grant := func(to, target string) string {
				return `{"assignee":"` + to + `","permission":[{"target":"` + target + `"}]}`
			}
			add(a, repo.OpCreate, coll, "z-over-a", grant(relay, carA))
			add(a, repo.OpCreate, coll, "over-b", grant(relay, carB))
			add(a, repo.OpCreate, coll, "tag", grant(relay, "at://"+a+"/network.dimo.org.tag/fleet"))
			add(a, repo.OpCreate, coll, "inherited", grant(relay, "dimo:inherit"))
			add(a, repo.OpCreate, coll, "no-target", `{"assignee":"`+relay+`"}`)
			add(a, repo.OpCreate, coll, "someone-else", grant(a+"-other", carA))
			add(a, repo.OpCreate, "network.dimo.org.role", "role", grant(relay, carA))
			// Only the current version of a record counts.
			add(a, repo.OpCreate, coll, "moved-to-b", grant(relay, carA))
			add(a, repo.OpUpdate, coll, "moved-to-b", grant(relay, carB))
			add(a, repo.OpCreate, coll, "moved-to-a", grant(relay, carB))
			add(a, repo.OpUpdate, coll, "moved-to-a", grant(relay, carA))
			add(b, repo.OpCreate, coll, "revoked", grant(relay, carA))
			add(b, repo.OpTombstone, coll, "revoked", "")

			got, _, err := s.AssignedOver(ctx, relay, carA, Place{})
			require.NoError(t, err)
			var rkeys []string
			for _, st := range got {
				rkeys = append(rkeys, st.RKey)
				assert.Equal(t, st.RKey == "revoked", !st.Live(), st.RKey)
			}
			assert.Equal(t, []string{"z-over-a", "tag", "inherited", "no-target", "moved-to-a", "revoked"}, rkeys, "in org and seq order")

			got, _, err = s.AssignedOver(ctx, relay+"-nobody", carA, Place{})
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	}
}

func TestStore_WhoseRecordsCount(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			owner, stranger, partner := newOrg(t, s), newOrg(t, s), newOrg(t, s)
			car, opens, role := owner+"-car", "network.dimo.org.vehicleControl", "network.dimo.org.role"

			// Controllers: any version of an opening, by its own controller only.
			open := func(org, op, vehicle, controller string, era uint64) string {
				t.Helper()
				salt, err := control.NewSalt()
				require.NoError(t, err)
				o := control.Opening{Controller: controller, Era: era, Salt: salt}
				rec, err := json.Marshal(o)
				require.NoError(t, err)
				appendRecord(t, s, org, op, opens, vehicle, string(rec), "")
				c, err := control.Commit(o)
				require.NoError(t, err)
				return c
			}
			first := open(owner, repo.OpCreate, car, owner, 1)
			second := open(owner, repo.OpUpdate, car, owner, 3)
			appendRecord(t, s, owner, repo.OpTombstone, opens, car, "", "")
			own := open(stranger, repo.OpCreate, car, stranger, 2)
			copied := open(partner, repo.OpCreate, car, owner, 2)
			other := open(partner, repo.OpCreate, car+"2", partner, 1)
			for _, tc := range []struct {
				commitments []string
				want        map[string]string
			}{
				{[]string{first}, map[string]string{first: owner}},
				{[]string{second, first}, map[string]string{first: owner, second: owner}},
				{[]string{first, own}, map[string]string{first: owner, own: stranger}},
				{[]string{copied, other}, map[string]string{}},
				{nil, map[string]string{}},
			} {
				got, err := s.Controllers(ctx, car, tc.commitments)
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
			}

			// Roles, by the orgs asked about only.
			member := owner + "-member"
			for _, org := range []string{owner, partner, stranger} {
				appendRecord(t, s, org, repo.OpCreate, role, "r", `{"assignee":"`+member+`","permission":[{"target":"dimo:inherit"}]}`, "")
			}
			appendRecord(t, s, partner, repo.OpTombstone, role, "r", "", "")
			got, err := s.ActingFor(ctx, member, []string{owner, partner, "did:dimo:not-here"})
			require.NoError(t, err)
			assert.ElementsMatch(t, []string{owner, partner}, got, "whether a role still counts is the evaluator's to judge")
			got, err = s.ActingFor(ctx, member+"2", []string{owner, partner})
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	}
}

// Each delegation is found where it hangs, unless nothing can come of it, and none
// that hangs elsewhere, whoever wrote it.
func TestStore_GrantsUnder(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			org, other := newOrg(t, s), newOrg(t, s)
			car, member := org+"-car", org+"-member"
			const coll = "network.dimo.delegation"
			uri := func(key string) string { return "at://" + org + "/" + coll + "/" + key }
			tag := func(key string) string { return "at://" + org + "/network.dimo.org.tag/" + key }
			at := time.Now().Add(time.Hour)
			type grant struct {
				by, to, target, extra string
				until                 time.Time
				tombstone             string // by
			}
			add := func(key string, g grant) {
				t.Helper()
				if g.by == "" {
					g.by = org
				}
				if g.to == "" {
					g.to = member
				}
				if g.target == "" {
					g.target = car
				}
				constraint := ""
				if !g.until.IsZero() {
					constraint = `,"constraint":[{"leftOperand":"dateTime","operator":"gteq","rightOperand":"2020-01-01T00:00:00Z"},{"leftOperand":"dateTime","operator":"lteq","rightOperand":"` + g.until.UTC().Format(time.RFC3339Nano) + `"}]`
				}
				appendRecord(t, s, g.by, repo.OpCreate, coll, key, `{"assigner":"`+g.by+`","assignee":"`+g.to+`","permission":[{"target":"`+g.target+`"`+constraint+`}]`+g.extra+`}`, "")
				if g.tombstone != "" {
					by := g.tombstone
					if by == "itself" {
						by = ""
					}
					appendRecord(t, s, g.by, repo.OpTombstone, coll, key, "", by)
				}
			}
			under := func(member string, limit int, links ...Link) []string {
				t.Helper()
				sts, err := s.GrantsUnder(ctx, GrantQuery{Vehicle: car, At: at, Links: links, Member: member, Limit: limit})
				require.NoError(t, err)
				got := []string{}
				for _, st := range sts {
					got = append(got, st.RKey)
				}
				return got
			}
			basis := func(keys ...string) string {
				for i := range keys {
					keys[i] = `"` + uri(keys[i]) + `"`
				}
				return `,"dimo:basis":[` + strings.Join(keys, ",") + `]`
			}
			const passable, letsHold, holds = `,"dimo:redelegate":{"mode":"attenuated"}`, `,"dimo:redelegate":{"mode":"attenuated","exclusive":true}`, `,"dimo:exclusive":["dimo:command.lock"]`

			// Tags: in, moved out by an edit, taken off, somebody else's.
			for key, to := range map[string]string{"in": "", "edited": org + "-car2", "off": "-"} {
				appendRecord(t, s, org, repo.OpCreate, "network.dimo.org.tagMembership", key, `{"tag":"`+tag(key)+`","vehicle":"`+car+`"}`, "")
				if to == "-" {
					appendRecord(t, s, org, repo.OpTombstone, "network.dimo.org.tagMembership", key, "", "")
				} else if to != "" {
					appendRecord(t, s, org, repo.OpUpdate, "network.dimo.org.tagMembership", key, `{"tag":"`+tag(key)+`","vehicle":"`+to+`"}`, "")
				}
			}
			appendRecord(t, s, other, repo.OpCreate, "network.dimo.org.tagMembership", "m", `{"tag":"`+tag("claimed")+`","vehicle":"`+car+`"}`, "")

			// Roots.
			add("root", grant{})
			add("another-car", grant{target: car + "2"})
			add("inherits-nothing", grant{target: "dimo:inherit"})
			add("others", grant{by: other})
			for _, key := range []string{"in", "edited", "off", "claimed"} {
				add("tag-"+key, grant{target: tag(key)})
			}
			root := Link{org, ""}
			assert.Equal(t, []string{"root", "tag-in", "tag-edited"}, under(member, 100, root))
			assert.ElementsMatch(t, []string{"root", "tag-in", "tag-edited", "others"}, under(member, 100, root, Link{other, ""}))
			assert.Len(t, under(member, 3, root), 3)
			_, err := s.GrantsUnder(ctx, GrantQuery{Vehicle: car, At: at, Links: []Link{root}, Member: member, Limit: 2})
			require.ErrorIs(t, err, ErrTooMany, "never the first two")
			assert.Empty(t, under(member, 100))
			assert.Empty(t, under(member, 100, Link{"did:dimo:not-here", ""}))

			// Under a basis, one or one of several, by the link's org only.
			add("child", grant{extra: basis("root")})
			add("child-inherits", grant{target: "dimo:inherit", extra: basis("root")})
			add("child-of-two", grant{extra: basis("x", "root")})
			add("child-of-two-turned", grant{extra: basis("root", "x")})
			add("child-of-another", grant{extra: basis("x")})
			add("child-of-another-car", grant{target: car + "2", extra: basis("root")})
			add("child-others", grant{by: other, extra: basis("root")})
			assert.Equal(t, []string{"child", "child-inherits", "child-of-two", "child-of-two-turned"}, under(member, 100, Link{org, uri("root")}))
			assert.Equal(t, []string{"child-of-two", "child-of-two-turned", "child-of-another"}, under(member, 100, Link{org, uri("x")}))
			assert.Equal(t, []string{"child-others"}, under(member, 100, Link{other, uri("root")}))
			assert.Len(t, under(member, 100, root, Link{org, uri("root")}, Link{org, uri("x")}), 8, "each once")

			// To whom, and what for.
			under2 := func(member string) []string { t.Helper(); return under(member, 100, Link{org, uri("two")}) }
			two := basis("two")
			acts, never := org+"-acts", org+"-never"
			for _, did := range []string{acts, never} {
				require.NoError(t, s.CreateOrg(ctx, Org{DID: did, KeyEnc: []byte("sealed")}))
			}
			appendRecord(t, s, acts, repo.OpCreate, "network.dimo.org.role", "r", `{"assignee":"`+member+`"}`, "")
			add("to-member", grant{extra: two})
			add("to-acting", grant{to: acts, extra: two})
			add("to-never", grant{to: never, extra: two})
			add("passable", grant{to: never, extra: two + passable})
			add("not-passable", grant{to: never, extra: two + `,"dimo:redelegate":{"mode":"none","exclusive":true}`})
			add("lets-hold", grant{to: never, extra: two + letsHold})
			add("holds", grant{to: never, extra: two + holds})
			add("holds-nothing", grant{to: never, extra: two + `,"dimo:exclusive":[]`})
			add("holds-oddly", grant{to: never, extra: two + `,"dimo:exclusive":"all"`})
			assert.Equal(t, []string{"to-member", "to-acting", "passable", "lets-hold"}, under2(member))
			assert.Equal(t, []string{"lets-hold", "holds"}, under2(""))

			// What is over, and what only looks so.
			three := basis("three")
			for _, by := range []string{"itself", org, member, other} {
				for _, may := range []string{"", "from", "to", "either"} {
					extra := three
					if may != "" {
						extra += `,"dimo:revocableBy":"` + may + `"`
					}
					add("by "+strings.TrimPrefix(by, org)+" may "+may, grant{extra: extra, tombstone: by})
				}
			}
			assert.Equal(t, []string{"by itself may to", "by  may to", "by -member may ", "by -member may from",
				"by " + other + " may ", "by " + other + " may from", "by " + other + " may to", "by " + other + " may either"}, under(member, 100, Link{org, uri("three")}))
			before, err := s.GrantsUnder(ctx, GrantQuery{Vehicle: car, At: time.Now().Add(-time.Hour), Links: []Link{{org, uri("three")}}, Member: member, Limit: 100})
			require.NoError(t, err)
			assert.Len(t, before, 16, "none was revoked yet")

			four := basis("four")
			add("long-over", grant{extra: four, until: at.Add(-25 * time.Hour)})
			add("just-over", grant{extra: four, until: at.Add(-23 * time.Hour)})
			add("not-over", grant{extra: four, until: at.Add(time.Hour)})
			appendRecord(t, s, org, repo.OpCreate, coll, "odd-end", `{"assigner":"`+org+`","assignee":"`+member+`","permission":[{"target":"`+car+`","constraint":[{"leftOperand":"dateTime","operator":"lteq","rightOperand":7},"x"]}]`+four+`}`, "")
			assert.Equal(t, []string{"just-over", "not-over", "odd-end"}, under(member, 100, Link{org, uri("four")}))

			// Only as it is now.
			add("moved", grant{extra: basis("five")})
			appendRecord(t, s, org, repo.OpUpdate, coll, "moved", `{"assigner":"`+org+`","assignee":"`+member+`","permission":[{"target":"`+car+`"}]`+basis("six")+`}`, "")
			assert.Empty(t, under(member, 100, Link{org, uri("five")}))
			assert.Equal(t, []string{"moved"}, under(member, 100, Link{org, uri("six")}))

			// By one org, whatever the basis.
			sts, err := s.AssignedBy(ctx, member, car, other)
			require.NoError(t, err)
			assert.Len(t, sts, 2)
			sts, err = s.AssignedBy(ctx, acts, car, org)
			require.NoError(t, err)
			require.Len(t, sts, 1)
			assert.Equal(t, "to-acting", sts[0].RKey)
			// Revoked ones too.
			appendRecord(t, s, org, repo.OpTombstone, coll, "to-acting", "", "")
			sts, err = s.AssignedBy(ctx, acts, car, org)
			require.NoError(t, err)
			require.Len(t, sts, 1)
			assert.False(t, sts[0].Live())
		})
	}
}

func TestStore_VehicleTags(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			org := newOrg(t, s)
			car := org + "-car"
			tag := func(slug string) string { return "at://" + org + "/network.dimo.org.tag/" + slug }
			memberships := "network.dimo.org.tagMembership"
			add := func(op, rkey, record string) {
				t.Helper()
				head, err := s.Head(ctx, org)
				require.NoError(t, err)
				require.NoError(t, s.AppendAfter(ctx, head, commit(org, head, op, memberships, rkey, record, "")))
			}
			add(repo.OpCreate, "m1", `{"tag":"`+tag("fleet")+`","vehicle":"`+car+`","joinedAt":"2026-01-01T00:00:00Z"}`)
			// Ended, but still a membership the car had.
			add(repo.OpCreate, "m2", `{"tag":"`+tag("alpha")+`","vehicle":"`+car+`","joinedAt":"2026-01-01T00:00:00Z","leftAt":"2026-01-02T00:00:00Z"}`)
			add(repo.OpCreate, "m3", `{"tag":"`+tag("fleet")+`","vehicle":"`+car+`","joinedAt":"2026-02-01T00:00:00Z"}`)
			add(repo.OpCreate, "m4", `{"tag":"`+tag("gone")+`","vehicle":"`+car+`","joinedAt":"2026-01-01T00:00:00Z"}`)
			add(repo.OpTombstone, "m4", "")
			add(repo.OpCreate, "m5", `{"tag":"`+tag("other")+`","vehicle":"`+org+`-other-car","joinedAt":"2026-01-01T00:00:00Z"}`)

			got, err := s.VehicleTags(ctx, org, car)
			require.NoError(t, err)
			assert.Equal(t, []string{tag("alpha"), tag("fleet")}, got)
			got, err = s.VehicleTags(ctx, org, org+"-no-car")
			require.NoError(t, err)
			assert.Empty(t, got)
			_, err = s.VehicleTags(ctx, "did:dimo:nobody", car)
			assert.True(t, IsNotFound(err))

			got, err = s.TagVehicles(ctx, org, tag("fleet"))
			require.NoError(t, err)
			assert.Equal(t, []string{car}, got, "two memberships, one car")
			got, err = s.TagVehicles(ctx, org, tag("alpha"))
			require.NoError(t, err)
			assert.Equal(t, []string{car}, got, "an ended membership still counts")
			got, err = s.TagVehicles(ctx, org, tag("gone"))
			require.NoError(t, err)
			assert.Empty(t, got, "a tombstoned membership does not")
			_, err = s.TagVehicles(ctx, "did:dimo:nobody", tag("fleet"))
			assert.True(t, IsNotFound(err))
		})
	}
}

func TestStore_OrgKeyRef(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			did := fmt.Sprintf("did:dimo:kms%d-%d", time.Now().UnixNano(), orgCounter.Add(1))
			const arn = "arn:aws:kms:us-east-1:111122223333:key/abc"
			require.NoError(t, s.CreateOrg(ctx, Org{DID: did, KeyRef: arn}))
			org, err := s.GetOrg(ctx, did)
			require.NoError(t, err)
			assert.Equal(t, arn, org.KeyRef)
			assert.Empty(t, org.KeyEnc)

			// A row sealed under the master key has no ref and still loads.
			old := newOrg(t, s)
			org, err = s.GetOrg(ctx, old)
			require.NoError(t, err)
			assert.Equal(t, []byte("sealed"), org.KeyEnc)
			assert.Empty(t, org.KeyRef)
		})
	}
}

func TestStore_HasLocalOrgs(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	has, err := s.HasLocalOrgs(ctx)
	require.NoError(t, err)
	assert.False(t, has)
	require.NoError(t, s.CreateOrg(ctx, Org{DID: "did:dimo:k", KeyRef: "arn"}))
	has, err = s.HasLocalOrgs(ctx)
	require.NoError(t, err)
	assert.False(t, has, "a KMS-only store has no local keys")
	require.NoError(t, s.CreateOrg(ctx, Org{DID: "did:dimo:l", KeyEnc: []byte("sealed")}))
	has, err = s.HasLocalOrgs(ctx)
	require.NoError(t, err)
	assert.True(t, has)
}

func TestStore_HasLocalOrgsPostgres(t *testing.T) {
	testenv.Need(t, TestDatabaseURLEnv)
	s := stores(t)["postgres"]
	newOrg(t, s)
	has, err := s.HasLocalOrgs(context.Background())
	require.NoError(t, err)
	assert.True(t, has)
}

// CountOrgsSince is what the register daily cap reads: orgs created after
// since, whatever backend their key is in.
func TestStore_CountOrgsSince(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC()
			// Other packages' tests write orgs to the same database at the same
			// time, so on Postgres only bounds hold; the memory store is exact.
			before, err := s.CountOrgsSince(ctx, now.Add(-time.Minute))
			require.NoError(t, err)
			old := fmt.Sprintf("did:dimo:old%d-%d", now.UnixNano(), orgCounter.Add(1))
			require.NoError(t, s.CreateOrg(ctx, Org{DID: old, KeyEnc: []byte("sealed"), CreatedAt: now.Add(-48 * time.Hour)}))
			newOrg(t, s)
			kms := fmt.Sprintf("did:dimo:kms%d-%d", now.UnixNano(), orgCounter.Add(1))
			require.NoError(t, s.CreateOrg(ctx, Org{DID: kms, KeyRef: "arn:aws:kms:us-east-1:111122223333:key/count"}))

			n, err := s.CountOrgsSince(ctx, now.Add(-time.Minute))
			require.NoError(t, err)
			if name == "memory" {
				assert.Equal(t, 2, n, "the org created two days ago is outside the window")
			} else {
				assert.GreaterOrEqual(t, n, before+2)
			}
			n, err = s.CountOrgsSince(ctx, time.Now().Add(time.Hour))
			require.NoError(t, err)
			assert.Zero(t, n, "nothing is created in the future")
		})
	}
}

// AnyKMSKeyRef is how a host finds out at startup that it has orgs whose keys
// are in KMS, and one key to probe KMS with.
func TestStore_AnyKMSKeyRef(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore()
	ref, err := m.AnyKMSKeyRef(ctx)
	require.NoError(t, err)
	assert.Empty(t, ref)
	newOrg(t, m)
	ref, err = m.AnyKMSKeyRef(ctx)
	require.NoError(t, err)
	assert.Empty(t, ref, "a sealed key is not a KMS key")
	require.NoError(t, m.CreateOrg(ctx, Org{DID: "did:dimo:k", KeyRef: "arn:aws:kms:us-east-1:111122223333:key/k"}))
	ref, err = m.AnyKMSKeyRef(ctx)
	require.NoError(t, err)
	assert.Equal(t, "arn:aws:kms:us-east-1:111122223333:key/k", ref)

	pg, ok := stores(t)["postgres"]
	if !ok {
		return
	}
	did := fmt.Sprintf("did:dimo:kmsref%d-%d", time.Now().UnixNano(), orgCounter.Add(1))
	require.NoError(t, pg.CreateOrg(ctx, Org{DID: did, KeyRef: "arn:aws:kms:us-east-1:111122223333:key/pg"}))
	ref, err = pg.AnyKMSKeyRef(ctx)
	require.NoError(t, err)
	assert.NotEmpty(t, ref)
}

// R4-F11: a row holds exactly one of a sealed key and a KMS key. One with
// neither would be served and fail every write; one with both would sign with
// whichever the router tried first.
func TestStore_OrgNeedsExactlyOneKey(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			for label, o := range map[string]Org{
				"neither":   {},
				"empty key": {KeyEnc: []byte{}},
				"both":      {KeyEnc: []byte("sealed"), KeyRef: "arn:aws:kms:us-east-1:111122223333:key/both"},
			} {
				o.DID = fmt.Sprintf("did:dimo:nokey%d-%d", time.Now().UnixNano(), orgCounter.Add(1))
				assert.ErrorIs(t, s.CreateOrg(ctx, o), ErrOrgKey, label)
				_, err := s.GetOrg(ctx, o.DID)
				assert.True(t, IsNotFound(err), label)
			}
		})
	}
	pg, ok := stores(t)["postgres"]
	if !ok {
		return
	}
	// The database holds the line too, for writers other than CreateOrg.
	_, err := pg.(*PostgresStore).pool.Exec(context.Background(), `INSERT INTO orgs (did) VALUES ($1)`,
		fmt.Sprintf("did:dimo:raw%d", time.Now().UnixNano()))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "orgs_one_signing_key")
}

// The feed publisher keeps, per org, how far its log has been published, and
// sweeps every org on the host for what is left.
func TestStore_Published(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			did := newOrg(t, s)

			seq, err := s.PublishedSeq(ctx, did)
			require.NoError(t, err)
			assert.Zero(t, seq)

			require.NoError(t, s.SetPublishedSeq(ctx, did, 5))
			// Replicas publish concurrently; a slower one never moves it back.
			require.NoError(t, s.SetPublishedSeq(ctx, did, 3))
			seq, err = s.PublishedSeq(ctx, did)
			require.NoError(t, err)
			assert.Equal(t, int64(5), seq)

			_, err = s.PublishedSeq(ctx, "did:dimo:nobody")
			assert.True(t, IsNotFound(err))
			assert.True(t, IsNotFound(s.SetPublishedSeq(ctx, "did:dimo:nobody", 1)))

			other := newOrg(t, s)
			orgs, err := s.OrgDIDs(ctx)
			require.NoError(t, err)
			assert.Contains(t, orgs, did)
			assert.Contains(t, orgs, other)
		})
	}
}
