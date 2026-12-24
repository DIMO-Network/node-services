package orghost

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readCounter counts what a question makes the host read.
type readCounter struct {
	store.Store
	histories, bytes, searches, records int
}

func (r *readCounter) Roles(ctx context.Context, org, member string) ([]store.Stored, error) {
	out, err := r.Store.Roles(ctx, org, member)
	return r.count(out, err)
}

func (r *readCounter) Current(ctx context.Context, org, collection, rkey string) (*store.Stored, error) {
	r.records++
	return r.Store.Current(ctx, org, collection, rkey)
}

func (r *readCounter) GrantsUnder(ctx context.Context, q store.GrantQuery) ([]store.Stored, error) {
	r.searches++
	out, err := r.Store.GrantsUnder(ctx, q)
	return r.count(out, err)
}

func (r *readCounter) count(out []store.Stored, err error) ([]store.Stored, error) {
	for _, st := range out {
		r.bytes += len(st.Record)
	}
	return out, err
}

func (r *readCounter) KeyCommits(ctx context.Context, org, collection, rkey string) ([]repo.Committed, error) {
	out, err := r.Store.KeyCommits(ctx, org, collection, rkey)
	r.histories++
	for _, c := range out {
		r.bytes += len(c.Record)
	}
	return out, err
}

// roles has org give member n roles, each with a record of about size bytes.
func (f *flood) roles(org, member string, n, size int) {
	f.t.Helper()
	st, did := f.s.repo.Store, f.prefix+org
	f.put(org, delegation.CollectionTag, "first-of-"+member, delegation.Tag{Name: "x"})
	first, err := st.Head(f.t.Context(), did)
	require.NoError(f.t, err)
	rec := delegation.Record{Type: delegation.TypeRole, From: did, To: f.prefix + member, Covers: delegation.Covers{Inherit: true}, Abilities: []string{"telemetry:read"}, CreatedAt: day(1)}
	if size > 0 {
		rec.Abilities = append(rec.Abilities, "telemetry:"+strings.Repeat("x", size))
	}
	data, head, commits := policy(f.t, &rec), first, make([]repo.Committed, 0, n)
	for i := range n {
		c := repo.Committed{Commit: repo.Commit{DID: did, Seq: head.Seq + 1, Prev: head.CID, Rev: fmt.Sprintf("z%s%06d", member, i), Op: repo.OpCreate, Collection: delegation.CollectionRole,
			RKey: fmt.Sprint(member, i), CommittedBy: f.by, CommittedAt: day(1), Record: data}}
		c.CID, err = c.Commit.CID()
		require.NoError(f.t, err)
		head, commits = store.Head{Seq: c.Seq, CID: c.CID, Rev: c.Rev}, append(commits, c)
	}
	require.NoError(f.t, st.AppendAfter(f.t.Context(), first, commits...))
}

// Who sold the car writes roles, to the buyer's relay and staff, and to a reader
// of another one who had it before. None of them waits for that. Whoever nothing
// covers hears that not everything was looked at.
func TestAuthorize_FormerControllersRoles(t *testing.T) {
	const read, write = "telemetry:read", "telemetry:write"
	many := requestBudget.Histories + 1
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "first", "seller", "last", "buyer")
			f.grant("buyer", "relay", "relay", delegation.Record{Abilities: []string{read, write}})
			f.grant("first", "reader", "reader", delegation.Record{Abilities: []string{read}})
			f.roles("buyer", "staff", 1, 0)
			f.roles("last", "clerk", 1, 0)
			counted := &readCounter{Store: st}
			f.s.repo.Store, f.s.resolver.Store = counted, counted
			ask := func(who, ability string, anyGrant bool) (string, int) {
				counted.histories = 0
				return f.says(AuthorizeRequest{AnyGrant: anyGrant, Caller: who, Abilities: []string{ability}}), counted.histories
			}
			questions := []struct {
				who, ability string
				anyGrant     bool
				want         string
			}{{"relay", write, true, "yes"}, {"relay", read, true, "yes"}, {"staff", read, false, "yes"}, {"staff", read, true, "yes"}, {"reader", read, true, "yes"}, {"clerk", read, false, "yes"}, {"clerk", read, true, "yes"}, {"nobody", write, true, CodeNotCovered}}
			before := map[int]int{}
			for i, q := range questions {
				said, n := ask(q.who, q.ability, q.anyGrant)
				require.Equal(t, q.want, said, "%+v", q)
				before[i] = n
			}
			for _, who := range []string{"relay", "staff", "reader", "clerk", "nobody"} {
				f.roles("seller", who, many, 0)
			}
			for i, q := range questions {
				said, n := ask(q.who, q.ability, q.anyGrant)
				assert.Equal(t, q.want, said, "%+v", q)
				most := before[i]
				if q.who == "clerk" {
					// The seller wrote about them only now, and so is looked at too. That
					// begins with the caller's own time as controller: one read for each
					// of the four eras. Then the roles are too many, and none is read.
					most += 4
				}
				assert.LessOrEqual(t, n, most, "%+v", q)
			}
			for _, anyGrant := range []bool{true, false} {
				said, n := ask("nobody", read, anyGrant)
				assert.Equal(t, "error", said)
				assert.Less(t, n, many)
			}
		})
	}
}

// Records may be stored that are larger than what is taken now, and there may be
// many. A question reads so much of them and no more, and is not answered then.
func TestAuthorize_LargeRecords(t *testing.T) {
	const read, n = "telemetry:read", 40
	size, most := 2*requestBudget.Bytes/n, 2*requestBudget.Bytes // of n records, and read
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "owner")
			uri := f.grant("owner", "org", "g", delegation.Record{Abilities: []string{read}})
			f.roles("org", "member", n, size)
			f.roles("owner", "member", n, size)
			counted := &readCounter{Store: st}
			f.s.repo.Store, f.s.resolver.Store = counted, counted
			for _, req := range []AuthorizeRequest{{URI: uri}, {AnyGrant: true}, {}} {
				counted.bytes = 0
				req.Caller, req.Abilities = "member", []string{read}
				assert.Equal(t, "error", f.says(req), "%+v", req)
				assert.Less(t, counted.bytes, most, "%+v", req)
			}
		})
	}
}

// A record has to fit what one question may read.
func TestWrite_RecordTooLarge(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	h.fleet(org)
	put := func(size int) (int, map[string]any) {
		return h.do(http.MethodPost, "/orgs/"+org+"/"+delegation.CollectionTag, org, delegation.Tag{Name: strings.Repeat("x", size)})
	}
	status, body := put(maxRecordBytes - 1<<10)
	assert.Equal(t, http.StatusCreated, status, body)
	status, body = put(maxRecordBytes)
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Contains(t, body["error"], "at most 65536")
	status, _ = h.do(http.MethodPost, "/orgs/"+org+"/"+delegation.CollectionRole, org, roleRecord(org, org+"-m", delegation.Covers{Inherit: true}, "telemetry:"+strings.Repeat("x", maxRecordBytes)))
	assert.Equal(t, http.StatusBadRequest, status)
}

// member gets n roles of org, with records of about size bytes, as an earlier
// version stored them.
func (h *host) stored(org, member string, n, size int) {
	h.t.Helper()
	f := &flood{t: h.t, s: &Server{repo: h.repo}}
	h.fleet(org)
	f.roles(org, member, n, size)
}

func (h *host) pages(path, as, field string) (items []any, unread []any, pages int) {
	h.t.Helper()
	for next := ""; ; {
		at := path
		if next != "" {
			at += "?after=" + url.QueryEscape(next)
		}
		status, body := h.do(http.MethodGet, at, as, nil)
		require.Equal(h.t, http.StatusOK, status, body)
		pages++
		items = append(items, body[field].([]any)...)
		if u, ok := body["unread"].([]any); ok {
			unread = append(unread, u...)
		}
		if next, _ = body["next"].(string); next == "" {
			return items, unread, pages
		}
		require.Less(h.t, pages, 50)
	}
}

// What somebody holds comes in pages, each no larger than an answer may be, and
// all of it comes, whatever else others gave them.
func TestMe_Pages(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			base := newOrgDID()
			me, own, large, many := base+"-me", base+"-b", base+"-a", base+"-c"
			h.stored(own, me, 3, 0)
			h.stored(large, me, 12, 2*requestBudget.Bytes/12)
			h.stored(many, me, requestBudget.Histories+1, 0)
			roles, unread, pages := h.pages("/me/roles", me, "roles")
			assert.Len(t, roles, 3, "one org's too many don't hide another's")
			assert.ElementsMatch(t, []any{large, many}, slices.Compact(unread))
			assert.Greater(t, pages, 2)

			// Delegations: as stored, and judged over a car.
			for i := range 5 {
				h.grantTo(own, me, fmt.Sprint("g", i), delegation.Record{Covers: delegation.Covers{Vehicle: carOf(own)}, Abilities: []string{"telemetry:read"}})
			}
			got, _, _ := h.pages("/me/delegations", me, "delegations")
			assert.Len(t, got, 5)
			// One right after the other, and pages end between them.
			f := &flood{t: t, s: &Server{repo: h.repo}}
			uris := map[any]bool{}
			for i := range 7 {
				uris[f.grant(own, base+"-him", fmt.Sprint("large", i), delegation.Record{Covers: delegation.Covers{Vehicle: carOf(own)}, Abilities: []string{"telemetry:read"}, Terms: strings.Repeat("x", store.MaxPageBytes*2/5)})] = true
			}
			got, _, pages = h.pages("/me/delegations", base+"-him", "delegations")
			assert.Len(t, got, len(uris))
			assert.Equal(t, 4, pages)
			for _, d := range got {
				delete(uris, d.(map[string]any)["uri"])
			}
			assert.Empty(t, uris, "none is missing")
			status, body := h.do(http.MethodGet, "/me/delegations?after=nonsense", me, nil)
			assert.Equal(t, http.StatusBadRequest, status, body)
		})
	}
}

// Two orgs gave somebody much, each no more than can be judged, but not both in one
// request. Then the second is on the next page, and not unread.
func TestMe_PagesByWhatIsJudged(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			base := newOrgDID()
			me := base + "-me"
			for _, org := range []string{base + "-a", base + "-b"} {
				h.stored(org, me, 10, requestBudget.Bytes*3/100)
			}
			roles, unread, pages := h.pages("/me/roles", me, "roles")
			assert.Len(t, roles, 20)
			assert.Empty(t, unread)
			assert.Equal(t, 2, pages)
		})
	}
}

// Who may read one record only gets it, whatever comes before it.
func TestLists_ReadOnPastTheLarge(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			member := org + "-member"
			h.stored(org, org+"-other", 12, store.MaxPageBytes/3)
			h.grantRole(org, roleRecord(org, member, delegation.Covers{Inherit: true}, "telemetry:write"))
			rec := roleRecord(org, org+"-x", delegation.Covers{Inherit: true}, "telemetry:write")
			_, err := h.repo.Put(t.Context(), org, delegation.CollectionRole, "zz-own", policy(t, &rec), member, nil, nil)
			require.NoError(t, err)
			status, body := h.do(http.MethodGet, "/orgs/"+org+"/"+delegation.CollectionRole, member, nil)
			require.Equal(t, http.StatusOK, status, body)
			require.Len(t, body["records"], 1)
		})
	}
}

// A list's page ends early when its records are large, and goes on after them.
func TestLists_LargeRecords(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			const n, fleetRoles = 10, 2 // which fleet gave
			h.stored(org, org+"-m", n, store.MaxPageBytes/3)
			seen, pages := map[string]bool{}, 0
			for after := ""; ; pages++ {
				status, body := h.do(http.MethodGet, "/orgs/"+org+"/"+delegation.CollectionRole+"?after="+after, org, nil)
				require.Equal(t, http.StatusOK, status, body)
				records := body["records"].([]any)
				if len(records) == 0 {
					break
				}
				assert.LessOrEqual(t, len(records), 3+fleetRoles)
				for _, r := range records {
					after = r.(map[string]any)["rkey"].(string)
					assert.False(t, seen[after])
					seen[after] = true
				}
			}
			assert.Len(t, seen, n+fleetRoles)
			assert.GreaterOrEqual(t, pages, n/3)
			last, commits := 0.0, 0
			for {
				status, body := h.do(http.MethodGet, fmt.Sprintf("/orgs/%s/commits?after=%.0f", org, last), org, nil)
				require.Equal(t, http.StatusOK, status, body)
				page := body["commits"].([]any)
				if len(page) == 0 {
					break
				}
				assert.LessOrEqual(t, len(page), 100)
				commits += len(page)
				last = page[len(page)-1].(map[string]any)["seq"].(float64)
			}
			head, err := st.Head(t.Context(), org)
			require.NoError(t, err)
			assert.EqualValues(t, head.Seq, commits, "none is left out")

			// The answers above were more than may be held at once: each gave it back.
			for range 50 {
				status, body := h.do(http.MethodGet, "/orgs/"+org+"/"+delegation.CollectionRole, org, nil)
				require.Equal(t, http.StatusOK, status, body)
			}
		})
	}
}

// Many versions of one record are read together, so there is a limit to them. One
// that has reached it can still be taken back.
func TestWrite_ManyVersions(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	h.fleet(org)
	put := func(key string, size int) (int, map[string]any) {
		return h.do(http.MethodPut, "/orgs/"+org+"/"+delegation.CollectionTag+"/"+key, org, delegation.Tag{Name: strings.Repeat("x", size)})
	}
	for range maxKeyVersions {
		status, body := put("small", 1)
		require.Less(t, status, 300, body)
	}
	status, body := put("small", 1)
	assert.Equal(t, http.StatusBadRequest, status, body)
	const large = maxRecordBytes - 1<<10
	n := 0
	for status = 200; status < 300; n++ {
		status, body = put("large", large)
		require.Less(t, n, maxKeyVersions)
	}
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.InDelta(t, maxKeyBytes/large, n, 2)
	for _, key := range []string{"small", "large"} {
		status, body = h.do(http.MethodDelete, "/orgs/"+org+"/"+delegation.CollectionTag+"/"+key, org, nil)
		assert.Less(t, status, 300, body)
	}
	status, _ = put("another", 1)
	assert.Less(t, status, 300)
}

// Requests that together need more memory than there is wait their turn, and those
// that need little don't.
func TestServer_Busy(t *testing.T) {
	st, memory := store.NewMemoryStore(), &store.Memory{All: 2 * store.MaxPageBytes, Large: store.MaxPageBytes}
	h := newHost(t, st, func(o *Options) { o.memories = &memories{memory, memory, memory} })
	org := newOrgDID()
	h.stored(org, org+"-m", 3, store.MaxPageBytes/4)
	list := "/orgs/" + org + "/" + delegation.CollectionRole
	other := requestBudget
	other.Memory = memory
	_, err := st.List(store.WithBudget(t.Context(), &other), org, delegation.CollectionRole, "", 0)
	require.NoError(t, err)
	status, body := h.do(http.MethodGet, list, org, nil)
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Equal(t, "busy", body["code"])
	for range 100 { // what a busy one took is given back too
		status, _ = h.do(http.MethodGet, list, org, nil)
		require.Equal(t, http.StatusServiceUnavailable, status)
	}
	status, _ = h.do(http.MethodGet, "/orgs/"+org+"/"+delegation.CollectionTag, org, nil)
	assert.Equal(t, http.StatusOK, status, "a small one")
	require.NoError(t, other.Close())
	status, _ = h.do(http.MethodGet, list, org, nil)
	assert.Equal(t, http.StatusOK, status)
}

// The routes that list what a party holds have a limit in bytes only.
func TestLists_ReadManyRoles(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			h.fleet(org)
			h.grantRole(org, roleRecord(org, org+"-m", delegation.Covers{Inherit: true}, "telemetry:read"))
			for _, path := range []string{"/me/roles", "/me/delegations", "/me/delegations?vehicle=" + carOf(org)} {
				status, body := h.do(http.MethodGet, path, org+"-m", nil)
				assert.Equal(t, http.StatusOK, status, "%s: %v", path, body)
			}
		})
	}
}

// Several grants, or roots, give the caller a part of what they ask. The answer is the
// one that gives all, or the most, wherever it is found and whatever the order.
func TestAuthorize_TheOneThatGivesMost(t *testing.T) {
	const read, location, unlock, write = "telemetry:read", "location:precise", "command:unlock", "telemetry:write"
	three := []string{read, location, unlock}
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "first", "seller", "owner")
			f.s.resolver.most = 0
			gives := func(who string, anyGrant bool, asked ...string) (string, []string) {
				t.Helper()
				budget := requestBudget
				cov, _, err := f.s.answer(store.WithBudget(t.Context(), &budget), AuthorizeRequest{AnyGrant: anyGrant, Caller: f.prefix + who, Vehicle: f.car, Abilities: asked}, f.at)
				require.NoError(t, err)
				_, _, key, err := delegation.ParseURI(cov.Chain[0])
				require.NoError(t, err)
				return key, cov.Lacks(asked)
			}
			// Each order of a narrow and a wide one, and where equals come first.
			for who, keys := range map[string][]string{"narrow-first": {"narrow", "wide"}, "wide-first": {"wide", "narrow"}} {
				for _, k := range keys {
					abilities := []string{read}
					if k == "wide" {
						abilities = append(abilities, location)
					}
					f.grant("owner", who, who+"-"+k, delegation.Record{Abilities: abilities})
				}
				key, lacks := gives(who, true, read, location)
				assert.Equal(t, who+"-wide", key)
				assert.Empty(t, lacks)
				key, lacks = gives(who, true, three...)
				assert.Equal(t, who+"-wide", key, "nobody gives all")
				assert.Equal(t, []string{unlock}, lacks)
				key, _ = gives(who, true, read)
				assert.Equal(t, who+"-"+keys[0], key, "the first will do")
				key, _ = gives(who, true, location, location, "events:read")
				assert.Equal(t, who+"-wide", key)
			}
			// An org's grant after the caller's own, and a former controller's after both.
			f.grant("owner", "app", "own", delegation.Record{Abilities: []string{unlock}})
			f.grant("owner", "org", "org", delegation.Record{Abilities: []string{read, unlock, write}})
			role := roleRecord(f.prefix+"org", f.prefix+"app", delegation.Covers{Inherit: true}, append(three, write)...)
			f.put("org", delegation.CollectionRole, "app", policy(t, &role))
			f.grant("seller", "app", "old", delegation.Record{Abilities: three})
			key, lacks := gives("app", true, three...)
			assert.Equal(t, "org", key, "as much as the former controller's, and before it")
			assert.Equal(t, []string{location}, lacks)
			key, lacks = gives("app", true, read, location)
			assert.Equal(t, "org", key, "what the seller gave more is of their own time only")
			assert.Equal(t, []string{location}, lacks)
			key, _ = gives("app", true, unlock, write)
			assert.Equal(t, "org", key)
			// The seller had the car, and has a role with who has it now.
			staff := roleRecord(f.prefix+"owner", f.prefix+"seller", delegation.Covers{Inherit: true}, three...)
			f.put("owner", delegation.CollectionRole, "seller", policy(t, &staff))
			for _, anyGrant := range []bool{true, false} {
				budget := requestBudget
				cov, _, err := f.s.answer(store.WithBudget(t.Context(), &budget), AuthorizeRequest{AnyGrant: anyGrant, Caller: f.prefix + "seller", Vehicle: f.car, Abilities: three}, f.at)
				require.NoError(t, err)
				assert.Equal(t, delegation.ControlURI(f.prefix+"owner", f.car), cov.Chain[0])
				assert.Empty(t, cov.Lacks(three))
			}
			// What was found stays the answer when there is more than can be looked at.
			f.heavy("owner", "app")
			key, lacks = gives("app", true, three...)
			assert.Equal(t, "org", key)
			assert.Equal(t, []string{location}, lacks)
		})
	}
}

// Going on past a grant that gives a part reads no more than finding that there is none.
// One that gives all that is asked ends the search, as does one that nothing after it can
// give more than.
func TestAuthorize_GoingOnHasAnEnd(t *testing.T) {
	const read, location, unlock = "telemetry:read", "location:precise", "command:unlock"
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "seller", "owner")
			f.s.resolver.most = 0
			f.grant("owner", "one", "z", delegation.Record{Abilities: []string{read, unlock}})
			for i := range 30 {
				for _, who := range []string{"one", "none", "other"} {
					abilities := []string{read}
					if who == "none" {
						abilities = []string{"events:read"}
					} else if who == "other" && i%2 == 0 {
						abilities = []string{location, "events:read"}
					}
					f.grant("owner", who, fmt.Sprint(who, i), delegation.Record{Abilities: abilities})
				}
				f.grant("seller", "one", fmt.Sprint("s", i), delegation.Record{Abilities: []string{read}})
			}
			counted := &readCounter{Store: st}
			f.s.repo.Store, f.s.resolver.Store = counted, counted
			reads := func(who, want string, abilities ...string) int {
				t.Helper()
				counted.histories, counted.searches, counted.records = 0, 0, 0
				require.Equal(t, want, f.says(AuthorizeRequest{AnyGrant: true, Caller: who, Abilities: abilities}))
				return counted.histories + counted.searches + counted.records
			}
			first, none := reads("one", "yes", read), reads("none", CodeNotCovered, read, location)
			assert.Less(t, first, none/5)
			live := first + 1 // who may hold the vehicle is another search
			assert.Equal(t, live, reads("one", "yes", read, unlock))
			assert.LessOrEqual(t, reads("one", "yes", read, location), first+4, "the others have no more in them: only the seller is asked")
			assert.Equal(t, live, reads("one", "yes", read, unlock, "command:lock"), "the seller can't give more")
			assert.LessOrEqual(t, reads("other", "yes", read, location), none)
		})
	}
}
