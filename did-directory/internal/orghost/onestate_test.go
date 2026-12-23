package orghost

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tapped is a store that tells of every call an evaluation makes.
type tapped struct {
	store.Store
	tap func()
}

func (s *tapped) Current(ctx context.Context, org, collection, rkey string) (*store.Stored, error) {
	s.tap()
	return s.Store.Current(ctx, org, collection, rkey)
}

func (s *tapped) KeyCommits(ctx context.Context, org, collection, rkey string) ([]repo.Committed, error) {
	s.tap()
	return s.Store.KeyCommits(ctx, org, collection, rkey)
}

func (s *tapped) GetParty(ctx context.Context, did string) (*store.Party, error) {
	s.tap()
	return s.Store.GetParty(ctx, did)
}

func (s *tapped) Controllers(ctx context.Context, vehicle string, commitments []string) (map[string]string, error) {
	s.tap()
	return s.Store.Controllers(ctx, vehicle, commitments)
}

func (s *tapped) GrantsUnder(ctx context.Context, q store.GrantQuery) ([]store.Stored, error) {
	s.tap()
	return s.Store.GrantsUnder(ctx, q)
}

func (s *tapped) Roles(ctx context.Context, org, member string) ([]store.Stored, error) {
	s.tap()
	return s.Store.Roles(ctx, org, member)
}

// now is the directory, whose answer changes when it is told to.
type now struct {
	state *control.State
	asked int
}

func (n *now) Control(context.Context, string) (*control.State, error) {
	n.asked++
	return n.state, nil
}

// A car is sold or moved while a request about it is under way, or an older
// answer of the directory arrives, at any point of the request. The answer is one
// that was true before or after, and the directory is asked once. In particular
// nobody gets past a renter's exclusive hold that way, as they would with their
// own grant checked under one state and the holds looked up under another.
func TestOneRequestOneState(t *testing.T) {
	const unlock = "command:unlock"
	mem := store.NewMemoryStore()
	h := newHost(t, mem)
	seller := newOrgDID()
	car, buyer := carOf(seller), seller+"-buyer"
	h.fleet(seller)
	h.sellTo(car, buyer)
	h.clock = day(13)
	crew, driver := buyer+"-crew", buyer+"-driver"
	h.grantTo(buyer, buyer+"-other", "unrelated", delegation.Record{Covers: delegation.Covers{Vehicle: car}, Abilities: []string{"telemetry:read"}})
	give := func(to, key string, exclusive ...string) string {
		rec := delegation.Record{Type: delegation.TypeDelegation, From: buyer, To: to, Covers: delegation.Covers{Vehicle: car},
			Abilities: []string{unlock, "telemetry:read"}, Exclusive: exclusive, Redelegate: noRedelegation, CreatedAt: day(13)}
		data, err := h.repo.Prepare(buyer, delegation.CollectionDelegation, key, policy(t, &rec), "")
		require.NoError(t, err)
		_, err = h.repo.Put(t.Context(), buyer, delegation.CollectionDelegation, key, data, "", nil, nil)
		require.NoError(t, err)
		return "at://" + buyer + "/" + delegation.CollectionDelegation + "/" + key
	}
	toCrew := give(crew, "crew")
	hold := give(driver, "hold", unlock)

	sold := h.directory.states[car]
	before := &control.State{DID: car, Eras: []control.Era{{Number: 0, Commitment: sold.Eras[0].Commitment}}}
	moved := &control.State{DID: car, Eras: slices.Clone(sold.Eras)}
	moved.Eras[1].Commitment = "sha256:somebody-elses"
	states := map[string]*control.State{"before the sale": before, "sold": sold, "moved": moved}

	src := &now{}
	tap := func() {}
	host := newHostWith(t, &tapped{mem, func() { tap() }}, nil, func(o *Options) { o.Control, o.ControlCacheTTL = src, time.Nanosecond })
	host.repo.Signer = noKeys{}
	tick := day(14) // never the same twice, so that nothing is cached
	host.repo.Now = func() time.Time { tick = tick.Add(time.Microsecond); return tick }
	said := func(status int, body map[string]any) string {
		delete(body, "at")
		answer, err := json.Marshal(body)
		require.NoError(t, err)
		return fmt.Sprint(status, " ", string(answer))
	}
	questions := map[string]func() string{}
	authorize := func(name string, req AuthorizeRequest) {
		req.Vehicle, req.Abilities = car, []string{unlock}
		questions[name] = func() string {
			return said(host.do(http.MethodPost, "/authorize", dauthDID, req))
		}
	}
	authorize("the crew, by its grant", AuthorizeRequest{URI: toCrew, Caller: crew})
	authorize("the crew, by any", AuthorizeRequest{AnyGrant: true, Caller: crew})
	authorize("the driver", AuthorizeRequest{URI: hold, Caller: driver})
	authorize("the buyer", AuthorizeRequest{Caller: buyer})
	authorize("the seller", AuthorizeRequest{AnyGrant: true, Caller: seller})
	get := func(name, path, as string) {
		questions[name] = func() string {
			return said(host.do(http.MethodGet, path, as, nil))
		}
	}
	get("the crew's proof", "/orgs/"+buyer+"/delegations/crew/proof?vehicle="+car, crew)
	get("the crew's grants", "/me/delegations?vehicle="+car, crew)
	get("who has access", "/orgs/"+buyer+"/vehicles/"+car+"/access", buyer)

	for name, ask := range questions {
		alone := map[string]string{}
		for s, state := range states {
			src.state = state
			alone[s] = ask()
		}
		if name == "the crew, by its grant" {
			require.Contains(t, alone["sold"], CodeExclusiveHold)
		}
		for from, a := range states {
			for to, b := range states {
				if from == to {
					continue
				}
				for point, more := 0, true; more; point++ {
					calls := 0
					src.state, src.asked, more = a, 0, false
					tap = func() {
						if calls == point {
							src.state, more = b, true
						}
						calls++
					}
					got := ask()
					tap = func() {}
					assert.Contains(t, []string{alone[from], alone[to]}, got, "%s: %s, then %s at call %d", name, from, to, point)
					assert.Equal(t, 1, src.asked, name)
				}
			}
		}
	}
}

// Of two answers of the directory the one that was asked for last stays, in
// whichever order they arrive.
func TestControlCache_LateAnswer(t *testing.T) {
	for _, later := range []time.Duration{0, time.Second} {
		older, newer := &control.State{DID: "car"}, &control.State{DID: "car", Eras: []control.Era{{Number: 0}}}
		at := day(1)
		r := &Resolver{Now: func() time.Time { return at }}
		r.Control = controlFunc(func() *control.State { // the slow one
			r.Control = controlFunc(func() *control.State { return newer })
			at = at.Add(later)
			got, err := r.ControlState(t.Context(), "car")
			require.NoError(t, err)
			require.Same(t, newer, got)
			return older
		})
		got, err := r.ControlState(t.Context(), "car")
		require.NoError(t, err)
		assert.Same(t, newer, got, "for the slow request too")
		got, err = r.ControlState(t.Context(), "car")
		require.NoError(t, err)
		assert.Same(t, newer, got)
	}
}

type controlFunc func() *control.State

func (f controlFunc) Control(context.Context, string) (*control.State, error) { return f(), nil }
