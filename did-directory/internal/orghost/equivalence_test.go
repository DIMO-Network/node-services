package orghost

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/worldtest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noKeys signs nothing, and names a key for every org.
type noKeys struct{ repo.Signer }

func (noKeys) PublicKey(_ context.Context, org string) (string, error) { return "key of " + org, nil }

// everything answers with every record there is. Whether one counts it leaves to
// the evaluator, one by one. That is the definition of a right answer, and what
// the lookup by chain has to come to without reading them.
type everything struct {
	*controlWitness
	grants []store.Stored // on the host
	claims []delegation.ExclusiveHold
	roles  []string // the orgs, all of which may have given somebody one
}

func newEverything(t *testing.T, w *worldtest.World, st store.Store) *everything {
	t.Helper()
	e := &everything{roles: w.All}
	for _, to := range w.All {
		sts, err := st.Assigned(t.Context(), delegation.CollectionDelegation, to)
		require.NoError(t, err)
		e.grants = append(e.grants, sts...)
	}
	return e
}

// Exclusives is every claim, whatever car it is over.
func (e *everything) Exclusives(context.Context, string, time.Time) ([]delegation.ExclusiveHold, error) {
	return e.claims, nil
}

// authorize answers as Server.authorize does.
func (e *everything) authorize(ctx context.Context, req AuthorizeRequest, at time.Time) (*delegation.Coverage, error) {
	ev := &delegation.Evaluator{Resolver: e}
	if req.URI != "" {
		return ev.Authorize(ctx, req.URI, req.Caller, req.ClientID, req.Vehicle, req.Abilities, at)
	}
	acting, err := e.Store.ActingFor(ctx, req.Caller, e.roles)
	if err != nil {
		return nil, err
	}
	slices.Sort(acting)
	cov, err := ev.AuthorizeController(ctx, req.Caller, acting, req.Vehicle, req.Abilities, at)
	if !req.AnyGrant || err == nil {
		return cov, err
	}
	found := map[error]error{}
	note := func(err error) {
		for _, kind := range []error{ErrResolve, delegation.ErrExclusiveHold, delegation.ErrDeleted} {
			if errors.Is(err, kind) && found[kind] == nil {
				found[kind] = err
			}
		}
	}
	note(err)
	for _, to := range append([]string{req.Caller}, acting...) {
		var its []store.Stored
		for _, g := range e.grants {
			if assignee(g) == to {
				its = append(its, g)
			}
		}
		slices.SortFunc(its, func(a, b store.Stored) int {
			x, _, _, _ := delegation.ParseURI(a.URI)
			y, _, _, _ := delegation.ParseURI(b.URI)
			return cmp.Or(strings.Compare(x, y), cmp.Compare(a.Seq, b.Seq))
		})
		for _, g := range its {
			cov, err := ev.Authorize(ctx, g.URI, req.Caller, req.ClientID, req.Vehicle, req.Abilities, at)
			if err == nil {
				return cov, nil
			}
			note(err)
		}
	}
	return nil, cmp.Or(found[ErrResolve], found[delegation.ErrExclusiveHold], found[delegation.ErrDeleted], delegation.ErrNotCovered)
}

// said is all of an answer, as text.
func said(cov *delegation.Coverage, err error) string {
	if err == nil {
		b, err := json.Marshal(cov)
		if err != nil {
			return err.Error()
		}
		return fmt.Sprintf("200 chain of %d %s", len(cov.Chain), b)
	}
	if errors.Is(err, ErrResolve) || store.IsNotFound(err) {
		return "failed " + err.Error()
	}
	return fmt.Sprintf("403 %s %s", codeOf(err), err)
}

// The answers are those of a host that lets the evaluator judge every record there
// is: granted or refused, for the same reason, with the same coverage and chain. On
// random hosts, for everybody on them, as controller, by one grant, by any, and for
// a proof.
//
// ORG_HOST_TEST_WORLDS=200 asks about that many hosts, new ones each time.
func TestAuthorize_AsWithEverybodysRecords(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			now, kinds := uint64(time.Now().UnixNano()), map[string]int{}
			seed, worlds := uint64(13), 1
			if n, err := strconv.Atoi(os.Getenv("ORG_HOST_TEST_WORLDS")); err == nil {
				seed, worlds = now, n
			}
			for i := range uint64(worlds) {
				w := worldtest.Build(seed+i, fmt.Sprintf("w%d-%d", now, i))
				require.NoError(t, w.Fill(t.Context(), false, st))
				at := time.Time{}
				repo := &Repository{Store: st, Signer: noKeys{}, Now: func() time.Time { return at }}
				s := &Server{repo: repo, resolver: &Resolver{Store: st, Control: w.States, Now: repo.now}, log: zerolog.Nop()}
				all := newEverything(t, w, st)
				same := func(question, want, got string) {
					t.Helper()
					k := strings.Fields(want)[:2]
					if k[1] == "chain" {
						k = strings.Fields(want)[:4]
					}
					kinds[strings.Join(k, " ")]++
					require.Equal(t, want, got, "seed %d on %s: %s", seed+i, at.Format(time.DateOnly), question)
				}
				var reference func() *everything
				ask := func(req AuthorizeRequest) {
					t.Helper()
					want := said(reference().authorize(t.Context(), req, at))
					ev := s.evaluator()
					var got string
					switch {
					case req.AnyGrant:
						got = said(s.authorizeAny(t.Context(), ev, req, at))
					case req.URI == "":
						got = said(s.authorizeController(t.Context(), ev, req, at))
					default:
						got = said(ev.Authorize(t.Context(), req.URI, req.Caller, req.ClientID, req.Vehicle, req.Abilities, at))
					}
					same(fmt.Sprintf("%+v", req), want, got)
				}
				for _, d := range map[string][]int{"memory": {9, 16, 23}, "postgres": {16}}[name] {
					at = worldtest.Day(d).Add(12 * time.Hour)
					claims, err := holdsOf(all.grants, at)
					require.NoError(t, err)
					reference = func() *everything { return &everything{s.resolver.witness(), all.grants, claims, all.roles} }
					for _, car := range w.Cars {
						for _, abilities := range [][]string{{"telemetry:read"}, {"command:unlock"}, {"command:lock", "telemetry:write"}} {
							for _, who := range w.All {
								ask(AuthorizeRequest{Caller: who, Vehicle: car, Abilities: abilities})
								ask(AuthorizeRequest{AnyGrant: true, Caller: who, Vehicle: car, Abilities: abilities})
							}
							for _, g := range w.Grants {
								ask(AuthorizeRequest{URI: g.URI, Caller: g.Rec.To, ClientID: "app", Vehicle: car, Abilities: abilities})
							}
						}
						for _, g := range w.Grants {
							want := said((&delegation.Evaluator{Resolver: reference()}).Coverage(t.Context(), g.URI, car, at))
							same("proof of "+g.URI, want, said((&delegation.Evaluator{Resolver: s.recorder(at)}).Coverage(t.Context(), g.URI, car, at)))
						}
					}
				}
			}
			t.Logf("answers: %v", kinds)
			assert.Positive(t, kinds["200 chain of 1"])
			assert.Positive(t, kinds["200 chain of 3"])
			assert.Positive(t, kinds["403 "+CodeExclusiveHold])
		})
	}
}
