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
		sts, _, err := st.Assigned(t.Context(), delegation.CollectionDelegation, to, store.Place{})
		require.NoError(t, err)
		e.grants = append(e.grants, sts...)
	}
	return e
}

// Exclusives is every claim, whatever car it is over.
func (e *everything) Exclusives(context.Context, string, time.Time) ([]delegation.ExclusiveHold, error) {
	return e.claims, nil
}

// authorize answers as Server.authorize does: the first root or grant that covers all
// that is asked, or else the first of those that cover the most.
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
	best, err := ev.AuthorizeController(ctx, req.Caller, acting, req.Vehicle, req.Abilities, at)
	if !req.AnyGrant || err == nil && len(best.Lacks(req.Abilities)) == 0 {
		return best, err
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
			if err == nil && len(cov.Lacks(req.Abilities)) < len(best.Lacks(req.Abilities)) {
				best = cov
			}
			note(err)
		}
	}
	if best != nil {
		return best, nil
	}
	return nil, cmp.Or(found[ErrResolve], found[delegation.ErrExclusiveHold], found[delegation.ErrDeleted], delegation.ErrNotCovered)
}

// by is what the root or the grant at uri alone gives.
func (e *everything) by(ctx context.Context, uri string, req AuthorizeRequest, at time.Time) (*delegation.Coverage, error) {
	ev := &delegation.Evaluator{Resolver: e}
	if org, collection, _, err := delegation.ParseURI(uri); err == nil && collection == delegation.CollectionVehicleControl {
		return ev.AuthorizeController(ctx, req.Caller, []string{org}, req.Vehicle, req.Abilities, at)
	}
	return ev.Authorize(ctx, uri, req.Caller, req.ClientID, req.Vehicle, req.Abilities, at)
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
	if errors.Is(err, delegation.ErrDeleted) {
		err = delegation.ErrDeleted // whose delete it was is for the log only
	}
	return fmt.Sprintf("403 %s %s", codeOf(err), err)
}

// The answers are those of a host that lets the evaluator judge every record there
// is: granted or refused, for the same reason, with the same coverage and chain. On
// random hosts, for everybody on them, as controller, by one grant, by any, and for
// a proof. Where several roots or grants cover as much, the host may answer with
// another of them: with one of the controller now before one of a former controller.
//
// And with a limit that what is on the host is far beyond, or little that may be
// read, an answer is what one of them gives, which may be less, or an error. The reason
// of a refusal may be missing then.
//
// ORG_HOST_TEST_WORLDS=200 asks about that many hosts, new ones each time.
func TestAuthorize_AsWithEverybodysRecords(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			now, kinds, limited, another := uint64(time.Now().UnixNano()), map[string]int{}, map[string]int{}, 0
			partly := 0
			seed, worlds, budget := uint64(13), 1, requestBudget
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
				// other is whether got is what another root or grant gives.
				same := func(question, want string, history bool, ask func() string, other func(got string) bool) {
					t.Helper()
					s.resolver.most = 0
					got := ask()
					k := strings.Fields(want)[:2]
					if k[1] == "chain" {
						k = strings.Fields(want)[:4]
					}
					kinds[strings.Join(k, " ")]++
					if got != want && other(got) {
						another++
					} else {
						require.Equal(t, want, got, "seed %d on %s: %s", seed+i, at.Format(time.DateOnly), question)
					}
					for nth, most := range map[string][]int{"memory": {1, 2, 3, 4, 6, 9, 14, maxGrants, maxGrants, maxGrants, maxGrants}, "postgres": {2, 5, maxGrants}}[name] {
						s.resolver.most = most
						if most == maxGrants { // little may be read instead
							budget = store.Budget{Bytes: 4000 * nth, Histories: nth}
						}
						got := ask()
						budget = requestBudget
						switch {
						case got == want:
							limited["whole"]++
						case strings.HasPrefix(got, "failed ") && strings.Contains(got, store.ErrTooMany.Error()):
							limited["too many"]++
						case other(got):
							limited["another grant"]++
						case got == strings.Replace(want, `"recoveryUsed":true,`, "", 1):
							// It overrode a hold of an ability that nobody asked for,
							// which isn't looked at then.
							limited["recovery not said"]++
						case history && strings.HasPrefix(want, "403 "+CodeExclusiveHold) && (strings.HasPrefix(got, "403 "+CodeNotCovered) || strings.HasPrefix(got, "403 "+CodeDeleted)):
							limited["hold not said"]++
						default:
							require.Equal(t, want, got, "seed %d on %s, at most %d: %s", seed+i, at.Format(time.DateOnly), most, question)
						}
					}
				}
				var reference func() *everything
				ctx := func() context.Context { b := budget; return store.WithBudget(t.Context(), &b) }
				ask := func(req AuthorizeRequest) {
					t.Helper()
					most, err := reference().authorize(t.Context(), req, at)
					want := said(most, err)
					var cov *delegation.Coverage
					if most != nil && len(most.Lacks(req.Abilities)) > 0 {
						partly++
					}
					same(fmt.Sprintf("%+v", req), want, len(liveOf(req.Abilities)) == 0, func() string {
						var err error
						cov, _, err = s.answer(ctx(), req, at)
						return said(cov, err)
					}, func(got string) bool {
						if req.URI != "" || cov == nil || most == nil {
							return false
						}
						if s.resolver.most == 0 && len(cov.Lacks(req.Abilities)) != len(most.Lacks(req.Abilities)) {
							return false // nothing was left out, so there is no reason for less
						}
						alone := said(reference().by(t.Context(), cov.Chain[0], req, at))
						return got == alone || s.resolver.most > 0 && got == strings.Replace(alone, `"recoveryUsed":true,`, "", 1)
					})
				}
				for _, d := range map[string][]int{"memory": {9, 16, 23}, "postgres": {16}}[name] {
					at = worldtest.Day(d).Add(12 * time.Hour)
					claims, err := holdsOf(all.grants, at)
					require.NoError(t, err)
					reference = func() *everything { return &everything{s.resolver.witness(), all.grants, claims, all.roles} }
					for _, car := range w.Cars {
						for _, abilities := range [][]string{{"telemetry:read"}, {"command:unlock"}, {"command:lock", "telemetry:write"}, {"telemetry:read", "location:precise"}, {"location:precise", "command:unlock", "telemetry:read"}} {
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
							same("proof of "+g.URI, want, false, func() string {
								return said((&delegation.Evaluator{Resolver: s.recorder(at)}).Coverage(ctx(), g.URI, car, at))
							}, func(string) bool { return false })
						}
					}
				}
			}
			t.Logf("answers: %v, %d of them not all that was asked, %d by another that covers as much, and with a limit: %v", kinds, partly, another, limited)
			assert.Positive(t, partly)
			assert.Positive(t, limited["whole"])
			assert.Positive(t, limited["too many"])
			assert.Positive(t, kinds["200 chain of 1"])
			assert.Positive(t, kinds["200 chain of 3"])
			assert.Positive(t, kinds["403 "+CodeExclusiveHold])
		})
	}
}
