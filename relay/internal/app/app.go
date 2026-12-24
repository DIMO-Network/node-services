// Package app puts the relay together.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/DIMO-Network/model-garage/pkg/defaultmodule"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/twmb/franz-go/pkg/kgo"
	"golang.org/x/time/rate"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"github.com/DIMO-Network/node-services/did-directory/pkg/relaycert"
	"github.com/DIMO-Network/node-services/did-directory/pkg/signin"

	"github.com/DIMO-Network/node-services/relay/internal/api"
	"github.com/DIMO-Network/node-services/relay/internal/checks"
	"github.com/DIMO-Network/node-services/relay/internal/clean"
	"github.com/DIMO-Network/node-services/relay/internal/deliver"
	"github.com/DIMO-Network/node-services/relay/internal/links"
	"github.com/DIMO-Network/node-services/relay/internal/metrics"
	"github.com/DIMO-Network/node-services/relay/internal/nodes"
)

// App is the relay, ready to run.
type App struct {
	API http.Handler
	Ops http.Handler

	manager   *nodes.Manager
	set       *links.Set
	store     *links.Store
	directory *links.Directory
	identity  *checks.Identity
	recorder  *links.Recorder
	log       *slog.Logger
	every     intervals
	conn      func(nodes.Info, relaycert.Identity) *nodes.Conn
	groups    deliver.Groups
}

// intervals are how often the leader does each of its jobs.
type intervals struct{ feed, sweep, owners, tidy, lead, retry time.Duration }

var production = intervals{feed: 5 * time.Second, sweep: time.Hour, owners: 10 * time.Minute, tidy: 10 * time.Minute, lead: 10 * time.Second, retry: time.Minute}

const (
	noGrantLimit = 24 * time.Hour      // refusals for this long stop a link
	goneAfter    = 24 * time.Hour      // off node-control's list for this long, a node is gone
	keepStopped  = 30 * 24 * time.Hour // a stopped link is deleted after this
)

// An Option changes what New builds. Production uses none.
type Option func(*App)

// WithConn makes the way to a node, in place of nodes.NewConn, which reaches
// public addresses only: a test's nodes are on this machine.
func WithConn(f func(nodes.Info, relaycert.Identity) *nodes.Conn) Option {
	return func(a *App) { a.conn = f }
}

// New connects to the database and puts the relay together. ctx is the relay's life.
func New(ctx context.Context, s Settings, log *slog.Logger, opts ...Option) (*App, error) {
	key, err := s.Check()
	if err != nil {
		return nil, err
	}
	dkey, err := dpop.NewKey(key)
	if err != nil {
		return nil, err
	}
	defs, _, err := defaultmodule.LoadSignalAndEventNameMap()
	if err != nil {
		return nil, fmt.Errorf("signal definitions: %w", err)
	}
	dauthKeys, err := jwks(ctx, s.DauthJWKSURL, log)
	if err != nil {
		return nil, err
	}
	sessionKeys, err := jwks(ctx, s.SessionJWKSURL, log)
	if err != nil {
		return nil, err
	}
	store, err := links.Open(ctx, s.DatabaseURL, links.Limits{PerNode: s.MaxPerNode, Total: s.MaxTotal})
	if err != nil {
		return nil, err
	}
	// hc is for DIMO's own services, at addresses the settings name. Nodes are
	// reached only through nodes.Conn, whose client refuses private addresses.
	hc := &http.Client{Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	orgHostToken := &signin.Client{Request: signin.Request{Dauth: s.DauthURL, DID: s.RelayDID, Key: key, Audience: []string{s.OrgHostURL}, Scope: "read", HTTP: hc}}

	kafka := []kgo.Opt{kgo.SeedBrokers(s.KafkaBrokers...), kgo.ClientID("node-relay")}
	list := &nodes.List{URL: s.NodeControlURL + "/internal/relay/nodes", HTTP: hc, Now: time.Now, Kept: store}
	set := &links.Set{Store: store, Nodes: list}
	recorder := &links.Recorder{Store: store, NoGrantLimit: noGrantLimit}
	collector := &metrics.Collector{Ages: ages{set, list, time.Now()}}
	a := &App{
		set: set, store: store, recorder: recorder, log: log, every: production, groups: deliver.Groups{Kafka: kafka},
		conn:      func(n nodes.Info, id relaycert.Identity) *nodes.Conn { return nodes.NewConn(n.Hostname, id, log) },
		directory: &links.Directory{URL: s.DirectoryURL, HTTP: hc, Store: store, Log: log},
		identity:  &checks.Identity{URL: s.IdentityURL, HTTP: hc},
		manager: &nodes.Manager{
			Nodes: list, Routes: set, Metrics: collector, Log: log,
			Kafka:  kafka,
			Topics: slices.Compact([]string{s.SignalsTopic, s.EventsTopic}),
			Worker: func(node string) *deliver.Worker {
				return &deliver.Worker{
					NodeID: node, RelayDID: s.RelayDID, ChainID: s.ChainID, Contract: s.VehicleAddress, Defs: defs, Routes: set,
					Signer:    provenance.Signer{Key: key, KID: s.RelayDID + "#signing"},
					Delivered: func(did string) { recorder.Delivered(node, did) },
					Refused:   func(did string) { recorder.Refused(node, did) },
					Backoff:   deliver.Backoff, Limits: deliver.DefaultLimits, GrantHold: 5 * time.Minute, GiveUp: 72 * time.Hour,
					Now: time.Now, Log: log,
				}
			},
		},
	}
	for _, o := range opts {
		o(a)
	}
	a.manager.Conn = func(n nodes.Info) *nodes.Conn { return a.conn(n, relaycert.Identity{DID: s.RelayDID, Key: key}) }
	grants := &checks.Grants{OrgHost: s.OrgHostURL, HTTP: hc, Token: orgHostToken.Token, Key: dkey}
	a.API = (&api.Server{
		Auth: &api.Auth{
			BaseURL: s.BaseURL, Issuer: s.DauthIssuer, Keys: dauthKeys,
			SessionIssuer: s.SessionIssuer, SessionKeys: sessionKeys, SessionClient: s.SessionClient, UseProof: store.UseProof,
		},
		RelayDID: s.RelayDID, Nodes: list, Store: store, Reload: set.Reload, Given: grants.Given,
		Owner:   func(ctx context.Context, token uint64) (string, error) { return a.identity.OwnerNow(ctx, store, token) },
		Address: a.directory.Address, Origins: s.Origins, Log: log,
	}).Handler()
	a.Ops = a.ops(collector)
	return a, nil
}

// jwks reads a key set now, without failing when it can't, and again every hour
// and when a token names a key it doesn't hold. The latter happens at most every 30
// seconds for all tokens together; keyfunc's own five minutes would refuse everyone for
// as long, when the set couldn't be read or an unknown key was asked for just before the
// service changed its key.
func jwks(ctx context.Context, url string, log *slog.Logger) (jwt.Keyfunc, error) {
	k, err := keyfunc.NewDefaultOverrideCtx(ctx, []string{url}, keyfunc.Override{
		HTTPTimeout:       10 * time.Second,
		RefreshUnknownKID: rate.NewLimiter(rate.Every(30*time.Second), 1),
		RefreshErrorHandlerFunc: func(u string) func(context.Context, error) {
			return func(_ context.Context, err error) {
				log.Warn("refreshing sign-in keys", "url", u, "err", clean.Error(err))
			}
		},
	})
	if err != nil {
		return nil, fmt.Errorf("keys at %s: %w", url, err)
	}
	return k.Keyfunc, nil
}

type ages struct {
	*links.Set
	list  *nodes.List
	since time.Time
}

// NodeListAge counts from this pod's start while node-control never answered it.
func (a ages) NodeListAge() (time.Duration, bool) {
	if age, ok := a.list.Age(); ok {
		return age, true
	}
	return time.Since(a.since), true
}

func (a *App) ops(c *metrics.Collector) http.Handler {
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(prometheus.Gatherers{prometheus.DefaultGatherer, reg}, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /live", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	// Ready says nothing about nodes: one that is down is not this pod's trouble.
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		switch err := a.store.Ping(ctx); {
		case err != nil:
			http.Error(w, "the database does not answer", http.StatusServiceUnavailable)
		case !a.set.Loaded():
			http.Error(w, "the links were not read yet", http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	})
	return mux
}

// Run relays until ctx is done.
func (a *App) Run(ctx context.Context) {
	defer a.store.Close()
	var wg sync.WaitGroup
	wg.Go(func() { a.set.Run(ctx, func(err error) { a.failed("reading the links", err) }) })
	wg.Go(func() { a.manager.Run(ctx) })
	wg.Go(func() { a.lead(ctx) })
	wg.Go(func() {
		for {
			done := ctx.Err() != nil
			// The last flush is after ctx: what was delivered until then counts.
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if err := a.recorder.Flush(fctx); err != nil {
				a.failed("writing what was delivered", err)
			}
			cancel()
			if done {
				return
			}
			sleep(ctx, 5*time.Second)
		}
	})
	wg.Wait()
}

func (a *App) failed(what string, err error) { a.log.Error(what, "err", clean.Error(err)) }

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// lead does the checks that one pod does for all, whenever this one is it.
func (a *App) lead(ctx context.Context) {
	for ctx.Err() == nil {
		led, err := a.store.Lead(ctx, func(ctx context.Context) {
			a.log.Info("this pod does the checks now")
			var wg sync.WaitGroup
			job := func(what string, every, retry time.Duration, f func(context.Context) error) {
				wg.Go(func() {
					for ctx.Err() == nil {
						wait := every
						if err := f(ctx); err != nil && ctx.Err() == nil {
							a.failed(what, err)
							wait = min(every, retry)
						}
						sleep(ctx, wait)
					}
				})
			}
			gone := &goneNodes{list: a.manager.Nodes, now: time.Now, groups: a.groups, log: a.log}
			// Each on its own, so one that hangs can't hold up another.
			job("following the directory", a.every.feed, a.every.retry, a.directory.Follow)
			job("reading every document", a.every.sweep, a.every.retry, a.directory.Sweep)
			job("checking the owners", a.every.owners, a.every.retry, func(ctx context.Context) error { return checks.OwnerPass(ctx, a.store, a.identity) })
			job("tidying up", a.every.tidy, a.every.retry, func(ctx context.Context) error {
				return errors.Join(gone.stop(ctx, a.store), a.store.Purge(ctx, keepStopped), a.store.ForgetProofs(ctx))
			})
			wg.Wait()
		})
		if err != nil && ctx.Err() == nil {
			a.failed("doing the checks", err)
		}
		if !led || err != nil {
			sleep(ctx, a.every.lead)
		}
	}
}

// goneNodes finds nodes that node-control has not listed for goneAfter. A node
// can be off the list for a while and come back, and a stopped link stays
// stopped until its controller connects again, so a day is waited. Nothing is
// sent meanwhile, and a new leader waits the day again. Then the node's consumer
// group goes too: nobody reads it, and it would only fall behind.
type goneNodes struct {
	list   *nodes.List
	now    func() time.Time
	groups interface {
		Nodes(ctx context.Context) ([]string, error)
		Delete(ctx context.Context, node string) error
	}
	log *slog.Logger

	since map[string]time.Time
}

func (g *goneNodes) stop(ctx context.Context, s *links.Store) error {
	// A list that isn't fresh says nothing about who is missing.
	if age, ok := g.list.Age(); !ok || age > 5*time.Minute {
		g.since = nil
		return nil
	}
	linked, err := s.Checked(ctx)
	if err != nil {
		return err
	}
	// Nor does one that is empty while vehicles are connected, as after a bad
	// restore: stopping every link has every controller connect again.
	if len(linked) > 0 && len(g.list.All()) == 0 {
		g.since = nil
		return errors.New("node-control lists no node, though vehicles are connected; no link is stopped")
	}
	// Without the groups the links are looked at all the same.
	known, failed := g.groups.Nodes(ctx)
	group := map[string]bool{}
	for _, id := range known {
		group[id] = true
	}
	for _, l := range linked {
		known = append(known, l.NodeID)
	}
	missing := map[string]time.Time{}
	for _, id := range known {
		if g.list.Named(id) {
			continue
		}
		at, ok := g.since[id]
		if !ok {
			at = g.now()
		}
		missing[id] = at
	}
	g.since = missing
	for id, at := range missing {
		if g.now().Sub(at) < goneAfter {
			continue
		}
		if err := s.StopNode(ctx, id); err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		if group[id] {
			if err := g.groups.Delete(ctx, id); err != nil {
				failed = errors.Join(failed, err)
				continue
			}
			g.log.Info("the node is gone; its links are stopped and its consumer group deleted", "node", id)
		}
	}
	return failed
}
