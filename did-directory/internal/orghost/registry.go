package orghost

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
)

const (
	// MaxIssuerDIDsPerNode bounds the DIDs one node may assert: its dauth, din
	// and vt, and one to spare.
	MaxIssuerDIDsPerNode = 4
	// RegistryReloadInterval is how often each replica reads the registry again,
	// and so how long a deleted issuer may still be trusted by a replica that
	// did not delete it.
	RegistryReloadInterval = 30 * time.Second
	// RegistryStaleAfter is how many reload intervals a snapshot may age before
	// registered issuers are refused: a replica that cannot read the registry
	// cannot know who was removed from it.
	RegistryStaleAfter = 5
	// registryReloadTimeout bounds one reload, so a database that hangs holds up
	// neither the next reload nor a write waiting for its turn.
	registryReloadTimeout = 10 * time.Second
	// maxIssuerURLLength bounds a registration's URLs.
	maxIssuerURLLength = 2048
)

var nodeIDRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validNodeID refuses anything but one lowercase DNS label.
func validNodeID(id string) error {
	if !nodeIDRE.MatchString(id) {
		return fmt.Errorf("%w: nodeId must be one lowercase DNS label: %q", ErrInvalid, id)
	}
	return nil
}

// ValidateRegistration checks a registration before it is stored. Its error
// wraps ErrInvalid and names the first bad field. staticIssuer is this host's
// own IDENTITY_ISSUER, whose host no registration may use, and reserved the
// DIDs no node may assert.
func ValidateRegistration(reg store.IssuerRegistration, staticIssuer string, reserved map[string]bool) error {
	if err := validNodeID(reg.NodeID); err != nil {
		return err
	}
	issuer, err := httpsURL("dauthIssuer", reg.DauthIssuer)
	if err != nil {
		return err
	}
	if static, err := url.Parse(normalHostURL(staticIssuer)); err == nil && issuer.Hostname() == static.Hostname() {
		return fmt.Errorf("%w: dauthIssuer is on the host of this org host's own issuer: %q", ErrInvalid, reg.DauthIssuer)
	}
	jwks, err := httpsURL("jwksURL", reg.JWKSURL)
	if err != nil {
		return err
	}
	if jwks.Host != issuer.Host {
		return fmt.Errorf("%w: jwksURL must be on dauthIssuer's host %q: %q", ErrInvalid, issuer.Host, reg.JWKSURL)
	}
	if n := len(reg.IssuerDIDs); n < 1 || n > MaxIssuerDIDsPerNode {
		return fmt.Errorf("%w: issuerDIDs must name 1 to %d DIDs, not %d", ErrInvalid, MaxIssuerDIDsPerNode, n)
	}
	seen := map[string]bool{}
	for _, d := range reg.IssuerDIDs {
		switch {
		case len(d) > maxDIDLength:
			return fmt.Errorf("%w: issuerDIDs: a DID has %d bytes, at most %d are allowed", ErrInvalid, len(d), maxDIDLength)
		case !isDID(d):
			return fmt.Errorf("%w: issuerDIDs: not a DID: %q", ErrInvalid, d)
		case seen[d]:
			return fmt.Errorf("%w: issuerDIDs names %s twice", ErrInvalid, d)
		case reserved[d]:
			return fmt.Errorf("%w: issuerDIDs: %s is reserved for this org host's operators", ErrInvalid, d)
		}
		seen[d] = true
	}
	return nil
}

// httpsURL parses raw, field's value, as an https URL written in its normal
// form (parseHostURL): iss is compared byte for byte, so a registration
// written any other way would silently match no token.
func httpsURL(field, raw string) (*url.URL, error) {
	if len(raw) > maxIssuerURLLength {
		return nil, fmt.Errorf("%w: %s has %d bytes, at most %d are allowed", ErrInvalid, field, len(raw), maxIssuerURLLength)
	}
	n, err := parseHostURL(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s %w", ErrInvalid, field, err)
	}
	if n != raw {
		return nil, fmt.Errorf("%w: %s must be written in its normal form %q: %q", ErrInvalid, field, n, raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not a URL: %q", ErrInvalid, field, raw)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("%w: %s must be an https URL: %q", ErrInvalid, field, raw)
	}
	return u, nil
}

// IssuerRegistry is this replica's view of the registered issuers: a snapshot
// of the store, read again every interval and after each write made here. A
// request is only ever checked against the snapshot. When reloads keep failing
// the snapshot goes stale and matches nothing, so every registered issuer is
// refused until one succeeds; the static issuer never depends on it.
//
// A nil registry is an empty one to Lookup, NodeHolds and Stale.
type IssuerRegistry struct {
	store          store.IssuerStore
	log            zerolog.Logger
	every          time.Duration
	now            func() time.Time
	reloadFailures prometheus.Counter

	// reloadMu is held across a reload's query and swap: a slow periodic query
	// must not overwrite the snapshot a Put or Delete has loaded since.
	reloadMu sync.Mutex

	mu       sync.RWMutex
	byIssuer map[string]store.IssuerRegistration
	didsOf   map[string][]string // by node id
	loadedAt time.Time
	// onReload is called after each successful reload.
	onReload func()
}

// NewIssuerRegistry builds an empty registry over st that Run reloads every
// interval. It is stale until the first Reload.
func NewIssuerRegistry(st store.IssuerStore, log zerolog.Logger, every time.Duration) *IssuerRegistry {
	return &IssuerRegistry{
		store: st, log: log.With().Str("component", "issuer_registry").Logger(), every: every, now: time.Now,
		reloadFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "orghost_issuer_registry_reload_failures_total",
			Help: "Reloads of the issuer registry that failed.",
		}),
	}
}

// Reload replaces the snapshot with what the store holds. On an error the old
// snapshot stays, and keeps ageing.
func (r *IssuerRegistry) Reload(ctx context.Context) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, registryReloadTimeout)
	defer cancel()
	// The snapshot is as old as the start of its query, not the end.
	at := r.now()
	regs, err := r.store.ListIssuers(ctx)
	if err != nil {
		r.reloadFailures.Inc()
		return fmt.Errorf("reload the issuer registry: %w", err)
	}
	byIssuer, didsOf := make(map[string]store.IssuerRegistration, len(regs)), make(map[string][]string, len(regs))
	for _, reg := range regs {
		byIssuer[reg.DauthIssuer] = reg
		didsOf[reg.NodeID] = reg.IssuerDIDs
	}
	r.mu.Lock()
	r.byIssuer, r.didsOf, r.loadedAt = byIssuer, didsOf, at
	onReload := r.onReload
	r.mu.Unlock()
	if onReload != nil {
		onReload()
	}
	return nil
}

// notifyReload makes f run after each successful reload.
func (r *IssuerRegistry) notifyReload(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onReload = f
}

// Lookup returns the registration whose DauthIssuer is exactly iss. A stale
// registry finds nothing.
func (r *IssuerRegistry) Lookup(iss string) (store.IssuerRegistration, bool) {
	if r == nil {
		return store.IssuerRegistration{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.staleLocked() {
		return store.IssuerRegistration{}, false
	}
	reg, ok := r.byIssuer[iss]
	return reg, ok
}

// NodeHolds reports whether node's registration names did. A stale registry
// names none.
func (r *IssuerRegistry) NodeHolds(node, did string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return !r.staleLocked() && slices.Contains(r.didsOf[node], did)
}

// Stale reports whether the snapshot is too old to trust, or was never loaded.
func (r *IssuerRegistry) Stale() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.staleLocked()
}

func (r *IssuerRegistry) staleLocked() bool {
	return r.loadedAt.IsZero() || r.now().Sub(r.loadedAt) > RegistryStaleAfter*r.every
}

// Len returns how many registrations the snapshot holds, stale or not.
func (r *IssuerRegistry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byIssuer)
}

// Put stores reg and returns the registration it replaced, nil for a new node.
// This replica trusts it at once, the others within a reload interval.
func (r *IssuerRegistry) Put(ctx context.Context, reg store.IssuerRegistration) (*store.IssuerRegistration, error) {
	prev, err := r.store.PutIssuer(ctx, reg)
	if err != nil {
		return nil, err
	}
	r.reloadAfterWrite(ctx, reg.NodeID)
	return prev, nil
}

// Delete removes nodeID's registration and returns it, nil when there was
// none. This replica refuses the issuer at once, the others within a reload
// interval.
func (r *IssuerRegistry) Delete(ctx context.Context, nodeID string) (*store.IssuerRegistration, error) {
	old, err := r.store.DeleteIssuer(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	r.reloadAfterWrite(ctx, nodeID)
	return old, nil
}

// reloadAfterWrite brings the snapshot up to date with a write that stands
// whatever happens here: on a failure Run catches up.
func (r *IssuerRegistry) reloadAfterWrite(ctx context.Context, nodeID string) {
	if err := r.Reload(ctx); err != nil {
		r.log.Warn().Err(err).Str("node", nodeID).Msg("issuer registry changed but not reloaded; the next reload picks it up")
	}
}

// List returns every registration in the store, ordered by node id: what is
// stored, not what this replica has loaded.
func (r *IssuerRegistry) List(ctx context.Context) ([]store.IssuerRegistration, error) {
	return r.store.ListIssuers(ctx)
}

// Run reloads every interval until ctx ends.
func (r *IssuerRegistry) Run(ctx context.Context) {
	t := time.NewTicker(r.every)
	defer t.Stop()
	failures, stale := 0, false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := r.Reload(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			failures++
			r.log.Warn().Err(err).Int("consecutive_failures", failures).Msg("could not reload the issuer registry")
			if !stale && r.Stale() {
				stale = true
				r.log.Error().Msg("issuer registry snapshot is stale: registered issuers are refused")
			}
			continue
		}
		if stale {
			r.log.Info().Msg("issuer registry reloaded: registered issuers are accepted again")
		}
		failures, stale = 0, false
	}
}

// RegisterMetrics registers the reload failure counter and the snapshot's age,
// -1 before the first load.
func (r *IssuerRegistry) RegisterMetrics(reg prometheus.Registerer) error {
	if err := reg.Register(r.reloadFailures); err != nil {
		return err
	}
	return reg.Register(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "orghost_issuer_registry_snapshot_age_seconds",
		Help: "Age of the issuer registry snapshot this replica trusts; -1 before the first load.",
	}, func() float64 {
		r.mu.RLock()
		defer r.mu.RUnlock()
		if r.loadedAt.IsZero() {
			return -1
		}
		return r.now().Sub(r.loadedAt).Seconds()
	}))
}
