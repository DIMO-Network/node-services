package webhookcache

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/celcondition"
	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/tagindex"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/signals"
	"github.com/google/cel-go/cel"
	"github.com/rs/zerolog"
)

var errNoWebhookConfig = errors.New("no webhook configurations found in the database")

const (
	defaultCacheDebounceTime = 5 * time.Second
	defaultCacheBuildWorkers = 2
)

type Webhook struct {
	Trigger *models.Trigger
	Program cel.Program
	// ReferencesPrevious is true when the compiled CEL condition reads a
	// previous* variable (a transition condition). The evaluator uses it to
	// skip the signal_history / last-fire KV read on the hot path when the
	// condition doesn't need a prior snapshot.
	ReferencesPrevious bool
	// Tag is set when the vehicle asked about is not subscribed to the webhook
	// itself but is in this tag, which the webhook is subscribed to, and
	// Delegation is then the grant the owner holds over the tag. Whether the
	// owner may be sent a reading is asked under that grant alone
	// (access.Checker.CheckUnder). Both are empty for a vehicle's own
	// subscription.
	Tag        string
	Delegation string
}

// TagIndex has the webhooks that cover a vehicle through a tag
// (tagindex.Index).
type TagIndex interface {
	Lookup(vehicleDID string) []tagindex.Match
	// ScheduleRefresh has the index read the tag subscriptions again.
	ScheduleRefresh()
}

type Repository interface {
	InternalGetAllVehicleSubscriptions(ctx context.Context) ([]*models.VehicleSubscription, error)
	InternalGetSubscribedTriggers(ctx context.Context) ([]*models.Trigger, error)
	DecryptSigningSecret(stored string) (string, error)
	InternalFailCondition(ctx context.Context, trigger *models.Trigger) error
}

// Notifier broadcasts a "config changed" event over NATS so other replicas
// can invalidate their own caches in milliseconds instead of waiting for
// the periodic poll. Set via SetNotifier when NATS is configured.
type Notifier interface {
	Notify(ctx context.Context) error
}

type noopNotifier struct{}

func (noopNotifier) Notify(context.Context) error { return nil }

// WebhookCache is an in-memory map: assetDID -> signal name -> []*Webhook.
// The webhooks subscribed to a tag are not in that map: which vehicles a tag
// holds changes without a write here, so GetWebhooks adds them from the
// TagIndex.
//
// Two levels of caching live here:
//   - `webhooks`: the per-vehicle dispatch index hit on every signal.
//   - `compiled`: a shared cache of {trigger row + compiled CEL program}
//     keyed by trigger ID. Every rebuild reads the rows again and reuses the
//     program of a trigger whose condition is the same, so a 5-min periodic
//     refresh on a stable config does ~0 CEL compiles.
//
// This is the "diff-rebuild" half of the V2 review. Full tenant-scoped
// lazy loading (per-developer subscriptions fetched on first signal)
// is deliberately not implemented yet - the compiled-program cache is
// the easy 80% of the CPU win and avoids the cache-coherence complexity
// of partial scoping.
type WebhookCache struct {
	// rebuild is held for a whole rebuild, so that one that read the database
	// earlier can't replace what a later one read.
	rebuild sync.Mutex

	mu           sync.RWMutex
	webhooks     map[string]map[string][]*Webhook
	repo         Repository
	lastRefresh  time.Time // last time the cache was refreshed
	schedule     atomic.Bool
	debounce     time.Duration
	buildWorkers int
	notifier     Notifier
	// tags is nil when no webhook can be subscribed to a tag.
	tags TagIndex

	// compiled is the shared {trigger row, CEL program} cache keyed by
	// trigger ID. Owned by mu (read under RLock for build-time lookup,
	// write under Lock for refresh). nil program
	// entries are never stored - compile failures are skipped at fetch
	// time. The dispatch path doesn't read this map; it only reads the
	// `webhooks` map populated from it.
	compiled map[string]*Webhook
}

func NewWebhookCache(repo Repository, settings *config.Settings) *WebhookCache {
	debounce := settings.Cache.DebounceTime
	if debounce == 0 {
		debounce = defaultCacheDebounceTime
	}
	workers := settings.Cache.BuildWorkers
	if workers < 1 {
		workers = defaultCacheBuildWorkers
	}
	return &WebhookCache{
		webhooks:     make(map[string]map[string][]*Webhook),
		compiled:     make(map[string]*Webhook),
		repo:         repo,
		debounce:     debounce,
		buildWorkers: workers,
		notifier:     noopNotifier{},
	}
}

// SetNotifier wires the cache to publish a "config changed" event on
// ScheduleRefresh. Used by the API CRUD paths; the subscriber that receives
// remote notifications calls ScheduleRefreshSilent instead so the
// invalidation event doesn't echo back into another publish.
func (wc *WebhookCache) SetNotifier(n Notifier) {
	if n == nil {
		n = noopNotifier{}
	}
	wc.notifier = n
}

// SetTagIndex wires the cache to the vehicles of the subscribed tags:
// GetWebhooks then also returns the webhooks that cover a vehicle through a
// tag, and every rebuild has the index read the tag subscriptions again. Call
// it before the cache is used.
func (wc *WebhookCache) SetTagIndex(t TagIndex) {
	wc.tags = t
}

// PopulateCache builds the cache from the database
func (wc *WebhookCache) PopulateCache(ctx context.Context) error {
	wc.rebuild.Lock()
	defer wc.rebuild.Unlock()

	logger := zerolog.Ctx(ctx)
	start := time.Now()
	logMemStats(logger, "populate_cache_enter")

	webhooks, err := wc.fetchVehicleWebhooks(ctx)
	if err != nil {
		if errors.Is(err, errNoWebhookConfig) {
			webhooks = make(map[string]map[string][]*Webhook)
		} else {
			return err
		}
	}

	wc.Update(webhooks)
	if wc.tags != nil {
		// Whatever changed the webhooks may have changed their tags, here or on
		// the replica that sent the notification.
		wc.tags.ScheduleRefresh()
	}
	logger.Info().
		Int("asset_count", len(webhooks)).
		Dur("elapsed", time.Since(start)).
		Msg("webhook cache populated")
	logMemStats(logger, "populate_cache_exit")
	return nil
}

// logMemStats records the current Go heap stats so we can attribute OOMs to a
// specific startup phase. Cheap: ReadMemStats stops the world briefly but is
// negligible at startup.
func logMemStats(logger *zerolog.Logger, phase string) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	logger.Info().
		Str("phase", phase).
		Uint64("heap_alloc_mb", m.HeapAlloc>>20).
		Uint64("heap_sys_mb", m.HeapSys>>20).
		Uint64("heap_inuse_mb", m.HeapInuse>>20).
		Uint64("heap_objects", m.HeapObjects).
		Uint64("sys_mb", m.Sys>>20).
		Uint32("num_gc", m.NumGC).
		Msg("memstats")
}

// ScheduleRefresh debounces a rebuild of this replica's cache and publishes
// a cross-replica invalidation event. Called from CRUD handlers.
func (wc *WebhookCache) ScheduleRefresh(ctx context.Context) {
	wc.scheduleRefresh(ctx, true)
}

// ScheduleRefreshSilent is the receiver side of cross-replica invalidation:
// rebuilds the local cache but does NOT re-broadcast, so notifications
// don't echo into infinite republishing across replicas.
func (wc *WebhookCache) ScheduleRefreshSilent(ctx context.Context) {
	wc.scheduleRefresh(ctx, false)
}

func (wc *WebhookCache) scheduleRefresh(ctx context.Context, broadcast bool) {
	if broadcast && wc.notifier != nil {
		if err := wc.notifier.Notify(ctx); err != nil {
			zerolog.Ctx(ctx).Warn().Err(err).Msg("cache invalidate publish failed; relying on poll")
		}
	}
	if wc.schedule.CompareAndSwap(false, true) {
		// Capture the logger from the caller's ctx, but detach the value
		// chain from the request-bound ctx itself. Fiber pools fasthttp
		// request contexts; holding one across the debounce + DB roundtrip
		// races with the next request reusing the same memory. Use a fresh
		// background ctx for the actual refresh and copy only the logger so
		// log lines still get the right structured fields.
		logger := zerolog.Ctx(ctx)
		go func() {
			time.Sleep(wc.debounce)
			if wc.schedule.Load() {
				wc.schedule.Store(false)
				bgCtx := logger.WithContext(context.Background())
				if err := wc.PopulateCache(bgCtx); err != nil {
					logger.Error().Err(err).Msg("failed to populate webhook cache")
				}
			}
		}()
	}
}

// GetWebhooks returns the webhooks for a given vehicle token id, service, and metric name:
// those the vehicle is subscribed to, and those subscribed to a tag it is in
// (Webhook.Tag).
// Do not modify the returned slice or the webhooks themselves since they are shared with other callers.
func (wc *WebhookCache) GetWebhooks(assetDID string, service, metricName string) []*Webhook {
	wc.mu.RLock()
	defer wc.mu.RUnlock()

	direct := wc.webhooks[assetDID][webhookKey(service, metricName)]
	if wc.tags == nil {
		return direct
	}
	// Most vehicles are in no subscribed tag, and get the shared slice.
	var all []*Webhook
	for _, match := range wc.tags.Lookup(assetDID) {
		w, ok := wc.compiled[match.TriggerID]
		if !ok || w.Trigger.Status != triggersrepo.StatusEnabled || w.Trigger.Service != service || w.Trigger.MetricName != metricName {
			continue
		}
		// The vehicle's own subscription wins: a webhook fires once for a reading.
		if hasTrigger(direct, match.TriggerID) {
			continue
		}
		if all == nil {
			all = slices.Clone(direct)
		}
		all = append(all, &Webhook{
			Trigger:            w.Trigger,
			Program:            w.Program,
			ReferencesPrevious: w.ReferencesPrevious,
			Tag:                match.Tag,
			Delegation:         match.Delegation,
		})
	}
	if all == nil {
		return direct
	}
	return all
}

func hasTrigger(webhooks []*Webhook, triggerID string) bool {
	return slices.ContainsFunc(webhooks, func(w *Webhook) bool { return w.Trigger.ID == triggerID })
}

func (wc *WebhookCache) Update(newData map[string]map[string][]*Webhook) {
	wc.mu.Lock()
	defer wc.mu.Unlock()
	wc.webhooks = newData
	wc.lastRefresh = time.Now()
}

func (wc *WebhookCache) fetchVehicleWebhooks(ctx context.Context) (map[string]map[string][]*Webhook, error) {
	logger := zerolog.Ctx(ctx)
	fetchStart := time.Now()
	subs, err := wc.repo.InternalGetAllVehicleSubscriptions(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get all vehicle subscriptions: %w", err)
	}
	logger.Info().
		Int("sub_count", len(subs)).
		Dur("fetch_elapsed", time.Since(fetchStart)).
		Msg("loaded vehicle subscriptions")
	logMemStats(logger, "after_load_subs")

	triggerFetchStart := time.Now()
	triggers, err := wc.repo.InternalGetSubscribedTriggers(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get the subscribed triggers: %w", err)
	}
	uniqueTriggers, reusedCount := wc.buildCompiledIndex(ctx, triggers)

	newData := make(map[string]map[string][]*Webhook)
	for _, sub := range subs {
		webhook, ok := uniqueTriggers[sub.TriggerID]
		if !ok {
			continue
		}
		if webhook.Trigger.Status != triggersrepo.StatusEnabled {
			continue
		}

		if newData[sub.AssetDid] == nil {
			newData[sub.AssetDid] = make(map[string][]*Webhook)
		}

		key := webhookKey(webhook.Trigger.Service, webhook.Trigger.MetricName)
		newData[sub.AssetDid][key] = append(newData[sub.AssetDid][key], webhook)
	}
	logger.Info().
		Int("sub_count", len(subs)).
		Int("unique_trigger_ids", len(triggers)).
		Int("unique_trigger_cache", len(uniqueTriggers)).
		Int("reused_compiled", reusedCount).
		Int("asset_count", len(newData)).
		Dur("build_elapsed", time.Since(triggerFetchStart)).
		Msg("webhook cache build complete")
	logMemStats(logger, "after_build_cache")

	if len(newData) == 0 {
		return nil, errNoWebhookConfig
	}
	return newData, nil
}

func webhookKey(service, metricName string) string {
	return service + ":" + metricName
}

// buildCompiledIndex returns the full {triggerID -> *Webhook} index for the
// rows just read, and how many CEL programs it reused. A program is compiled
// from the trigger's service, metric and condition; whatever else changed
// (target URL, status, signing secret, cooldown) is in the new row. A trigger
// without a row any more drops out of wc.compiled.
//
// The entries are new ones: in-flight evaluations go on with the old.
func (wc *WebhookCache) buildCompiledIndex(ctx context.Context, triggers []*models.Trigger) (map[string]*Webhook, int) {
	logger := zerolog.Ctx(ctx)
	out := make(map[string]*Webhook, len(triggers))
	var missing []*models.Trigger
	wc.mu.RLock()
	for _, t := range triggers {
		// Decrypt the signing secret here so downstream code paths
		// (sender HMAC, audit) see plaintext. Failure to decrypt is
		// not fatal - the trigger still functions for non-signing
		// concerns; the sender just won't add a signature header.
		if t.SigningSecret.Valid {
			if pt, err := wc.repo.DecryptSigningSecret(t.SigningSecret.String); err == nil {
				t.SigningSecret.String = pt
			} else {
				logger.Warn().Err(err).Str("trigger_id", t.ID).Msg("failed to decrypt signing secret; webhook will be sent unsigned")
				t.SigningSecret.Valid = false
			}
		}
		w, ok := wc.compiled[t.ID]
		if !ok || w.Trigger.Service != t.Service || w.Trigger.MetricName != t.MetricName || w.Trigger.Condition != t.Condition {
			missing = append(missing, t)
			continue
		}
		out[t.ID] = &Webhook{Trigger: t, Program: w.Program, ReferencesPrevious: w.ReferencesPrevious}
	}
	wc.mu.RUnlock()
	reused := len(out)

	if len(missing) > 0 {
		maps.Copy(out, wc.compileTriggersParallel(ctx, missing))
	}
	wc.mu.Lock()
	wc.compiled = maps.Clone(out)
	wc.mu.Unlock()
	return out, reused
}

// compileTriggersParallel CEL-compiles each trigger in parallel. Worker count
// comes from CACHE_BUILD_WORKERS so prod can tune it against its CPU limit.
// Triggers that fail to compile are logged and skipped, and an enabled one is set
// to failed, which is how its owner learns that it does nothing.
func (wc *WebhookCache) compileTriggersParallel(ctx context.Context, triggers []*models.Trigger) map[string]*Webhook {
	logger := zerolog.Ctx(ctx)

	workers := wc.buildWorkers
	if workers < 1 {
		workers = defaultCacheBuildWorkers
	}

	type result struct {
		id      string
		webhook *Webhook
	}

	todo := make(chan *models.Trigger, len(triggers))
	for _, t := range triggers {
		todo <- t
	}
	close(todo)

	results := make(chan result, len(triggers))
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for trigger := range todo {
				valueType := ""
				if triggersrepo.IsSignalService(trigger.Service) {
					valueType = signals.GetSignalDefinitionOrDefault(signals.BareSignalName(trigger.MetricName), signals.NumberType).ValueType
				}
				compiled, err := celcondition.Prepare(trigger.Service, trigger.Condition, valueType)
				if err != nil {
					logger.Error().Err(err).Str("trigger_id", trigger.ID).Msg("failed to prepare condition")
					if trigger.Status == triggersrepo.StatusEnabled {
						if err := wc.repo.InternalFailCondition(ctx, trigger); err != nil {
							logger.Error().Err(err).Str("trigger_id", trigger.ID).Msg("failed to switch off a webhook whose condition can't be used")
						}
					}
					continue
				}
				results <- result{id: trigger.ID, webhook: &Webhook{
					Trigger:            trigger,
					Program:            compiled.Program,
					ReferencesPrevious: compiled.ReferencesPrevious,
				}}
			}
		}()
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	out := make(map[string]*Webhook, len(triggers))
	for r := range results {
		out[r.id] = r.webhook
	}
	return out
}
