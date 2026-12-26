package app

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/services/secrets"
	"github.com/DIMO-Network/node-services/vt/internal/services/tagindex"

	_ "github.com/DIMO-Network/node-services/vt/docs" // Import Swagger docs
	"github.com/DIMO-Network/node-services/vt/internal/auth"
	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/controllers/metriclistener"
	"github.com/DIMO-Network/node-services/vt/internal/controllers/webhook"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/internal/safetransport"
	"github.com/DIMO-Network/node-services/vt/internal/services/auditqueue"
	"github.com/DIMO-Network/node-services/vt/internal/services/cachebroadcast"
	"github.com/DIMO-Network/node-services/vt/internal/services/configaudit"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerevaluator"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerstate"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookdispatcher"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhooksender"
	"github.com/DIMO-Network/server-garage/pkg/fibercommon"
	"github.com/DIMO-Network/shared/pkg/db"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/redirect"
	"github.com/gofiber/swagger"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
)

type Servers struct {
	Application *fiber.App

	// NATSClient is non-nil when NATSSettings.Enabled(). main owns shutdown.
	NATSClient *vtnats.Client
	// NATSSignalConsumer / NATSEventConsumer are non-nil when NATS owns the
	// evaluation path (NATSSettings.PrimaryMode()).
	NATSSignalConsumer jetstream.Consumer
	NATSEventConsumer  jetstream.Consumer
	// NATSListener is the listener used to dispatch messages pulled off the
	// NATS consumers.
	NATSListener *metriclistener.MetricListener
	// Dispatcher decouples webhook delivery from the JetStream handler. Non-
	// nil whenever NATS owns the evaluation path; main is responsible for
	// calling Run on it in the errgroup.
	Dispatcher *webhookdispatcher.Dispatcher
	// AuditQueue fronts the audit stream with a fire-and-forget pool. Same
	// lifecycle as the dispatcher.
	AuditQueue *auditqueue.Queue
}

// HTTP server limits for the public API.
const (
	serverReadTimeout  = 15 * time.Second
	serverWriteTimeout = 30 * time.Second
	serverIdleTimeout  = 60 * time.Second
	// serverBodyLimit is Fiber's default, made explicit: bulk subscribe and
	// unsubscribe take assetDIDs lists of tens of thousands of DIDs.
	serverBodyLimit = 4 << 20
)

func CreateServers(ctx context.Context, settings *config.Settings, logger zerolog.Logger) (*Servers, error) {
	store := db.NewDbConnectionFromSettings(ctx, &settings.DB, true)
	store.WaitForDB(logger)

	// What a webhook's owner may read of a vehicle is the org host's to say.
	// vt asks it as its own DID; nothing is sent until the first check.
	orgHost, err := access.NewOrgHost(access.OrgHostConfig{
		OrgHostURL: settings.OrgHostURL,
		DauthURL:   settings.DauthURL,
		DID:        settings.DID,
		KeyFile:    settings.KeyFile,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to set up authorization: %w", err)
	}
	answers := access.Config{
		GrantTTL:   settings.GrantCacheTTL,
		RefusalTTL: settings.RefusalCacheTTL,
		ErrorTTL:   settings.AuthorizeErrorCacheTTL,
	}
	accessChecker := access.NewChecker(orgHost.ForReadings(), answers)
	// The API remembers its answers apart. An answer that a delivery left behind
	// would come quicker, and tell somebody without a grant that a condition was
	// met. And a grant made just now counts for it soon.
	answers.RefusalTTL = access.DefaultRefusalTTL
	apiChecker := access.NewChecker(orgHost, answers)

	// One SSRF policy for everything that calls developer-supplied URLs:
	// registration checks, the verification probe and webhook delivery.
	urlPolicy, err := safetransport.NewPolicy(settings.WebhookAllowedCIDRs)
	if err != nil {
		return nil, fmt.Errorf("failed to create webhook URL policy: %w", err)
	}
	if len(settings.WebhookAllowedCIDRs) > 0 {
		logger.Warn().Strs("cidrs", settings.WebhookAllowedCIDRs).Msg("Webhook SSRF guard allowlist is set; these internal ranges are reachable by webhooks.")
	}

	repo := triggersrepo.NewRepository(store.DBS().Writer.DB)
	repo.SetMaxConditionBytes(settings.MaxConditionBytesPerOwner)
	if hexKey := strings.TrimSpace(settings.SigningSecretKeyHex); hexKey != "" {
		key, err := hex.DecodeString(hexKey)
		if err != nil {
			return nil, fmt.Errorf("SIGNING_SECRET_KEY_HEX: %w", err)
		}
		cipher, err := secrets.NewAESGCM(key)
		if err != nil {
			return nil, fmt.Errorf("AES-GCM cipher: %w", err)
		}
		repo.SetCipher(cipher)
	}
	if err := repo.CheckSigningSecrets(ctx); err != nil {
		return nil, err
	}

	webhookCache, err := startWebhookCache(ctx, settings, repo)
	if err != nil {
		return nil, fmt.Errorf("failed to start webhook cache: %w", err)
	}
	// Not for a reading: it is the tags that are asked about, as the API asks.
	startTagIndex(ctx, settings, repo, orgHost, webhookCache, logger)

	var (
		natsClient   *vtnats.Client
		natsListener *metriclistener.MetricListener
		natsSigCons  jetstream.Consumer
		natsEvtCons  jetstream.Consumer
		dispatcher   *webhookdispatcher.Dispatcher
		auditQ       *auditqueue.Queue
	)
	if settings.NATS.Enabled() {
		natsClient, err = vtnats.Connect(ctx, settings.NATS, logger)
		if err != nil {
			return nil, fmt.Errorf("failed to connect to nats: %w", err)
		}
		if err := natsClient.EnsureStreams(ctx); err != nil {
			return nil, fmt.Errorf("failed to ensure nats streams: %w", err)
		}
		if err := natsClient.EnsureBuckets(ctx); err != nil {
			return nil, fmt.Errorf("failed to ensure nats buckets: %w", err)
		}
		// Wire the webhook cache to publish + subscribe to invalidation
		// notifications so cross-replica CRUD propagation drops from 5 min
		// (poll) to sub-second.
		webhookCache.SetNotifier(cachebroadcast.NewNATSNotifier(natsClient.Conn, logger))
		if _, err := cachebroadcast.Subscribe(natsClient.Conn, ctx, webhookCache, logger); err != nil {
			return nil, fmt.Errorf("failed to subscribe to cache invalidate: %w", err)
		}
		if settings.NATS.PrimaryMode() {
			stateKV, err := natsClient.TriggerState(ctx)
			if err != nil {
				return nil, fmt.Errorf("failed to open trigger-state bucket: %w", err)
			}
			historyKV, err := natsClient.SignalHistory(ctx)
			if err != nil {
				return nil, fmt.Errorf("failed to open signal-history bucket: %w", err)
			}
			stateStore := triggerstate.New(stateKV, historyKV)
			webhookSender := webhooksender.NewWebhookSender(webhooksender.NewClient(urlPolicy))
			maxFailureCount := int(settings.MaxWebhookFailureCount)
			if maxFailureCount < 1 {
				maxFailureCount = 1
			}
			auditQ = auditqueue.New(auditqueue.Config{
				Workers: settings.Audit.Workers,
				Buffer:  settings.Audit.QueueSize,
			}, natsClient, logger)
			// Shared live per-trigger failure gate (finding #3d): the
			// dispatcher records delivery outcomes into it, the listener's
			// ShouldAttemptWebhook reads it, so a dead target stops being
			// enqueued within the breaker cooldown, not the ~5-min refresh.
			triggerBreaker := webhookdispatcher.NewBreaker(maxFailureCount, settings.Dispatcher.BreakerCooldown, webhookdispatcher.DefaultBreakerMaxKeys)
			dispatcher = webhookdispatcher.New(webhookdispatcher.Config{
				Workers:              settings.Dispatcher.Workers,
				QueueSize:            settings.Dispatcher.QueueSize,
				MaxFailureCount:      maxFailureCount,
				JobTimeout:           settings.Dispatcher.JobTimeout,
				RetryAttempts:        settings.Dispatcher.RetryAttempts,
				RetryInitialDelay:    settings.Dispatcher.RetryInitialDelay,
				PerHostRPS:           settings.Dispatcher.PerHostRPS,
				PerHostBurst:         settings.Dispatcher.PerHostBurst,
				HostBreakerThreshold: settings.Dispatcher.HostBreakerThreshold,
				BreakerCooldown:      settings.Dispatcher.BreakerCooldown,
				RecheckAfter:         settings.Dispatcher.RecheckAfter,
			}, webhookSender, stateStore, auditQ, repo, logger).WithTriggerBreaker(triggerBreaker)
			// Promote the dispatcher's per-pod limiter to a cluster-shared
			// one when RATE_LIMIT_BUCKET is configured and reachable. KV
			// hiccups degrade gracefully to the per-pod limiter inside
			// clusterLimiter.Wait; an empty bucket name skips it entirely.
			if settings.Dispatcher.PerHostRPS > 0 && settings.NATS.RateLimitBucket != "" {
				if rlKV, err := natsClient.RateLimit(ctx); err != nil {
					logger.Warn().Err(err).Msg("cluster rate limit KV unavailable; using per-pod limiter")
				} else {
					dispatcher = dispatcher.WithClusterLimiter(rlKV)
				}
			}
			natsListener = buildListener(settings, accessChecker, webhookCache, stateStore, dispatcher, triggerBreaker)
			// At cutover a brand-new durable defaults to DeliverNew so the
			// service doesn't replay retained telemetry and fire stale
			// webhooks; "all" is opt-in for backfill/replay. Ignored once the
			// durable exists (JetStream fixes deliver policy at creation).
			deliverPolicy := jetstream.DeliverNewPolicy
			if settings.NATS.DeliverPolicy == "all" {
				deliverPolicy = jetstream.DeliverAllPolicy
			}
			natsSigCons, err = natsClient.EnsureConsumer(ctx, vtnats.ConsumerSpec{
				Stream:         settings.NATS.SignalsStream,
				Durable:        settings.NATS.SignalsDurable,
				FilterSubjects: []string{vtnats.AllSignalsFilter()},
				DeliverPolicy:  deliverPolicy,
				AckWait:        settings.NATS.AckWait,
				MaxDeliver:     settings.NATS.MaxDeliver,
				MaxAckPending:  settings.NATS.MaxAckPending,
				Description:    "vt signals evaluator",
			})
			if err != nil {
				return nil, fmt.Errorf("failed to ensure signals consumer: %w", err)
			}
			natsEvtCons, err = natsClient.EnsureConsumer(ctx, vtnats.ConsumerSpec{
				Stream:         settings.NATS.EventsStream,
				Durable:        settings.NATS.EventsDurable,
				FilterSubjects: []string{vtnats.AllEventsFilter()},
				DeliverPolicy:  deliverPolicy,
				AckWait:        settings.NATS.AckWait,
				MaxDeliver:     settings.NATS.MaxDeliver,
				MaxAckPending:  settings.NATS.MaxAckPending,
				Description:    "vt events evaluator",
			})
			if err != nil {
				return nil, fmt.Errorf("failed to ensure events consumer: %w", err)
			}
		}
	}

	app, err := CreateFiberApp(logger, repo, webhookCache, apiChecker, orgHost, urlPolicy, settings, natsClient)
	if err != nil {
		return nil, fmt.Errorf("failed to create fiber app: %w", err)
	}
	return &Servers{
		Application:        app,
		NATSClient:         natsClient,
		NATSSignalConsumer: natsSigCons,
		NATSEventConsumer:  natsEvtCons,
		NATSListener:       natsListener,
		Dispatcher:         dispatcher,
		AuditQueue:         auditQ,
	}, nil
}

// Run sets up the API routes and starts the HTTP server.
// newFiberApp is the public API's Fiber app with its server limits, panic
// recovery, request logger and refusal of compressed bodies; CreateFiberApp
// adds the routes.
func newFiberApp() *fiber.App {
	app := fiber.New(fiber.Config{
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			return fibercommon.ErrorHandler(c, err)
		},
		DisableStartupMessage: true,
		// fasthttp treats a zero timeout as none: without these a client
		// that trickles its request holds a connection open forever.
		ReadTimeout:  serverReadTimeout,
		WriteTimeout: serverWriteTimeout,
		IdleTimeout:  serverIdleTimeout,
		BodyLimit:    serverBodyLimit,
	})
	// Fiber v2 does not recover panics on its own: one panicking handler
	// would take down the process and every request in flight.
	app.Use(recover.New())
	app.Use(fibercommon.ContextLoggerMiddleware)
	app.Use(refuseEncodedBody)
	return app
}

// refuseEncodedBody answers 415 to a request whose body is compressed
// (httpmw.EncodedBody): serverBodyLimit counts the bytes received, not what
// they decode to.
func refuseEncodedBody(c *fiber.Ctx) error {
	if httpmw.EncodedBody(c.Request().Header.PeekAll(fiber.HeaderContentEncoding)) {
		return fiber.NewError(fiber.StatusUnsupportedMediaType, "send the body uncompressed: Content-Encoding is not accepted")
	}
	return c.Next()
}

func CreateFiberApp(logger zerolog.Logger, repo *triggersrepo.Repository,
	webhookCache *webhookcache.WebhookCache,
	accessChecker webhook.AccessChecker,
	tagHost webhook.TagHost,
	urlPolicy *safetransport.Policy,
	settings *config.Settings,
	natsClient *vtnats.Client) (*fiber.App, error) {

	app := newFiberApp()

	app.Get("/swagger/*", swagger.HandlerDefault)
	// redirect v1 to v2
	app.Use(redirect.New(redirect.Config{
		Rules: map[string]string{
			"/v1/swagger":   "/swagger",
			"/v1/swagger/*": "/swagger/$1",
		},
		StatusCode: fiber.StatusTemporaryRedirect,
	}))
	app.Get("/", func(c *fiber.Ctx) error {
		return c.SendString("Welcome to the vt!")
	})

	// Register Webhook routes.
	audit := configaudit.New(natsClient)
	webhookController, err := webhook.NewWebhookController(repo, webhookCache, settings.MaxAllowedCooldownPeriod, urlPolicy)
	if err != nil {
		return nil, fmt.Errorf("failed to create webhook controller: %w", err)
	}
	limits := webhook.Limits{Webhooks: settings.MaxWebhooksPerOwner, Subscriptions: settings.MaxSubscriptionsPerOwner, ConditionBytes: settings.MaxConditionBytes}
	webhookController.WithAudit(audit).WithLimits(limits)
	vehicleSubscriptionController := webhook.NewVehicleSubscriptionController(repo, accessChecker, webhookCache).WithAudit(audit).WithLimits(limits).WithTags(tagHost)

	registerHealth(app, logger, func(ctx context.Context) map[string]string {
		return healthProblems(ctx, repo, natsClient)
	})

	// Everything below takes a dauth identity token under the DPoP scheme.
	// The DID it names owns the webhooks it makes.
	devJWTAuth := app.Use(auth.Middleware(settings, logger))
	// After auth, so the limit counts per verified caller DID.
	devJWTAuth.Use(apiRateLimit(settings.APIRateLimitRPS, settings.APIRateLimitBurst))
	// Webhook CRUD
	devJWTAuth.Get("/v1/webhooks", webhookController.ListWebhooks)
	devJWTAuth.Post("/v1/webhooks", webhookController.RegisterWebhook)
	devJWTAuth.Get("/v1/webhooks/signals", webhookController.GetSignalNames)
	devJWTAuth.Get("/v1/webhooks/:webhookId", vehicleSubscriptionController.ListVehiclesForWebhook)
	devJWTAuth.Put("/v1/webhooks/:webhookId", webhookController.UpdateWebhook)
	devJWTAuth.Delete("/v1/webhooks/:webhookId", webhookController.DeleteWebhook)
	devJWTAuth.Post("/v1/webhooks/:webhookId/rotate-secret", webhookController.RotateSigningSecret)

	// Vehicle subscriptions
	devJWTAuth.Post("/v1/webhooks/:webhookId/subscribe/list", vehicleSubscriptionController.SubscribeVehiclesFromList)
	// Before the routes that take a vehicle in the same place.
	devJWTAuth.Post("/v1/webhooks/:webhookId/subscribe/tag", vehicleSubscriptionController.SubscribeTagToWebhook)
	devJWTAuth.Delete("/v1/webhooks/:webhookId/unsubscribe/tag", vehicleSubscriptionController.UnsubscribeTagFromWebhook)
	devJWTAuth.Get("/v1/webhooks/:webhookId/tags", vehicleSubscriptionController.ListTagsForWebhook)

	devJWTAuth.Post("/v1/webhooks/:webhookId/subscribe/:assetDID", vehicleSubscriptionController.AssignVehicleToWebhook)
	devJWTAuth.Delete("/v1/webhooks/:webhookId/unsubscribe/list", vehicleSubscriptionController.UnsubscribeVehiclesFromList)
	devJWTAuth.Delete("/v1/webhooks/:webhookId/unsubscribe/all", vehicleSubscriptionController.UnsubscribeAllVehiclesFromWebhook)
	devJWTAuth.Delete("/v1/webhooks/:webhookId/unsubscribe/:assetDID", vehicleSubscriptionController.RemoveVehicleFromWebhook)
	devJWTAuth.Get("/v1/webhooks/vehicles/:assetDID", vehicleSubscriptionController.ListSubscriptions)

	return app, nil
}

// startWebhookCache sets up and starts the Kafka consumer for signals and events.
func startWebhookCache(ctx context.Context, settings *config.Settings, repo *triggersrepo.Repository) (*webhookcache.WebhookCache, error) {
	// Initialize the in-memory webhook cache.
	webhookCache := webhookcache.NewWebhookCache(repo, settings)

	// load all existing webhooks into memory so GetWebhooks() won't be empty
	if err := webhookCache.PopulateCache(ctx); err != nil {
		return nil, fmt.Errorf("failed to populate webhook cache at startup: %w", err)
	}

	logger := zerolog.Ctx(ctx)
	// Periodically refresh the cache so new/updated webhooks show up without
	// a restart. Each refresh re-scans the full subscriptions table and
	// recompiles every trigger's CEL program, so the interval is set
	// conservatively; subscription writes go through the API which already
	// nudges the cache via ScheduleRefresh.
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				webhookCache.ScheduleRefresh(ctx)
			}
		}
	}()

	logger.Info().Msg("webhook cache started")

	return webhookCache, nil
}

// tagIndexStartTime is how long startup waits for the members of the subscribed
// tags. An org host that is down then does not keep vt from starting: the
// vehicles subscribed one by one need no list, and the tags get theirs at the
// next refresh.
const tagIndexStartTime = 30 * time.Second

// startTagIndex builds the index of the vehicles in the tags that webhooks are
// subscribed to, fills it, wires it into the webhook cache and keeps it fresh
// until ctx is done, as startWebhookCache does for the cache.
func startTagIndex(ctx context.Context, settings *config.Settings, repo *triggersrepo.Repository, host tagindex.Host, webhookCache *webhookcache.WebhookCache, logger zerolog.Logger) {
	index := tagindex.New(repo, host, tagindex.Config{Every: settings.TagMembersRefresh}, logger)
	webhookCache.SetTagIndex(index)

	// Before the first reading is taken, so that a restart is no gap in a tag's
	// webhooks.
	startCtx, cancel := context.WithTimeout(ctx, tagIndexStartTime)
	defer cancel()
	if err := index.Refresh(startCtx); err != nil {
		logger.Warn().Err(err).Msg("the members of the subscribed tags are not read yet; webhooks subscribed to a tag wait for the next refresh")
	}
	go index.Run(ctx)
	logger.Info().Dur("every", settings.TagMembersRefresh).Msg("tag index started")
}

// buildListener builds a listener whose evaluator consults the supplied
// state store for cooldown / previousValue lookups and hands fires off to
// the supplied dispatcher. State and dispatcher are required for the
// production path; only the unit test harness passes nil.
func buildListener(settings *config.Settings, accessChecker triggerevaluator.AccessChecker, webhookCache *webhookcache.WebhookCache, state triggerevaluator.StateStore, dispatcher metriclistener.WebhookDispatcher, gate metriclistener.TriggerGate) *metriclistener.MetricListener {
	evaluator := triggerevaluator.NewTriggerEvaluator(accessChecker)
	if state != nil {
		evaluator = evaluator.WithStateStore(state)
	}
	return metriclistener.NewMetricsListener(webhookCache, evaluator, dispatcher, gate, settings)
}
