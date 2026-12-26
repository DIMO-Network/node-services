package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/99designs/gqlgen/graphql/executor"
	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/extension"
	"github.com/99designs/gqlgen/graphql/handler/transport"
	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/dq/internal/auth"
	"github.com/DIMO-Network/node-services/dq/internal/config"
	"github.com/DIMO-Network/node-services/dq/internal/era"
	"github.com/DIMO-Network/node-services/dq/internal/fetch/rpc"
	"github.com/DIMO-Network/node-services/dq/internal/graph"
	"github.com/DIMO-Network/node-services/dq/internal/graph/scalars"
	"github.com/DIMO-Network/node-services/dq/internal/limits"
	"github.com/DIMO-Network/node-services/dq/internal/repositories"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant"
	"github.com/DIMO-Network/node-services/dq/pkg/eventrepo"
	fetchgrpc "github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	gqlmetrics "github.com/DIMO-Network/server-garage/pkg/gql/metrics"
	"github.com/DIMO-Network/server-garage/pkg/mcpserver"
	"github.com/DIMO-Network/shared/pkg/middleware/metrics"
	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/recovery"
	"github.com/rs/zerolog"
	"google.golang.org/grpc"
)

// AppName is the name of the application.
var AppName = "dq"

// maxGRPCMessageBytes bounds gRPC message size. Cloudevent blob payloads reach
// ~50 MiB; the 4 MiB default would truncate them on the fetch path (CHD-22).
const maxGRPCMessageBytes = 50 << 20 // 50 MiB

// MaxHTTPBodyBytes caps a request body on the public query surface. GraphQL
// queries/variables are small; this blunts a single oversized POST. The MCP
// wrapper reads bodies under the same cap.
const MaxHTTPBodyBytes = 256 << 10 // 256 KiB

// App is the main application.
type App struct {
	Handler    http.Handler
	MCPHandler http.Handler
	cleanup    func()
	// readyCheck probes backend health for the /ready endpoint; nil = always
	// ready (e.g. a backend with no health probe).
	readyCheck func(context.Context) error
	// eventService is the query backend New already built; the gRPC server reuses
	// it instead of opening a second duck.Service + S3 client in the same process
	// (SR-9). Owned by this App — Cleanup closes it.
	eventService eventrepo.EventService
	// globalLimiter is the process-wide in-flight cap; the gRPC server shares
	// it with the HTTP chain so both transports draw from ONE admission budget
	// in front of the one DuckDB pool (H11).
	globalLimiter *limits.GlobalLimiter
	// eraChecker refuses tokens whose control era has moved; the gRPC server
	// shares it, and its cache, with the HTTP chain. Nil when DIRECTORY_URL
	// is unset.
	eraChecker *era.Checker
	// tagGrants resolves tag grants against the org host; the gRPC server
	// shares it, and its cache, with the HTTP chain. Nil when ORG_HOST_URL and
	// its companions are unset.
	tagGrants *taggrant.Resolver
}

// New creates a new application.
func New(settings config.Settings) (*App, error) {
	logger := appLogger()

	backend, duckSvc, backendCleanup, err := newQueryBackend(&settings, logger)
	if err != nil {
		return nil, err
	}
	// Past this point a failed boot must release the DuckDB service — and the
	// materializer loop once started — or it leaks the catalog connection and a
	// running goroutine. One deferred cleanup-on-error covers every return below, so
	// a newly added one can't silently forget it; cleared (ok=true) only once the App
	// takes ownership of the cleanup.
	var stopMaterializer func()
	cleanup := func() {
		if stopMaterializer != nil {
			stopMaterializer()
		}
		backendCleanup()
	}
	ok := false
	defer func() {
		if !ok {
			cleanup()
		}
	}()

	signalRepo, err := repositories.NewRepository(backend,
		repositories.WithMaxSignalResponseBytes(settings.SignalResponseByteLimit()),
		repositories.WithMaxSignalDataPoints(settings.SignalDataPointLimit()))
	if err != nil {
		return nil, fmt.Errorf("couldn't create signal repository: %w", err)
	}

	if settings.MaterializerEnabled {
		stopMaterializer, err = startMaterializer(&settings, logger)
		if err != nil {
			return nil, fmt.Errorf("couldn't start materializer: %w", err)
		}
	}

	blobs, err := blobStoreFromSettings(&settings)
	if err != nil {
		return nil, err
	}
	eventService, err := newEventService(&settings, duckSvc, blobs, logger)
	if err != nil {
		return nil, fmt.Errorf("couldn't create event service: %w", err)
	}

	resolver := &graph.Resolver{
		SignalRepo:   signalRepo,
		EventService: eventService,
	}

	checker := &auth.Checker{}
	cfg := graph.Config{Resolvers: resolver}
	cfg.Directives.RequiresVehicleToken = checker.VehicleTokenCheck
	cfg.Directives.RequiresAllOfPrivileges = checker.AllOfPrivilegeCheck
	cfg.Directives.RequiresOneOfPrivilege = checker.OneOfPrivilegeCheck
	cfg.Directives.IsSignal = noOp
	cfg.Directives.HasAggregation = noOp

	es := graph.NewExecutableSchema(cfg)
	gqlSrv := newServer(es)

	jwtMiddleware, err := auth.NewJWTMiddleware(settings.TokenExchangeIssuer, settings.TokenExchangeJWTKeySetURL, settings.Audience(), &logger)
	if err != nil {
		return nil, fmt.Errorf("couldn't create JWT middleware: %w", err)
	}
	// Every access token is bound to the caller's DPoP key; the proof is
	// checked once the token has been validated and before anything reads it.
	dpopMiddleware := auth.NewDPoPMiddleware(settings.PublicBaseURL, dpop.NewVerifier())
	// Each grant carries the vehicle's control era; once a sale or a
	// revoke-since moves it, the token is refused (token_stale).
	var eraChecker *era.Checker
	if settings.DirectoryURL != "" {
		eraChecker = era.NewChecker(client.New(settings.DirectoryURL), settings.RequireGrantEra, &logger)
	} else {
		logger.Warn().Msg("DIRECTORY_URL unset: grant eras are not checked")
	}
	// A tag grant names a tag in place of a vehicle; what it gives over one
	// vehicle is asked of the org host when that vehicle is read.
	tagGrants, err := newTagGrantResolver(&settings, &logger)
	if err != nil {
		return nil, err
	}
	if tagGrants != nil && eraChecker != nil {
		// What a tag grant gives over a vehicle is held to the vehicle's
		// control era, as a token's own grants are when it arrives.
		tagGrants.SetVerifier(func(ctx context.Context, tok *tokenclaims.Token) (*tokenclaims.Token, error) {
			out, err := eraChecker.Check(ctx, tok)
			if errors.Is(err, era.ErrStale) {
				return nil, fmt.Errorf("%w: %w", taggrant.ErrStale, err)
			}
			return out, err
		})
	}

	limiter, err := limits.New(settings.MaxRequestDuration)
	if err != nil {
		return nil, fmt.Errorf("couldn't create request time limit middleware: %w", err)
	}

	concLimiter := limits.NewConcurrencyLimiter(settings.MaxConcurrentPerSubject)
	globalLimiter := limits.NewGlobalLimiter(settings.MaxConcurrentRequests)
	// subjectKey limits by the authenticated JWT subject (the developer/caller). It is
	// applied just inside CheckJWT, which has populated the claims by that point.
	subjectKey := func(r *http.Request) string {
		if claims, ok := auth.GetValidatedClaims(r.Context()); ok {
			return claims.RegisteredClaims.Subject
		}
		return ""
	}

	rps, burst, err := settings.RateLimit()
	if err != nil {
		return nil, fmt.Errorf("invalid rate limit: %w", err)
	}
	trustedProxies, err := settings.TrustedProxyPrefixes()
	if err != nil {
		return nil, fmt.Errorf("invalid TRUSTED_PROXIES: %w", err)
	}
	if rps <= 0 {
		logger.Warn().Msg("RATE_LIMIT_RPS=0: /query and /mcp have no per-caller rate limit")
	}

	// authChain wraps one endpoint; each call gets its own rate-limit buckets,
	// so /query and /mcp are limited separately.
	authChain := func(endpoint string, inner http.Handler) http.Handler {
		rateLimit := newRateLimit(endpoint, rps, burst, subjectKey)
		return PanicRecoveryMiddleware(
			// Resolves the client address the rate limit counts anonymous
			// callers by, believing X-Forwarded-For only from trustedProxies.
			httpmw.ClientIP(trustedProxies)(
				LoggerMiddleware(
					// Global admission first (H11): shed load BEFORE spending JWT
					// validation and before a request can queue on the DuckDB pool.
					globalLimiter.Middleware(
						limiter.AddRequestTimeout(
							jwtMiddleware.CheckJWT(
								dpopMiddleware(
									// After the JWT and DPoP checks, so a subject it keys
									// on is verified, and before the concurrency limit, so
									// a refused request holds no slot.
									rateLimit(
										concLimiter.Middleware(subjectKey)(
											authLoggerMiddleware(
												// After the JWT and DPoP checks, so only bound tokens reach it.
												// The tag grant resolver goes innermost: it is asked only
												// by the checks, about a token that passed the others.
												auth.AddClaimHandler(auth.NewEraMiddleware(eraChecker)(taggrant.Middleware(tagGrants)(inner))),
											),
										),
									),
								),
							),
						),
					),
				),
			),
		)
	}

	mcpTools, err := graph.OverrideMCPTools(graph.MCPTools)
	if err != nil {
		return nil, fmt.Errorf("couldn't build MCP tools: %w", err)
	}
	mcpHandler, err := mcpserver.New(
		newMCPExecutor(es),
		"DIMO Query", "0.1.0", "dq",
		mcpserver.WithTools(mcpTools),
		mcpserver.WithCondensedSchema(graph.CondensedSchema),
	)
	if err != nil {
		return nil, fmt.Errorf("couldn't create MCP handler: %w", err)
	}

	var readyCheck func(context.Context) error
	if duckSvc != nil {
		// Sustained NotReady exits the process (#21): liveness always passes, so a
		// query pod poisoned by the din-maintenance/inlined-data collision would
		// otherwise park Running-but-NotReady until manual deletion. The exit is
		// held while the catalog Postgres itself is unreachable (R15): a restart
		// can't fix that and would only crash-loop the fleet. The ping uses the
		// DSN the duck service attaches (the read replica for a read-only reader).
		catalogDSN := queryDuckConfig(&settings).EffectiveCatalogDSN()
		catalogDown := func(ctx context.Context) bool {
			if !pingCatalog(ctx, catalogDSN) {
				return false
			}
			logger.Warn().Dur("window", readySustainedFailureExit).
				Msg("readiness failing for the whole window but the catalog is unreachable; staying NotReady, not exiting")
			return true
		}
		// Single-flight innermost: a check hung on a blackholed catalog holds one
		// pooled DuckDB connection, never one per probe, and later probes report
		// it as a failure on time, so the exit window still runs.
		check := singleFlight(duckReadiness(duckSvc), readyProbeTimeout)
		probe := exitOnSustainedFailure(check, readySustainedFailureExit, func(err error) {
			logger.Fatal().Err(err).Dur("window", readySustainedFailureExit).
				Msg("readiness failing for the whole window; exiting so the pod supervisor restarts with a fresh DuckDB instance")
		}, catalogDown)
		// Wrap so query load can't flip a healthy pod to NotReady and cascade (CHD review).
		readyCheck = loadTolerantReadiness(probe, readyCacheTTL, readyGraceWindow)
	}

	ok = true // App now owns backendCleanup + stopMaterializer; disarm the deferred cleanup
	return &App{
		// CORS outside the chain: a browser's preflight carries no token.
		Handler:       CORS(settings.CORSOrigins())(authChain("query", gqlSrv)),
		MCPHandler:    authChain("mcp", graph.NormalizeSignalToolCalls(mcpHandler, MaxHTTPBodyBytes)),
		readyCheck:    readyCheck,
		eventService:  eventService,
		globalLimiter: globalLimiter,
		eraChecker:    eraChecker,
		tagGrants:     tagGrants,
		cleanup:       cleanup,
	}, nil
}

// Cleanup runs any cleanup logic.
func (a *App) Cleanup() {
	if a.cleanup != nil {
		a.cleanup()
	}
}

// newTagGrantResolver builds the resolver of tag grants when ORG_HOST_URL,
// DAUTH_URL, DQ_DID and DQ_KEY_FILE are set, and returns nil when none is: a
// tag grant then grants nothing. Nothing is sent to dauth or the org host
// until a token holding a tag grant reads a vehicle.
func newTagGrantResolver(settings *config.Settings, logger *zerolog.Logger) (*taggrant.Resolver, error) {
	enabled, err := settings.TagGrantsEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		logger.Info().Msg("ORG_HOST_URL, DAUTH_URL, DQ_DID and DQ_KEY_FILE unset: tag grants grant nothing")
		return nil, nil
	}
	grantTTL, refusalTTL, err := settings.TagGrantTTLs()
	if err != nil {
		return nil, err
	}
	host, err := taggrant.NewOrgHost(taggrant.OrgHostConfig{
		OrgHostURL: settings.OrgHostURL, DauthURL: settings.DauthURL, DID: settings.DID, KeyFile: settings.KeyFile,
	})
	if err != nil {
		return nil, fmt.Errorf("tag grants: %w", err)
	}
	logger.Info().Str("orgHost", settings.OrgHostURL).Str("did", settings.DID).
		Dur("grantTTL", grantTTL).Dur("refusalTTL", refusalTTL).Msg("tag grants are resolved against the org host")
	return taggrant.NewResolver(host, taggrant.Config{GrantTTL: grantTTL, RefusalTTL: refusalTTL}, logger), nil
}

func noOp(ctx context.Context, obj interface{}, next graphql.Resolver) (res interface{}, err error) {
	return next(ctx)
}

// CreateGRPCServer builds the fetch gRPC server, reusing the query backend the
// given App already opened rather than opening a second duck.Service + S3 client
// in the same process (SR-9). The App owns that backend, so there is no separate
// cleanup to return.
func CreateGRPCServer(logger *zerolog.Logger, application *App, settings config.Settings) (*grpc.Server, error) {
	rpcServer := rpc.NewServer(application.eventService)

	grpcPanic := metrics.GRPCPanicker{Logger: logger}
	interceptors := []grpc.UnaryServerInterceptor{
		// Outermost, so the logging middleware below keeps the full error and
		// callers get only the code: DuckDB, S3 and panic text stays server-side.
		rpc.MaskInternalErrors,
		metrics.GRPCMetricsAndLogMiddleware(logger),
		recovery.UnaryServerInterceptor(recovery.WithRecoveryHandler(grpcPanic.GRPCPanicRecoveryHandler)),
		// Process-wide admission (shared with the HTTP chain): the fetch port
		// had no concurrency bound at all, so blob-heavy RPC bursts queued
		// unboundedly on the DuckDB pool + Go heap (H11). After metrics so
		// rejections are observable, before auth so shed requests stay cheap.
		application.globalLimiter.UnaryInterceptor(),
		// Bound a fetch RPC that arrives with no client deadline: DuckDB cancels
		// via context, so without a deadline a pathological query runs unbounded on
		// one of the few pooled connections and can starve the replica.
		unaryDeadlineInterceptor(defaultFetchRPCTimeout),
	}
	// Authenticate the fetch port with a DIMO JWT when an issuer is configured —
	// the RPCs return any subject's raw data, so an unauthenticated port is
	// readable by any in-cluster caller. Added after metrics/recovery so auth
	// rejections are still logged and a panic in validation is contained.
	if settings.TokenExchangeIssuer != "" {
		authInterceptor, err := auth.NewGRPCFetchAuthInterceptor(
			settings.TokenExchangeIssuer, settings.TokenExchangeJWTKeySetURL, settings.Audience(), settings.FetchGRPCRequireJWT, application.eraChecker, logger)
		if err != nil {
			return nil, fmt.Errorf("creating fetch gRPC auth interceptor: %w", err)
		}
		interceptors = append(interceptors, authInterceptor)
		if application.tagGrants != nil {
			// After the auth interceptor: each RPC resolves the token's tag
			// grants for the subjects it reads.
			interceptors = append(interceptors, taggrant.UnaryInterceptor(application.tagGrants))
		}
	} else {
		logger.Warn().Msg("fetch gRPC has no JWT auth (TOKEN_EXCHANGE_ISSUER_URL unset) — relying on the network policy only")
	}
	server := grpc.NewServer(
		// Blob payloads run 4–50 MiB; the gRPC default 4 MiB send limit
		// silently truncated them once the fetch path started serving blobs
		// (CHD-22). Raise both directions to cover the largest payloads.
		grpc.MaxSendMsgSize(maxGRPCMessageBytes),
		grpc.MaxRecvMsgSize(maxGRPCMessageBytes),
		grpc.ChainUnaryInterceptor(interceptors...),
	)
	fetchgrpc.RegisterFetchServiceServer(server, rpcServer)

	return server, nil
}

// defaultFetchRPCTimeout bounds a fetch RPC that arrives without a client
// deadline. Generous (blob downloads + lake scans) but finite.
const defaultFetchRPCTimeout = 30 * time.Second

// unaryDeadlineInterceptor caps every request at d: a missing client deadline gets d,
// and a longer client deadline is clamped to d (context.WithTimeout keeps the earlier
// of the two), so DuckDB query cancellation always fires within d.
func unaryDeadlineInterceptor(d time.Duration) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		return handler(ctx, req)
	}
}

func newServer(es graphql.ExecutableSchema) *handler.Server {
	srv := handler.New(es)

	// No Websocket transport: dq has no subscriptions, so a socket would only
	// hold a connection open. No MultipartForm: the schema has no Upload.
	srv.AddTransport(transport.Options{})
	srv.AddTransport(transport.GET{})
	srv.AddTransport(transport.POST{})
	srv.Use(extension.Introspection{})
	applyQueryPolicy(srv)

	return srv
}

// newMCPExecutor is the executor behind /mcp. It runs operations on the
// schema directly, not through the HTTP server, so without the same policy
// an MCP query had no complexity limit and returned resolver errors (SQL,
// DuckDB, upstream messages) verbatim. Introspection stays off here: MCP
// clients get the schema from the server's schema tool.
func newMCPExecutor(es graphql.ExecutableSchema) mcpserver.GraphQLExecutor {
	return mcpserver.NewGQLGenExecutor(es, func(e *executor.Executor) { applyQueryPolicy(e) })
}

// queryPolicyTarget is what both the HTTP GraphQL server and the MCP
// executor expose for extensions and error presentation.
type queryPolicyTarget interface {
	Use(graphql.HandlerExtension)
	SetErrorPresenter(graphql.ErrorPresenterFunc)
	SetParserTokenLimit(int)
}

// maskRawErrors is the error masking every GraphQL entry point shares.
var maskRawErrors = errorhandler.MaskRawErrors{PassThrough: []errorhandler.PassThroughFunc{
	errorhandler.PassThroughAs[auth.UnauthorizedError](errorhandler.CodeUnauthorized),
}}

// maxQueryComplexity caps a GraphQL operation's cost on every entry point.
const maxQueryComplexity = 100

// applyQueryPolicy installs the limits, metrics and error masking every
// GraphQL entry point (HTTP and MCP) must share.
func applyQueryPolicy(t queryPolicyTarget) {
	// Bound parsing and validation before any resolver work: a token limit,
	// limits on the query's size, and a cap on the validation errors one query
	// can report.
	t.SetParserTokenLimit(maxQueryTokens)
	t.Use(querySizeLimit{})
	switch v := t.(type) {
	case *handler.Server:
		v.SetValidationRulesFn(cappedValidationRules)
	case *executor.Executor:
		v.SetDefaultRulesFn(cappedValidationRules)
	}
	t.Use(extension.FixedComplexityLimit(maxQueryComplexity))
	t.Use(gqlmetrics.Tracer{})
	// Per-root-field counts and latency; the shared Tracer above is not labelled
	// by field, so it cannot say which query is slow or how often it runs.
	t.Use(rootFieldMetrics{})
	// One signals budget per operation, so aliased signals roots share the
	// data point and response size caps.
	t.Use(signalsBudget{})
	// Raw resolver and directive errors (DuckDB, S3, upstream text) reach the
	// caller as a coded "internal server error"; coded gqlerrors pass, and so
	// does the directives' auth.UnauthorizedError, coded UNAUTHORIZED.
	t.Use(maskRawErrors)
	// A zero time resolves to null before marshalling, so a Time! field
	// nulls its parent; dq's context-form Time scalar cannot do that alone.
	t.Use(scalars.ZeroTimeIsNull{})
	t.SetErrorPresenter(errorPresenter)
}
