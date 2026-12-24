// Command org-host serves org repositories: the signed commit logs that hold
// every org's delegations, roles, tags, memberships, custody periods and
// control openings (docs/superpowers/plans/2026-09-22-org-host-plan.md).
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost"
	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/agreement"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/orgfeed"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
)

func main() {
	settingsFile := flag.String("settings", "org-host.yaml", "path to settings file")
	flag.Parse()

	log := zerolog.New(os.Stdout).With().Timestamp().Str("app", "org-host").Logger()

	cfg, err := orghost.LoadSettings(*settingsFile)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to load config")
	}
	if level, err := zerolog.ParseLevel(cfg.LogLevel); err == nil {
		zerolog.SetGlobalLevel(level)
	}

	if limit := limitMemory(); limit > 0 {
		log.Info().Int64("bytes", limit).Msg("Memory limit, from the container's")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	if cfg.Signer != "local" && cfg.Signer != "kms" {
		log.Fatal().Str("value", cfg.Signer).Msg("ORG_SIGNER must be local or kms")
	}
	// Contract 5: the host's URLs, and its ops address, are checked before
	// anything else is opened.
	if err := cfg.Validate(); err != nil {
		log.Fatal().Err(err).Msg("Bad settings")
	}

	var st store.Store
	var sealer *orghost.Sealer
	if cfg.DatabaseURL != "" {
		// Orgs registered under the local signer stay sealed under MASTER_KEY, so
		// it is required unless ORG_SIGNER=kms and the store holds no such org
		// (checked once the store is open).
		if cfg.MasterKey == "" && cfg.Signer == "local" {
			log.Fatal().Msg("MASTER_KEY is required with DATABASE_URL: org signing keys are sealed at rest")
		}
		if cfg.MasterKey != "" {
			masterKey, err := base64.StdEncoding.DecodeString(cfg.MasterKey)
			if err != nil {
				log.Fatal().Err(err).Msg("MASTER_KEY must be base64")
			}
			if sealer, err = orghost.NewSealer(masterKey); err != nil {
				log.Fatal().Err(err).Msg("Bad MASTER_KEY")
			}
		} else {
			log.Warn().Msg("No MASTER_KEY: this host runs KMS-only")
		}
		pg, err := store.NewPostgresStore(ctx, cfg.DatabaseURL, log)
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to connect to PostgreSQL")
		}
		defer func() { _ = pg.Close() }()
		st = pg
		if sealer == nil {
			has, err := pg.HasLocalOrgs(ctx)
			if err != nil {
				log.Fatal().Err(err).Msg("Failed to check for orgs with local signing keys")
			}
			if has {
				log.Fatal().Msg("MASTER_KEY is required: this host has orgs with local signing keys")
			}
		}
		log.Info().Msg("Using PostgreSQL store")
	} else {
		if sealer, err = orghost.NewEphemeralSealer(); err != nil {
			log.Fatal().Err(err).Msg("Failed to create sealer")
		}
		st = store.NewMemoryStore()
		log.Warn().Msg("Using in-memory store (no DATABASE_URL configured): org keys do not outlive this process")
	}

	if cfg.IdentityIssuer == "" || cfg.IdentityAudience == "" {
		log.Fatal().Msg("IDENTITY_ISSUER and IDENTITY_AUDIENCE are required: a token for another service must not write here")
	}
	var auth *orghost.JWKSAuthenticator
	switch {
	case cfg.IdentityJWKSURL != "":
		auth, err = orghost.NewJWKSAuthenticatorFromURL(ctx, cfg.IdentityJWKSURL, cfg.IdentityIssuer, cfg.IdentityAudience)
	case cfg.IdentityJWKS != "":
		auth, err = orghost.NewJWKSAuthenticator([]byte(cfg.IdentityJWKS), cfg.IdentityIssuer, cfg.IdentityAudience)
	default:
		log.Fatal().Msg("IDENTITY_JWKS_URL or IDENTITY_JWKS is required: writes are attributed to the identity token's sub")
	}
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to load identity keys")
	}
	// Accepted DPoP proofs are remembered in the database when there is one, so
	// every replica refuses a proof any of them accepted.
	var proofs store.ProofStore = store.NewMemoryProofs(store.DefaultMaxProofs)
	if pg, ok := st.(*store.PostgresStore); ok {
		proofs = pg
		go orghost.SweepProofs(ctx, pg, time.Minute, log)
	}
	if cfg.DPoPMaxProofsPerSubject < 0 {
		log.Fatal().Int("value", cfg.DPoPMaxProofsPerSubject).Msg("DPOP_MAX_PROOFS_PER_SUBJECT must be 0 (no limit) or more")
	}
	auth.UseProofStore(proofs, cfg.DPoPMaxProofsPerSubject, cfg.IssuerDIDs)

	// The customer nodes registered at runtime, whose dauths' tokens may call
	// /authorize. Both stores keep them.
	issuers, ok := st.(store.IssuerStore)
	if !ok {
		log.Fatal().Msg("The store keeps no issuer registry")
	}
	registry := orghost.NewIssuerRegistry(issuers, log, orghost.RegistryReloadInterval)
	if err := registry.Reload(ctx); err != nil {
		log.Fatal().Err(err).Msg("Failed to load the issuer registry")
	}
	if err := registry.RegisterMetrics(prometheus.DefaultRegisterer); err != nil {
		log.Fatal().Err(err).Msg("Failed to register the issuer registry's metrics")
	}
	auth.UseRegistry(registry)
	go registry.Run(ctx)
	log.Info().Int("registered_issuers", registry.Len()).Int("issuer_admins", len(cfg.IssuerAdminDIDs)).
		Int("node_rps", cfg.NodeRateLimitRPS).Int("node_burst", cfg.NodeRateLimitBurst).Int("all_nodes_rps", cfg.AllNodesRateLimitRPS).
		Int("authorize_concurrency", cfg.AuthorizeConcurrency).
		Msg("Registered customer nodes may call /authorize; issuer admins may change which")

	if cfg.DirectoryURL == "" {
		log.Fatal().Msg("DIRECTORY_URL is required: /authorize reads control state from the directory")
	}
	var controlTTL time.Duration
	if cfg.ControlCacheTTL != "" {
		if controlTTL, err = time.ParseDuration(cfg.ControlCacheTTL); err != nil || controlTTL <= 0 {
			log.Fatal().Str("value", cfg.ControlCacheTTL).Msg("CONTROL_CACHE_TTL must be a positive duration")
		}
	}
	if len(cfg.IssuerDIDs) == 0 {
		log.Warn().Msg("No ISSUER_DIDS configured: only registered issuers may call /authorize")
	}
	for name, v := range map[string]int{
		"REGISTER_RATE_LIMIT_PER_MINUTE":            cfg.RegisterRateLimitPerMinute,
		"REGISTER_RATE_LIMIT_PER_CALLER_PER_MINUTE": cfg.RegisterRateLimitPerCallerPerMinute,
		"ORG_REGISTER_MAX_PER_DAY":                  cfg.RegisterMaxPerDay,
		"REGISTER_ATTEMPTS_PER_CALLER_PER_MINUTE":   cfg.RegisterAttemptsPerCallerPerMinute,
	} {
		if v < 0 {
			log.Fatal().Int("value", v).Msgf("%s must be 0 (no limit) or more", name)
		}
	}
	publicURL := cfg.HostURL()
	log.Info().Str("public_url", publicURL).Int("register_per_minute", cfg.RegisterRateLimitPerMinute).
		Int("register_per_caller_per_minute", cfg.RegisterRateLimitPerCallerPerMinute).Int("register_max_per_day", cfg.RegisterMaxPerDay).
		Msg("Orgs register here only if their DID names this URL as #dimo_org_host")

	// The commit policy profiles a role may name (plan §3.2). The booking
	// profile is registered here by name; what a booking is stays with the
	// booking service (decision F).
	booking := agreement.CommitPolicy()
	policies := orghost.Policies{booking.Name: booking}

	signers, err := orghost.BuildSigners(ctx, st, sealer, orghost.SignerConfig{Signer: cfg.Signer, AliasPrefix: cfg.KMSAliasPrefix},
		func(ctx context.Context) (orghost.KMSAPI, error) {
			awsCfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(cfg.KMSRegion))
			if err != nil {
				return nil, err
			}
			return kms.NewFromConfig(awsCfg), nil
		})
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to set up org signing keys")
	}
	log.Info().Str("signer", cfg.Signer).Bool("kms_client", signers.KMS != nil).Bool("local_signer", signers.Local != nil).
		Msg("New orgs register with this signer; existing orgs keep the backend their row names")
	repo := &orghost.Repository{Store: st, Signer: signers.Signer}

	// The commit feed (spec 2026-12-02 §5): every commit goes to the
	// ORG_COVERAGE stream as the org signed it. The store is the outbox, so a
	// NATS that is down at start or later delays the feed and loses nothing.
	feed, err := cfg.Feed()
	if err != nil {
		log.Fatal().Err(err).Msg("Bad commit feed settings")
	}
	if feed != nil {
		nc, js, err := orgfeed.Connect(feed.URL, feed.Creds, "", "org-host "+feed.HostID)
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to connect to NATS")
		}
		defer func() { _ = nc.Drain() }()
		if feed.CreateStream {
			streamJS := js
			if feed.Domain != "" {
				if streamJS, err = jetstream.NewWithDomain(nc, feed.Domain); err != nil {
					log.Fatal().Err(err).Msg("Bad NATS_JS_DOMAIN")
				}
			}
			// In the background: a NATS that is down at start only delays the
			// feed, and the publisher's sweep catches up once the stream exists.
			go func() {
				err := orgfeed.EnsureStreamRetrying(ctx, streamJS, 10*time.Second, func(err error) {
					log.Warn().Err(err).Str("stream", orgfeed.Stream).Msg("Commit feed stream not created yet; retrying")
				})
				if err == nil {
					log.Info().Str("stream", orgfeed.Stream).Msg("Commit feed stream ready")
				}
			}()
		}
		publisher := &orghost.Publisher{Store: st, Sink: &orgfeed.JetStreamSink{JS: js}, HostID: feed.HostID, Sweep: feed.Sweep, Log: log}
		repo.OnAppend = publisher.Notify
		go publisher.Run(ctx)
		log.Info().Str("host_id", feed.HostID).Bool("create_stream", feed.CreateStream).Dur("sweep", feed.Sweep).
			Msg("Publishing every commit to the commit feed")
	} else {
		log.Info().Msg("No NATS_URL: commits are not published to the commit feed")
	}

	directory := client.New(cfg.DirectoryURL)
	o := options(cfg)
	o.Repo = repo
	o.Auth = auth
	o.Control = directory
	o.Documents = directory
	o.PublicURL = publicURL
	o.Registry = registry
	o.Policies = policies
	o.ControlCacheTTL = controlTTL
	o.Log = log
	app := orghost.New(o)

	go func() {
		if err := app.Listen(fmt.Sprintf(":%d", cfg.Port)); err != nil {
			log.Fatal().Err(err).Msg("Server failed")
		}
	}()
	log.Info().Int("port", cfg.Port).Msg("org-host listening")

	var ops *http.Server
	if cfg.OpsAddress != "" {
		ops = orghost.NewOpsServer(cfg.OpsAddress, prometheus.DefaultGatherer)
		go func() {
			if err := ops.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatal().Err(err).Msg("Ops server failed")
			}
		}()
		log.Info().Str("address", cfg.OpsAddress).Msg("Serving metrics")
	}

	<-ctx.Done()
	log.Info().Msg("Shutting down")
	if err := app.Shutdown(); err != nil {
		log.Error().Err(err).Msg("Server shutdown error")
	}
	if ops != nil {
		if err := ops.Close(); err != nil {
			log.Error().Err(err).Msg("Ops server shutdown error")
		}
	}
}

// options is what the settings say about the server.
func options(cfg *orghost.Settings) orghost.Options {
	return orghost.Options{
		RegisterPerMinute:                  cfg.RegisterRateLimitPerMinute,
		RegisterPerCallerPerMinute:         cfg.RegisterRateLimitPerCallerPerMinute,
		RegisterMaxPerDay:                  cfg.RegisterMaxPerDay,
		RegisterAttemptsPerCallerPerMinute: cfg.RegisterAttemptsPerCallerPerMinute,
		Issuers:                            cfg.IssuerDIDs,
		Admins:                             cfg.AdminDIDs,
		FeedReaders:                        cfg.FeedReaderDIDs,
		IssuerAdmins:                       cfg.IssuerAdminDIDs,
		StaticIssuer:                       cfg.IdentityIssuer,
		NodeRatePerSecond:                  cfg.NodeRateLimitRPS,
		NodeBurst:                          cfg.NodeRateLimitBurst,
		AllNodesRatePerSecond:              cfg.AllNodesRateLimitRPS,
		AuthorizeConcurrency:               cfg.AuthorizeConcurrency,
		PageSize:                           cfg.PageSize,
	}
}
