// dauth is DIMO's identity and access token service. One binary serves two
// surfaces on one host (e.g. dauth.dimo.zone), routed by path prefix:
//
//   - /signin    a DID signs a challenge with a key its DID document lists
//     and gets a short-lived RS256 identity token whose sub is
//     the DID. The org host accepts these as member identity.
//   - /exchange  (optional: off when ORG_HOST_URL is unset) swaps an identity token plus a DPoP proof for an access
//     token scoped to one vehicle, after the org host has evaluated
//     the named delegation for that caller.
//
// Each surface signs with its own keyset and publishes its own JWKS + OIDC
// discovery under its prefix (/signin/keys, /exchange/keys); their iss claims
// stay distinct.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/DIMO-Network/node-services/dauth/internal/exchange"
	"github.com/DIMO-Network/node-services/dauth/internal/keyset"
	"github.com/DIMO-Network/node-services/dauth/internal/oidc"
	"github.com/DIMO-Network/node-services/dauth/internal/ops"
	"github.com/DIMO-Network/node-services/dauth/internal/signin/config"
	"github.com/DIMO-Network/node-services/dauth/internal/signin/nonce"
	"github.com/DIMO-Network/node-services/dauth/internal/signin/server"
	"github.com/DIMO-Network/node-services/dauth/internal/signin/token"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	idprofile "github.com/DIMO-Network/node-services/did-directory/pkg/identity"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
)

// maxOutstandingChallenges bounds the in-memory nonce store. One challenge was
// measured at about 1.3 KB held in the store; the per-client budget's links
// add about 130 B (measured 791 B before and 920 B after on a typical
// challenge), so about 1.45 KB. The chart limits the pod to 256 MiB
// (values.yaml and values-prod.yaml), and 50,000 challenges ≈ 72 MB (69 MiB)
// when full, a little over a quarter of that. Each client holds at most
// nonce.MaxPerClient (32), so a flood from fewer than about 1,560 addresses
// (50,000 / 32) cannot fill the store. Above that, a new challenge displaces
// the oldest one of the address holding the most: usually a flooding
// address, but once a flood is spread thin, an address many users share (a
// NAT) can hold the most and lose first. Revisit this if the chart's memory
// limit changes.
const maxOutstandingChallenges = 50_000

// selfTokenTTL is the lifetime of the identity token dauth mints for itself
// to call the org host with; it is renewed before it runs out.
const selfTokenTTL = 5 * time.Minute

func main() {
	log := zerolog.New(os.Stdout).With().Timestamp().Str("app", "dauth").Logger()
	if err := run(log); err != nil {
		log.Fatal().Err(err).Msg("dauth exited with error")
	}
}

func run(log zerolog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	exchangeCfg, err := exchange.Load()
	if err != nil {
		return fmt.Errorf("loading exchange config: %w", err)
	}
	if level, err := zerolog.ParseLevel(cfg.LogLevel); err == nil {
		zerolog.SetGlobalLevel(level)
	}
	zerolog.DefaultContextLogger = &log

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// --- Sign-in (/signin) surface -------------------------------------------
	signinKeys, err := keyset.Load(cfg.SigningKeys)
	if err != nil {
		return err
	}
	issuer := token.NewIssuer(token.Config{Keys: signinKeys, Issuer: cfg.Issuer, Audience: cfg.Audience, TTL: cfg.TokenTTL, ApproveTTL: cfg.ApproveTTL})
	signinHandler, err := buildSignin(ctx, cfg, relyingParties(cfg, exchangeCfg), signinKeys, issuer, log)
	if err != nil {
		return err
	}

	// --- Exchange (/exchange) surface ----------------------------------------
	exchangeSurface, err := setupExchange(cfg, exchangeCfg, signinKeys, issuer, log)
	if err != nil {
		return err
	}

	// --- Compose one public handler ------------------------------------------
	publicHandler := httpmw.Recover(log)(newPublicHandler(signinHandler, exchangeSurface))

	publicSrv := newPublicServer(cfg.HTTPAddr, publicHandler)
	opsSrv := ops.NewServer(ops.Config{Addr: cfg.OpsAddr, EnablePprof: exchangeCfg.EnablePprof})

	group, gctx := errgroup.WithContext(ctx)
	group.Go(func() error { return serveHTTP(gctx, publicSrv, log) })
	group.Go(func() error { return serveHTTP(gctx, opsSrv, log) })

	startup := log.Info().
		Str("http", cfg.HTTPAddr).Str("ops", cfg.OpsAddr).
		Str("public_base_url", cfg.PublicBaseURL).Str("directory", cfg.DirectoryURL).
		Str("signin_issuer", cfg.Issuer).Str("signin_active_kid", signinKeys.ActiveKID()).
		Strs("signin_cors_origins", cfg.CORSOrigins).Int("signin_rate_limit_per_second", cfg.RateLimitPerSecond).
		Strs("signin_trusted_proxies", prefixStrings(cfg.TrustedProxies)).
		Bool("exchange_enabled", exchangeCfg.Enabled())
	if exchangeCfg.Enabled() {
		startup = startup.Str("exchange_issuer", exchangeCfg.Issuer).Str("org_host", exchangeCfg.OrgHostURL).Str("dauth_did", exchangeCfg.DauthDID).
			Strs("exchange_cors_origins", exchangeCfg.CORSOrigins).
			Float64("exchange_rate_limit_per_second", exchangeCfg.RateLimit.PerSecond).Int("exchange_rate_limit_burst", exchangeCfg.RateLimit.Burst)
	}
	startup.Msg("dauth started")
	return group.Wait()
}

// setupExchange builds the /exchange surface, or returns nil when it is
// disabled (ORG_HOST_URL unset). The exchange validates the inbound identity
// token against the /signin keyset in-process, and calls the org host as its
// own DID with a token from the same issuer. Its signing keys must differ from
// the /signin keys.
func setupExchange(cfg config.Config, ecfg exchange.Config, signinKeys *keyset.KeySet, issuer *token.Issuer, log zerolog.Logger) (*exchange.Surface, error) {
	if !ecfg.Enabled() {
		log.Info().Msg("exchange disabled: ORG_HOST_URL not set")
		return nil, nil
	}
	exchangeKeys, err := keyset.Load(ecfg.SigningKeys)
	if err != nil {
		return nil, fmt.Errorf("failed to load exchange signing keys: %w", err)
	}
	if err := checkKeysDistinct(signinKeys, exchangeKeys); err != nil {
		return nil, err
	}
	signinJWKS, err := signinKeys.JWKS()
	if err != nil {
		return nil, err
	}
	identity, err := exchange.NewIdentityVerifier(signinJWKS, cfg.Issuer, cfg.PublicBaseURL+"/exchange")
	if err != nil {
		return nil, err
	}
	surface, err := buildExchange(cfg, ecfg, exchangeKeys, issuer, identity, log)
	if err != nil {
		return nil, fmt.Errorf("building exchange surface: %w", err)
	}
	return &surface, nil
}

// newPublicHandler mounts both surfaces on one mux. A nil exchange (disabled)
// leaves /exchange and everything under it unrouted, so they answer 404.
func newPublicHandler(signin http.Handler, ex *exchange.Surface) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", healthCheck)
	mux.Handle("/signin/", http.StripPrefix("/signin", signin))
	if ex != nil {
		mux.Handle("POST /exchange", ex.Exchange)
		// A browser's preflight: the surface answers it for EXCHANGE_CORS_ORIGINS.
		mux.Handle("OPTIONS /exchange", ex.Exchange)
		mux.Handle("/exchange/", http.StripPrefix("/exchange", ex.WellKnown))
	}
	return mux
}

// buildSignin constructs the sign-in surface handler from an already-loaded
// keyset and issuer.
func buildSignin(ctx context.Context, cfg config.Config, audiences []string, keys *keyset.KeySet, issuer *token.Issuer, log zerolog.Logger) (http.Handler, error) {
	store, err := newStore(ctx, cfg, log)
	if err != nil {
		return nil, err
	}

	handlers := &server.Handlers{
		Store:            store,
		Verifier:         newDIDVerifier(cfg.DirectoryURL),
		Issuer:           issuer,
		Domain:           cfg.Domain,
		ChallengeTTL:     cfg.ChallengeTTL,
		AllowedAudiences: audiences,
		RelayAudience:    cfg.RelayAudience,
		RelayDIDs:        cfg.RelayDIDs,
		DPoP:             newDPoPVerifier(),
		TokenURL:         cfg.PublicBaseURL + "/signin/token",
		Log:              log,
	}

	wellKnown, err := oidc.NewWellKnown(oidc.Config{
		Issuer:  cfg.Issuer,
		JWKSURI: cfg.PublicBaseURL + "/signin/keys",
		Keys:    keys,
	})
	if err != nil {
		return nil, err
	}
	return server.NewHandler(server.Config{
		Handlers:           handlers,
		WellKnown:          wellKnown,
		CORSOrigins:        cfg.CORSOrigins,
		RateLimitPerSecond: cfg.RateLimitPerSecond,
		TrustedProxies:     cfg.TrustedProxies,
	}), nil
}

// checkKeysDistinct fails when a sign-in signing key is also an /exchange
// signing key. Separate keysets are the boundary between the two surfaces: a
// token of one kind must never verify against the other surface's JWKS. Keys
// are compared by RFC 7638 thumbprint.
func checkKeysDistinct(signinKeys, exchangeKeys *keyset.KeySet) error {
	used := map[string]bool{}
	for _, kid := range exchangeKeys.KIDs() {
		used[kid] = true
	}
	for _, kid := range signinKeys.KIDs() {
		if used[kid] {
			return fmt.Errorf("sign-in signing key %s is also an /exchange signing key; each surface needs its own keys", kid)
		}
	}
	return nil
}

// buildExchange constructs the exchange surface from an already-loaded keyset.
// dauth's own identity for the org host is a sign-in token for DAUTH_DID,
// minted here and renewed a minute before it expires.
func buildExchange(cfg config.Config, ecfg exchange.Config, keys *keyset.KeySet, issuer *token.Issuer, identity *exchange.IdentityVerifier, log zerolog.Logger) (exchange.Surface, error) {
	wellKnown, err := oidc.NewWellKnown(oidc.Config{
		Issuer:          ecfg.Issuer,
		JWKSURI:         cfg.PublicBaseURL + "/exchange/keys",
		Keys:            keys,
		ClaimsSupported: []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "grants"},
	})
	if err != nil {
		return exchange.Surface{}, err
	}

	// dauth's own token only asks the host questions, and is bound to a key
	// that never leaves this process.
	selfKey, err := dpop.GenerateKey()
	if err != nil {
		return exchange.Surface{}, err
	}
	var mu sync.Mutex
	var selfToken string
	var selfExp time.Time
	self := func(context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if selfToken != "" && time.Now().Before(selfExp.Add(-time.Minute)) {
			return selfToken, nil
		}
		tok, exp, err := issuer.IssueFor(token.Request{
			DID: ecfg.DauthDID, Audience: []string{ecfg.OrgHostURL}, Scopes: []string{idprofile.ScopeRead}, JKT: selfKey.Thumbprint(),
		}, selfTokenTTL)
		if err != nil {
			return "", err
		}
		selfToken, selfExp = tok, exp
		return selfToken, nil
	}

	exchangeURL := cfg.PublicBaseURL + "/exchange"
	h := &exchange.Handler{
		Config: ecfg,
		Keys:   keys,
		Host: &exchange.OrgHost{
			BaseURL:  ecfg.OrgHostURL,
			Identity: self,
			Key:      selfKey,
			HTTP:     &http.Client{Timeout: ecfg.OrgHostTimeout},
		},
		Assertions:  newAssertionVerifier(newDIDVerifier(cfg.DirectoryURL), exchangeURL),
		DPoP:        newDPoPVerifier(),
		ExchangeURL: exchangeURL,
		Log:         log,
	}
	return exchange.NewSurface(h, identity, wellKnown, ecfg.CORSOrigins, ecfg.RateLimit), nil
}

// newDIDVerifier checks signatures against the keys DID documents in the
// directory at directoryURL list. Both surfaces use one: /signin for the
// member's key, /exchange for an app's client assertion.
func newDIDVerifier(directoryURL string) *server.Verifier {
	return &server.Verifier{Directory: &server.DirectoryClient{Client: client.New(directoryURL)}}
}

// newAssertionVerifier checks /exchange client assertions addressed to
// audience. Only ErrDirectory (no answer, a timeout, 408, 429, a 5xx) makes
// the exchange answer 503 and the client retry; a DID the directory does not
// hold (404) or will never serve (400, 410, 422) is an invalid client.
func newAssertionVerifier(keys exchange.KeyVerifier, audience string) *exchange.AssertionVerifier {
	return &exchange.AssertionVerifier{
		Keys:          keys,
		Audience:      audience,
		IsUnavailable: func(err error) bool { return errors.Is(err, server.ErrDirectory) },
	}
}

// relyingParties is the static audiences a sign-in may ask for: those configured,
// plus, when the exchange is enabled, the two dauth itself knows need identity
// tokens of their own, the exchange and the org host. Each checks aud, so a token is only ever good
// where its holder asked for it to be. A sign-in may also name one app DID, which
// is checked against the directory instead (server.Handlers.Challenge).
func relyingParties(cfg config.Config, ecfg exchange.Config) []string {
	aud := slices.Clone(cfg.AllowedAudiences)
	if ecfg.Enabled() {
		aud = append(aud, cfg.PublicBaseURL+"/exchange", ecfg.OrgHostURL)
	}
	return aud
}

func prefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p.String()
	}
	return out
}

func healthCheck(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"data":"Server is up and running"}`))
}

// newStore builds the challenge store. With a Postgres DSN configured it
// returns a shared, replica-safe store (and opens a connection pool closed when
// ctx is cancelled); otherwise it returns the in-memory store, which requires a
// single replica.
func newStore(ctx context.Context, cfg config.Config, log zerolog.Logger) (nonce.Store, error) {
	if !cfg.UsePostgres() {
		log.Warn().Msg("DATABASE_URL not set; using in-memory challenge store (dauth must run a single replica)")
		return nonce.NewMemory(ctx, maxOutstandingChallenges), nil
	}

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("opening challenge database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connecting to challenge database: %w", err)
	}
	// The pool lives for the process; release it on shutdown.
	go func() {
		<-ctx.Done()
		pool.Close()
	}()

	store, err := nonce.NewPostgres(ctx, pool, log)
	if err != nil {
		return nil, err
	}
	cc := pool.Config().ConnConfig
	log.Info().Str("db_host", cc.Host).Str("db_name", cc.Database).
		Msg("using Postgres challenge store")
	return store, nil
}

// serveHTTP runs srv until ctx cancels, then shuts it down gracefully.
func serveHTTP(ctx context.Context, srv *http.Server, log zerolog.Logger) error {
	errCh := make(chan error, 1)
	go func() {
		err := srv.ListenAndServe()
		if !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Warn().Err(err).Str("addr", srv.Addr).Msg("graceful shutdown failed")
		}
		return nil
	}
}

// dpopReplayEntries caps each surface's DPoP replay cache. did-directory's
// default (dpop.DefaultMaxReplayEntries, 1,000,000 entries, about 157 MiB) is
// more than dauth's 256Mi pod holds next to a full nonce store (about 72 MB),
// so /signin and /exchange each keep at most this many unexpired proofs, about
// 24 MiB apiece. A full cache refuses new proofs until entries expire.
const dpopReplayEntries = 150_000

func newDPoPVerifier() *dpop.Verifier {
	v := dpop.NewVerifier()
	v.MaxReplayEntries = dpopReplayEntries
	return v
}

// newPublicServer is the public listener with every timeout set.
// ReadHeaderTimeout alone leaves the body unbounded: a client that trickles a
// request body would hold a goroutine and a socket forever.
func newPublicServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}
