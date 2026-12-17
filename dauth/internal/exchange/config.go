package exchange

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/dauth/internal/envx"
	"github.com/DIMO-Network/node-services/internal/httpmw"
)

// Config is the exchange surface's configuration.
type Config struct {
	// Issuer is the iss claim of access tokens (e.g.
	// https://dauth.dimo.zone/exchange). Required.
	Issuer string
	// Audience is the default aud of access tokens: the services that accept
	// them. EXCHANGE_AUDIENCE, comma-separated; defaults to "dq".
	Audience []string
	// SigningKeys are the PEM RSA keys, EXCHANGE_SIGNING_KEY_1... in priority
	// order. Required.
	SigningKeys []string

	// OrgHostURL is the org host whose /authorize decides what a caller may
	// do (plan §1 decision A). Unset disables /exchange; see Enabled.
	OrgHostURL string
	// OrgHostTimeout bounds one /authorize call. ORG_HOST_TIMEOUT, default 10s.
	OrgHostTimeout time.Duration
	// DauthDID is the DID dauth presents to the org host, which lists it in
	// ISSUER_DIDS. Required.
	DauthDID string

	// LiveTTL and HistoricalTTL are the access token lifetimes (spec §11.1):
	// 5 minutes when the token carries any live ability, 2 hours otherwise.
	LiveTTL       time.Duration
	HistoricalTTL time.Duration

	// EnablePprof exposes /debug/pprof on the ops server.
	EnablePprof bool
	// CORSOrigins are the browser origins allowed to call POST /exchange
	// (EXCHANGE_CORS_ORIGINS, comma-separated, as SIGNIN_CORS_ORIGINS). Empty
	// sends no CORS headers: /exchange is then server-to-server only.
	CORSOrigins []string
	// RateLimit limits POST /exchange per authenticated caller (the identity
	// token's DID): EXCHANGE_RATE_LIMIT_PER_SECOND requests a second, default
	// 10, with bursts of EXCHANGE_RATE_LIMIT_BURST, default 50 (a login
	// exchanging for every car at once). "0" requests a second turns it off.
	RateLimit httpmw.RateLimit
}

// Exchange rate limit defaults, per caller DID.
const (
	defaultExchangeRatePerSecond = 10
	defaultExchangeRateBurst     = 50
)

// Enabled reports whether the /exchange surface runs. It does exactly when an
// org host is configured: without one there is nobody to ask what a caller may
// do, so dauth serves /signin alone.
func (c Config) Enabled() bool { return c.OrgHostURL != "" }

// Load reads Config from the environment. ORG_HOST_URL unset means /exchange is
// disabled: Load returns a Config with Enabled() false (only EnablePprof set,
// as it belongs to the ops server) and no error, and ignores every other
// exchange variable. With ORG_HOST_URL set, EXCHANGE_ISSUER, DAUTH_DID and a
// signing key are all required, and a missing or malformed one is an error.
func Load() (Config, error) {
	c := Config{
		Issuer:      os.Getenv("EXCHANGE_ISSUER"),
		Audience:    envx.List(envx.String("EXCHANGE_AUDIENCE", "dq")),
		OrgHostURL:  os.Getenv("ORG_HOST_URL"),
		DauthDID:    os.Getenv("DAUTH_DID"),
		EnablePprof: envx.String("ENABLE_PPROF", "false") == "true",
		CORSOrigins: envx.List(os.Getenv("EXCHANGE_CORS_ORIGINS")),
	}
	if c.OrgHostURL == "" {
		return Config{EnablePprof: c.EnablePprof}, nil
	}
	rps, burst, err := httpmw.ParseRateLimit(os.Getenv("EXCHANGE_RATE_LIMIT_PER_SECOND"), os.Getenv("EXCHANGE_RATE_LIMIT_BURST"),
		defaultExchangeRatePerSecond, defaultExchangeRateBurst)
	if err != nil {
		return c, fmt.Errorf("EXCHANGE_RATE_LIMIT_*: %w", err)
	}
	c.RateLimit = httpmw.RateLimit{PerSecond: rps, Burst: burst}
	if c.Issuer == "" {
		return c, errors.New("EXCHANGE_ISSUER is required (e.g. https://dauth.dimo.zone/exchange)")
	}
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return c, fmt.Errorf("EXCHANGE_ISSUER must be an absolute URL, got %q", c.Issuer)
	}
	c.Issuer = strings.TrimRight(c.Issuer, "/")

	if u, err := url.Parse(c.OrgHostURL); err != nil || u.Scheme == "" || u.Host == "" {
		return c, fmt.Errorf("ORG_HOST_URL must be an absolute URL, got %q", c.OrgHostURL)
	}
	c.OrgHostURL = strings.TrimRight(c.OrgHostURL, "/")
	for _, o := range c.CORSOrigins {
		if !isOrigin(o) {
			return c, fmt.Errorf("EXCHANGE_CORS_ORIGINS entries must be lowercase scheme://host[:port] with no path, trailing slash or wildcard, as a browser sends Origin; got %q", o)
		}
	}

	if !strings.HasPrefix(c.DauthDID, "did:") || len(c.DauthDID) == len("did:") {
		return c, errors.New("DAUTH_DID is required: the DID dauth presents to the org host")
	}

	if c.OrgHostTimeout, err = envx.Duration("ORG_HOST_TIMEOUT", 10*time.Second); err != nil {
		return c, err
	}
	if c.LiveTTL, err = envx.Duration("EXCHANGE_LIVE_TTL", 5*time.Minute); err != nil {
		return c, err
	}
	if c.HistoricalTTL, err = envx.Duration("EXCHANGE_HISTORICAL_TTL", 2*time.Hour); err != nil {
		return c, err
	}

	c.SigningKeys = envx.Numbered("EXCHANGE_SIGNING_KEY_")
	if len(c.SigningKeys) == 0 {
		return c, errors.New("at least one signing key is required (EXCHANGE_SIGNING_KEY_1, EXCHANGE_SIGNING_KEY_2, ...)")
	}
	return c, nil
}

// isOrigin reports whether o is exactly what a browser sends as Origin:
// lowercase scheme://host[:port], no default port, path or wildcard. The same
// rule as SIGNIN_CORS_ORIGINS.
func isOrigin(o string) bool {
	if o != strings.ToLower(o) || strings.Contains(o, "*") {
		return false
	}
	u, err := url.Parse(o)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	if port := u.Port(); (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return false
	}
	return o == u.Scheme+"://"+u.Host
}
