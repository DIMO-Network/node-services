package orghost

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/orgfeed"
	"gopkg.in/yaml.v3"
)

// Settings configures the org host. Environment variables override the YAML
// file, as for the directory.
type Settings struct {
	Port        int    `yaml:"PORT"`
	DatabaseURL string `yaml:"DATABASE_URL"`
	LogLevel    string `yaml:"LOG_LEVEL"`
	// MasterKey seals org signing keys at rest, base64 of 32 bytes. Required
	// with DATABASE_URL; the in-memory store runs under an ephemeral key.
	MasterKey string `yaml:"MASTER_KEY"`
	// Signer picks where new orgs' #dimo_org keys live: "local" (sealed under
	// MASTER_KEY, the default) or "kms". Orgs already registered keep the backend
	// their row names, whatever this says.
	Signer string `yaml:"ORG_SIGNER"`
	// KMSRegion is the AWS region of the KMS keys; empty uses the SDK default.
	KMSRegion string `yaml:"KMS_REGION"`
	// KMSAliasPrefix prefixes each org key's alias; it must start with "alias/".
	// Give each environment its own (alias/dimo-org/prod/): the rest of the
	// alias is derived from the org DID alone.
	KMSAliasPrefix string `yaml:"KMS_ALIAS_PREFIX"`
	// IdentityJWKSURL is where the identity token issuer publishes its signing
	// keys; IdentityJWKS is the same key set given inline, for development.
	IdentityJWKSURL string `yaml:"IDENTITY_JWKS_URL"`
	IdentityJWKS    string `yaml:"IDENTITY_JWKS"`
	// IdentityIssuer is the iss claim identity tokens must carry, and
	// IdentityAudience a value their aud must contain: this host's own public
	// URL, which is what a member asks dauth for when signing in to write here.
	// Both are required.
	IdentityIssuer   string `yaml:"IDENTITY_ISSUER"`
	IdentityAudience string `yaml:"IDENTITY_AUDIENCE"`
	// PublicURL is this host's own URL, which an org's DID must publish as its
	// #dimo_org_host for the org to register here. Empty means
	// IdentityAudience, which is the same URL unless tokens name the host by
	// another one. See HostURL.
	PublicURL string `yaml:"PUBLIC_URL"`
	// RegisterRateLimitPerMinute bounds registers host-wide in any rolling
	// minute, since under KMS each one makes a billable key; 0 disables it.
	RegisterRateLimitPerMinute int `yaml:"REGISTER_RATE_LIMIT_PER_MINUTE"`
	// RegisterRateLimitPerCallerPerMinute bounds one caller's registers in any
	// rolling minute, so no single DID can spend the host-wide minute; 0
	// disables it.
	RegisterRateLimitPerCallerPerMinute int `yaml:"REGISTER_RATE_LIMIT_PER_CALLER_PER_MINUTE"`
	// RegisterMaxPerDay caps the orgs this host (every replica sharing its
	// database) creates in any rolling 24 hours. Past it registers are refused
	// and the host logs at error level, which is the alarm to page on. 0
	// disables it.
	RegisterMaxPerDay int `yaml:"ORG_REGISTER_MAX_PER_DAY"`
	// RegisterAttemptsPerCallerPerMinute bounds every register attempt by one
	// caller DID in any rolling minute, ahead of the DID resolve each attempt
	// makes, so a signed-in DID cannot make the host resolve at request rate.
	// It is separate from the key budget and only ever slows that caller. 0
	// disables it.
	RegisterAttemptsPerCallerPerMinute int `yaml:"REGISTER_ATTEMPTS_PER_CALLER_PER_MINUTE"`
	// DPoPMaxProofsPerSubject bounds how many live DPoP proofs one caller DID
	// may hold (a proof lives six minutes), so one signed-in DID cannot fill
	// the proof store for everyone; past it that caller gets 429, but for as
	// many more requests that only take access back. ISSUER_DIDS are not
	// bounded; registered issuers' DIDs are, per node. 0 disables it.
	DPoPMaxProofsPerSubject int `yaml:"DPOP_MAX_PROOFS_PER_SUBJECT"`
	// DirectoryURL is the DID directory, for control state (plan §3.3).
	DirectoryURL string `yaml:"DIRECTORY_URL"`
	// IssuerDIDs are the DIDs that may call POST /authorize: dauth's.
	IssuerDIDs []string `yaml:"ISSUER_DIDS"`
	// AdminDIDs are the DIDs that may set party attributes (decision E).
	AdminDIDs []string `yaml:"ADMIN_DIDS"`
	// IssuerAdminDIDs are the DIDs that may read and change the issuer
	// registry, the customer nodes whose dauths this host trusts: node-control's.
	// They are not AdminDIDs: neither list may do what the other may. Empty
	// means nobody may; nodes already registered are still trusted.
	IssuerAdminDIDs []string `yaml:"ISSUER_ADMIN_DIDS"`
	// NodeRateLimitRPS and NodeRateLimitBurst limit how fast each registered
	// node may call POST /authorize, on each replica. AllNodesRateLimitRPS is
	// the limit for all of them together, with bursts of twice that: keep it at
	// half the directory's RATE_LIMIT_RPS or less, since each of those requests
	// may read the directory. None can be turned off. ISSUER_DIDS are not
	// limited.
	NodeRateLimitRPS     int `yaml:"NODE_RATE_LIMIT_RPS"`
	NodeRateLimitBurst   int `yaml:"NODE_RATE_LIMIT_BURST"`
	AllNodesRateLimitRPS int `yaml:"ALL_NODES_RATE_LIMIT_RPS"`
	// AuthorizeConcurrency is how many questions to POST /authorize each replica
	// answers at once for one asker, which is a registered node, or one caller of
	// ISSUER_DIDS. The others wait up to 2 s, and costly ones for a turn of their own.
	// It can't be turned off.
	AuthorizeConcurrency int `yaml:"AUTHORIZE_CONCURRENCY"`
	// OpsAddress is where Prometheus metrics are served, host:port on a port
	// other than Port; empty serves none.
	OpsAddress string `yaml:"OPS_ADDRESS"`
	// PageSize bounds list and log responses.
	PageSize int `yaml:"PAGE_SIZE"`
	// ControlCacheTTL is how long a vehicle's control state read from the
	// directory is served before it is fetched again (a Go duration such as
	// 30s); empty means DefaultControlCacheTTL. A demo against a directory on
	// the same machine sets it low so a transfer shows at once.
	ControlCacheTTL string `yaml:"CONTROL_CACHE_TTL"`

	// The commit feed (spec 2026-12-02 §5). NATSURL turns it on: every commit
	// is published to the ORG_COVERAGE stream. In DIMO's cloud and on a node
	// it is the local NATS; a self-hosted host dials DIMO's hub directly, with
	// NATSCreds for an account that may publish only under its FeedHostID.
	NATSURL   string `yaml:"NATS_URL"`
	NATSCreds string `yaml:"NATS_CREDS"`
	// NATSDomain is the JetStream domain the stream lives in, when it is not
	// the local one (the hub's, from a node). Only stream creation needs it.
	NATSDomain string `yaml:"NATS_JS_DOMAIN"`
	// FeedHostID names this host in subjects: coverage.<id>.<org>.<collection>.
	FeedHostID string `yaml:"FEED_HOST_ID"`
	// FeedCreateStream creates or updates the stream at start: for the hub's
	// own host and a single install, never for a self-hosted host.
	FeedCreateStream bool `yaml:"FEED_CREATE_STREAM"`
	// FeedSweepInterval is how often every org is checked for commits not yet
	// published (a Go duration); empty means DefaultFeedSweep.
	FeedSweepInterval string `yaml:"FEED_SWEEP_INTERVAL"`
	// FeedReaderDIDs may read any org's commit log here, to fill feed
	// followers' gaps (orgfeed.HostSource).
	FeedReaderDIDs []string `yaml:"FEED_READER_DIDS"`
}

// FeedSettings is the commit feed's configuration, checked.
type FeedSettings struct {
	URL, Creds, Domain, HostID string
	CreateStream               bool
	Sweep                      time.Duration
}

// Feed returns the commit feed's settings, or nil when NATS_URL is not set.
func (s *Settings) Feed() (*FeedSettings, error) {
	if s.NATSURL == "" {
		return nil, nil
	}
	if _, err := orgfeed.HostSubjects(s.FeedHostID); err != nil {
		return nil, fmt.Errorf("FEED_HOST_ID is required with NATS_URL: %w", err)
	}
	f := &FeedSettings{URL: s.NATSURL, Creds: s.NATSCreds, Domain: s.NATSDomain, HostID: s.FeedHostID,
		CreateStream: s.FeedCreateStream, Sweep: DefaultFeedSweep}
	if s.FeedSweepInterval != "" {
		d, err := time.ParseDuration(s.FeedSweepInterval)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("FEED_SWEEP_INTERVAL must be a positive duration: %q", s.FeedSweepInterval)
		}
		f.Sweep = d
	}
	return f, nil
}

// LoadSettings reads path, then applies environment overrides.
func LoadSettings(path string) (*Settings, error) {
	s := &Settings{Port: 8081, LogLevel: "info", PageSize: 100, Signer: "local", KMSAliasPrefix: "alias/dimo-org/",
		RegisterRateLimitPerMinute: 10, RegisterRateLimitPerCallerPerMinute: 3, RegisterMaxPerDay: 200, RegisterAttemptsPerCallerPerMinute: 30,
		DPoPMaxProofsPerSubject: DefaultProofsPerSubject,
		NodeRateLimitRPS:        DefaultNodeRatePerSecond, NodeRateLimitBurst: DefaultNodeBurst, AllNodesRateLimitRPS: DefaultAllNodesRatePerSecond,
		AuthorizeConcurrency: DefaultAuthorizeConcurrency}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, s); err != nil {
			return nil, err
		}
	}
	env := func(name string, dst *string) {
		if v := os.Getenv(name); v != "" {
			*dst = v
		}
	}
	env("DATABASE_URL", &s.DatabaseURL)
	env("LOG_LEVEL", &s.LogLevel)
	env("MASTER_KEY", &s.MasterKey)
	env("ORG_SIGNER", &s.Signer)
	env("KMS_REGION", &s.KMSRegion)
	env("KMS_ALIAS_PREFIX", &s.KMSAliasPrefix)
	env("IDENTITY_JWKS_URL", &s.IdentityJWKSURL)
	env("IDENTITY_JWKS", &s.IdentityJWKS)
	env("IDENTITY_ISSUER", &s.IdentityIssuer)
	env("IDENTITY_AUDIENCE", &s.IdentityAudience)
	env("PUBLIC_URL", &s.PublicURL)
	env("DIRECTORY_URL", &s.DirectoryURL)
	env("OPS_ADDRESS", &s.OpsAddress)
	env("CONTROL_CACHE_TTL", &s.ControlCacheTTL)
	env("NATS_URL", &s.NATSURL)
	env("NATS_CREDS", &s.NATSCreds)
	env("NATS_JS_DOMAIN", &s.NATSDomain)
	env("FEED_HOST_ID", &s.FeedHostID)
	env("FEED_SWEEP_INTERVAL", &s.FeedSweepInterval)
	if v := os.Getenv("FEED_CREATE_STREAM"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("FEED_CREATE_STREAM must be true or false, not %q", v)
		}
		s.FeedCreateStream = b
	}
	if v := os.Getenv("FEED_READER_DIDS"); v != "" {
		s.FeedReaderDIDs = splitList(v)
	}
	// Comma-separated in the environment.
	if v := os.Getenv("ISSUER_DIDS"); v != "" {
		s.IssuerDIDs = splitList(v)
	}
	if v := os.Getenv("ADMIN_DIDS"); v != "" {
		s.AdminDIDs = splitList(v)
	}
	if v := os.Getenv("ISSUER_ADMIN_DIDS"); v != "" {
		s.IssuerAdminDIDs = splitList(v)
	}
	if v := os.Getenv("PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			s.Port = p
		}
	}
	if v := os.Getenv("PAGE_SIZE"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			s.PageSize = p
		}
	}
	envInt := func(name string, dst *int) {
		if v := os.Getenv(name); v != "" {
			if p, err := strconv.Atoi(v); err == nil {
				*dst = p
			}
		}
	}
	envInt("REGISTER_RATE_LIMIT_PER_MINUTE", &s.RegisterRateLimitPerMinute)
	envInt("REGISTER_RATE_LIMIT_PER_CALLER_PER_MINUTE", &s.RegisterRateLimitPerCallerPerMinute)
	envInt("ORG_REGISTER_MAX_PER_DAY", &s.RegisterMaxPerDay)
	envInt("REGISTER_ATTEMPTS_PER_CALLER_PER_MINUTE", &s.RegisterAttemptsPerCallerPerMinute)
	envInt("DPOP_MAX_PROOFS_PER_SUBJECT", &s.DPoPMaxProofsPerSubject)
	// These protect everyone else, so a value that would lift one, or that
	// cannot be read, is an error and not the default.
	for _, l := range []struct {
		name string
		dst  *int
	}{
		{"NODE_RATE_LIMIT_RPS", &s.NodeRateLimitRPS}, {"NODE_RATE_LIMIT_BURST", &s.NodeRateLimitBurst},
		{"ALL_NODES_RATE_LIMIT_RPS", &s.AllNodesRateLimitRPS}, {"AUTHORIZE_CONCURRENCY", &s.AuthorizeConcurrency},
	} {
		if v := os.Getenv(l.name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Errorf("%s must be a whole number, not %q", l.name, v)
			}
			*l.dst = n
		}
		if *l.dst < 1 {
			return nil, fmt.Errorf("%s must be 1 or more: this limit can't be turned off", l.name)
		}
	}
	return s, nil
}

// HostURL is the URL an org's #dimo_org_host must name: PublicURL, else
// IdentityAudience, normalised (parseHostURL).
func (s *Settings) HostURL() string {
	u := s.PublicURL
	if u == "" {
		u = s.IdentityAudience
	}
	return normalHostURL(u)
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Validate checks the URLs the host is named by (contract 5). IDENTITY_AUDIENCE
// and PUBLIC_URL must be plain http(s) URLs, with no userinfo, query or
// fragment, and must not end in "/": dauth issues audiences without one and
// accounts publishes the host URL without one, so a slash here would refuse
// every token or every register while looking right. Each must also already
// be in its normal form (parseHostURL): the audience a client asks dauth for
// is the URL as written, so there is only one way to write it. OPS_ADDRESS,
// when set, must name a port of its own.
func (s *Settings) Validate() error {
	for _, u := range []struct{ name, value string }{
		{"IDENTITY_AUDIENCE", s.IdentityAudience},
		{"PUBLIC_URL", s.PublicURL},
	} {
		if u.value == "" {
			continue
		}
		if strings.HasSuffix(u.value, "/") {
			return fmt.Errorf("%s must not end in \"/\": %q", u.name, u.value)
		}
		n, err := parseHostURL(u.value)
		if err != nil {
			return fmt.Errorf("%s: %w", u.name, err)
		}
		if n != u.value {
			return fmt.Errorf("%s must be written in its normal form %q (lower-case scheme and host, no default port): %q", u.name, n, u.value)
		}
	}
	if s.OpsAddress != "" {
		_, port, err := net.SplitHostPort(s.OpsAddress)
		if err != nil {
			return fmt.Errorf("OPS_ADDRESS must be host:port: %w", err)
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("OPS_ADDRESS must name a port number: %q", s.OpsAddress)
		}
		if int(n) == s.Port {
			return fmt.Errorf("OPS_ADDRESS must not use PORT %d, which is public: %q", s.Port, s.OpsAddress)
		}
	}
	return nil
}

// parseHostURL normalises a URL naming this host: scheme and host lowercased,
// the default port dropped, the path kept as written without a trailing
// slash. It refuses anything but an absolute http(s) URL with a host and no
// userinfo, query or fragment.
func parseHostURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("not a URL: %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme != "http" && scheme != "https":
		return "", fmt.Errorf("must be an http or https URL: %q", raw)
	case u.Host == "" || u.Opaque != "":
		return "", fmt.Errorf("must name a host: %q", raw)
	case u.User != nil:
		return "", fmt.Errorf("must not carry userinfo: %q", raw)
	case u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "?"):
		return "", fmt.Errorf("must not carry a query: %q", raw)
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return "", fmt.Errorf("must not carry a fragment: %q", raw)
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/"), nil
}

// normalHostURL is parseHostURL for a value that may not parse: such a value
// is kept as given, less any trailing slash, so it still compares only to
// itself.
func normalHostURL(raw string) string {
	if n, err := parseHostURL(raw); err == nil {
		return n
	}
	return strings.TrimRight(raw, "/")
}

// sameHostURL reports whether a URL someone else wrote (a DID's
// #dimo_org_host, a token's aud) names the host whose normalised URL is want.
// One that does not parse as a plain host URL names nothing.
func sameHostURL(got, want string) bool {
	n, err := parseHostURL(got)
	return err == nil && want != "" && n == want
}
