package orghost

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/identity"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/requestid"
	"github.com/rs/zerolog"
)

// Server serves org repositories over HTTP (plan §3).
//
// Every route but /ping and /health needs an identity token. Under /orgs the org itself
// may do anything to its own repository; anyone else is a member only through
// a live role, and each write takes the role and ability plan §3.2 names,
// passes delegation.CheckCommit under that role's policy, and lands as
// pending when the policy wants a second approval. /authorize is for the
// issuer (dauth) and /parties for DIMO, each an allowlist of DIDs. A customer
// node registered in the issuer registry may call /authorize too, and no other
// route.
type Server struct {
	repo      *Repository
	auth      Authenticator
	resolver  *Resolver
	documents DocumentSource
	publicURL string
	registers *rateLimiter
	// perCaller bounds each caller's registers; maxPerDay caps the orgs made
	// in any rolling day, counted in the store.
	perCaller *callerLimiter
	maxPerDay int
	// attempts bounds every register attempt per caller, ahead of the DID
	// resolve each makes; it is not the key budget.
	attempts *callerLimiter
	policies Policies
	issuers  map[string]bool
	admins   map[string]bool
	// feedReaders may read any org's commit log on this host, and nothing else.
	feedReaders map[string]bool
	// registry holds the customer nodes whose dauths this host trusts; nil
	// means none. issuerAdmins are the DIDs that may change it, and
	// staticIssuer is the host's own IDENTITY_ISSUER.
	registry     *IssuerRegistry
	issuerAdmins map[string]bool
	// reserved are the DIDs no registered node may assert: every operator's.
	reserved     map[string]bool
	staticIssuer string
	nodeLimits   *nodeLimits
	turns        *turns
	costly       *turns // for questions past ordinaryStatements or ordinaryBytes
	questionTime time.Duration
	memory       memories
	pageSize     int
	log          zerolog.Logger
}

// Options configures a Server.
type Options struct {
	Repo *Repository
	Auth Authenticator
	// Control is where control state comes from: the DID directory.
	Control ControlSource
	// Documents resolves DID documents, also from the directory: register
	// checks that the org's DID names this host.
	Documents DocumentSource
	// PublicURL is this host's own URL, which an org's DID must publish as its
	// #dimo_org_host to register here. Both are normalised (scheme and host
	// case, default port, trailing slash) before they are compared.
	PublicURL string
	// RegisterPerMinute bounds registers host-wide in any rolling minute, since
	// each one can make a billable KMS key; zero means no limit.
	RegisterPerMinute int
	// RegisterPerCallerPerMinute bounds one caller's registers in any rolling
	// minute, so a DID whose register keeps failing cannot spend the host-wide
	// minute alone; zero means no limit.
	RegisterPerCallerPerMinute int
	// RegisterMaxPerDay caps the orgs made in any rolling 24 hours, counted in
	// the store so every replica sharing it shares the cap; zero means no cap.
	RegisterMaxPerDay int
	// RegisterAttemptsPerCallerPerMinute bounds every register attempt by one
	// caller, ahead of the DID resolve each one makes; zero means no limit.
	RegisterAttemptsPerCallerPerMinute int
	// Issuers are the DIDs that may call POST /authorize (plan §3.3): dauth.
	Issuers []string
	// Admins are the DIDs that may set party attributes (plan §1 decision E).
	Admins []string
	// FeedReaders are the DIDs that may read any org's commit log, GET
	// /orgs/:org/commits, whole: a commit feed follower fills its gaps from
	// it and verifies each control opening, which the feed carries redacted
	// (spec 2026-12-02 §5, decision 47). They may read nothing else.
	FeedReaders []string
	// Registry holds the customer nodes registered at runtime, whose issuer
	// DIDs may call POST /authorize too, with a token from that node's own
	// dauth. Auth must use the same one
	// (JWKSAuthenticator.UseRegistry). Nil means none.
	Registry *IssuerRegistry
	// IssuerAdmins are the DIDs that may read and change Registry: node-control.
	// They are not Admins, and Admins are not among them.
	IssuerAdmins []string
	// StaticIssuer is the iss of this host's own identity tokens, whose host
	// no registration may claim.
	StaticIssuer string
	// NodeRatePerSecond and NodeBurst limit how fast each registered node may
	// call POST /authorize, and AllNodesRatePerSecond how fast all of them
	// together may, with twice that as burst: when they want more, each gets
	// an equal share. Below one means the default.
	NodeRatePerSecond, NodeBurst, AllNodesRatePerSecond int
	// AuthorizeConcurrency is how many questions to POST /authorize are answered at
	// once for one asker: a registered node, or one caller of an own issuer. The
	// others wait a little. Below one means the default.
	AuthorizeConcurrency int
	// Policies are the commit policy profiles a role may name; the default
	// profile is always present.
	Policies Policies
	// PageSize bounds list and log responses; zero means 100.
	PageSize int
	// ControlCacheTTL is how long the resolver serves a cached control state;
	// zero means DefaultControlCacheTTL.
	ControlCacheTTL time.Duration
	Log             zerolog.Logger

	// memories is what requests may hold together, for tests; nil is the usual.
	memories *memories
	// turnWait is how long a question waits for others, for tests; zero is the usual.
	turnWait time.Duration
	// questionTime is how long a question may take, for tests; zero is the usual.
	questionTime time.Duration
}

// maxBodyBytes caps a request body. A record may have maxRecordBytes, and the
// same record takes more written out.
const maxBodyBytes = 256 << 10

// New builds the Fiber app.
func New(o Options) *fiber.App {
	if o.PageSize <= 0 {
		o.PageSize = 100
	}
	set := func(dids []string) map[string]bool {
		m := map[string]bool{}
		for _, d := range dids {
			if d != "" {
				m[d] = true
			}
		}
		return m
	}
	policies := DefaultPolicies()
	for name, p := range o.Policies {
		policies[name] = p
	}
	s := &Server{
		repo: o.Repo, auth: o.Auth,
		resolver:  &Resolver{Store: o.Repo.Store, Control: o.Control, Now: o.Repo.now, ControlCacheTTL: o.ControlCacheTTL},
		documents: o.Documents, publicURL: normalHostURL(o.PublicURL),
		registers: &rateLimiter{limit: o.RegisterPerMinute},
		perCaller: &callerLimiter{limit: o.RegisterPerCallerPerMinute},
		attempts:  &callerLimiter{limit: o.RegisterAttemptsPerCallerPerMinute},
		maxPerDay: o.RegisterMaxPerDay,
		policies:  policies,
		issuers:   set(o.Issuers), admins: set(o.Admins), feedReaders: set(o.FeedReaders),
		registry: o.Registry, issuerAdmins: set(o.IssuerAdmins),
		reserved: set(slices.Concat(o.IssuerAdmins, o.Admins, o.FeedReaders)), staticIssuer: o.StaticIssuer,
		nodeLimits: newNodeLimits(o.NodeRatePerSecond, o.NodeBurst, o.AllNodesRatePerSecond),
		turns:      newTurns(o.AuthorizeConcurrency, o.turnWait),
		costly:     newTurns(1, o.turnWait), questionTime: cmp.Or(o.questionTime, questionTime),
		pageSize: o.PageSize, log: o.Log.With().Str("component", "orghost").Logger(),
	}

	app := fiber.New(fiber.Config{
		AppName:               "org-host",
		DisableStartupMessage: true,
		BodyLimit:             maxBodyBytes,
		// No connection keeps the buffer of a large answer while it is idle.
		ReduceMemoryUsage: true,
		// fasthttp treats a zero timeout as none: without these a client
		// that trickles its request holds a connection open forever.
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	})
	app.Use(recover.New())
	app.Use(requestid.New())
	app.Use(cors.New())

	// Liveness: this process only, never the store, so a database outage does
	// not restart every replica.
	app.Get("/ping", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok"})
	})
	// Readiness: includes the store.
	app.Get("/health", s.health())

	app.Use(refuseCompressedBody)
	s.memory = newMemories()
	if o.memories != nil {
		s.memory = *o.memories
	}
	app.Use(func(c *fiber.Ctx) error {
		b := requestBudget
		b.Memory = s.memory.of(c)
		store.SetBudget(func(k, v any) { c.Context().SetUserValue(k, v) }, &b)
		err := c.Next()
		b.Answered(len(c.Response().Body())) // its client may take long to read it
		return err
	})

	// Every route names the scope its token must carry (pkg/identity): reads
	// read, writes write, and the acts behind a second look approve.
	read, write, approve := s.needs(identity.ScopeRead), s.needs(identity.ScopeWrite), s.needs(identity.ScopeApprove)

	app.Post(authorizePath, limitAuthorizeBody, s.authenticateIssuer, read, s.authorize)
	parties := app.Group("/parties", s.authenticate)
	parties.Get("/:did", read, s.getParty)
	parties.Put("/:did", write, s.setParty)

	if s.registry != nil {
		admin := app.Group("/admin", s.authenticate)
		admin.Get("/issuers", read, s.listIssuers)
		admin.Put("/issuers/:nodeId", write, s.putIssuer)
		admin.Delete("/issuers/:nodeId", write, s.deleteIssuer)
	}

	me := app.Group("/me", s.authenticate)
	me.Get("/roles", read, s.myRoles)
	me.Get("/delegations", read, s.myDelegations)

	orgs := app.Group("/orgs", s.authenticate)
	orgs.Post("/:org", approve, s.register)
	orgs.Get("/:org", read, s.getOrg)
	// Before /:org/:collection, which would otherwise capture them.
	orgs.Get("/:org/commits", read, s.commits)
	orgs.Get("/:org/pending", read, s.listPending)
	orgs.Post("/:org/pending/:id/approve", approve, s.approve)
	orgs.Delete("/:org/pending/:id", write, s.withdraw)
	orgs.Post("/:org/revoke-authored-by", approve, s.revokeAuthoredBy)
	orgs.Get("/:org/delegations/:rkey/proof", read, s.proof)
	orgs.Get("/:org/delegations/:rkey/descendants", read, s.descendants)
	orgs.Get("/:org/delegations/:rkey/vehicles", read, s.vehicles)
	orgs.Get("/:org/vehicles/:vehicle/access", read, s.vehicleAccess)
	orgs.Post("/:org/:collection", write, s.create)
	orgs.Get("/:org/:collection", read, s.list)
	orgs.Put("/:org/:collection/:rkey", write, s.put)
	orgs.Get("/:org/:collection/:rkey", read, s.get)
	orgs.Delete("/:org/:collection/:rkey", write, s.tombstone)
	return app
}

// healthPingTimeout is how long the store has to answer a health check.
const healthPingTimeout = 2 * time.Second

// health answers whether the host can serve, which takes its store: 503 while
// it cannot be reached. A saturated pool that is still working proves the
// database answers, and a ping would only queue behind the load, so it is
// skipped. It logs only when the answer changes.
func (s *Server) health() fiber.Handler {
	var ready atomic.Bool
	ready.Store(true)
	st := s.repo.Store
	return func(c *fiber.Ctx) error {
		if b, ok := st.(interface{ Busy() bool }); !ok || !b.Busy() {
			ctx, cancel := context.WithTimeout(c.UserContext(), healthPingTimeout)
			defer cancel()
			if err := st.Ping(ctx); err != nil {
				if ready.Swap(false) {
					s.log.Warn().Err(err).Msg("health check: store unreachable, not ready")
				}
				return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": "store unavailable"})
			}
		}
		if !ready.Swap(true) {
			s.log.Info().Msg("health check: store reachable, ready")
		}
		return c.JSON(fiber.Map{"status": "ok"})
	}
}

const callerKey = "caller"

const scopesKey = "scopes"

const nodeKey = "node"

// errIssuerScope refuses a registered issuer's token on every route but
// /authorize.
var errIssuerScope = errors.New("a registered issuer's token may only call /authorize")

// authenticate resolves the caller's DID into c.Locals(callerKey) and its
// token's scopes into c.Locals(scopesKey). Bad credentials are 401
// invalid_token; credentials that could not be checked (ErrUnavailable, or any
// other failure that is not ErrUnauthenticated) are 503, retryable. A token
// from a registered issuer is 403 issuer_scope: a customer node's dauth is
// trusted to ask what its users may do, and to do nothing here itself.
func (s *Server) authenticate(c *fiber.Ctx) error { return s.authenticateWith(c, false) }

// authenticateIssuer is authenticate for POST /authorize, the one route a
// registered issuer's token may reach. What it reads counts to the questions' part
// of the memory.
func (s *Server) authenticateIssuer(c *fiber.Ctx) error {
	store.SetMemory(c.Context(), s.memory.authorize)
	return s.authenticateWith(c, true)
}

func (s *Server) authenticateWith(c *fiber.Ctx, allowRegistered bool) error {
	id, err := s.auth.Authenticate(c.Context(), Credentials{
		Authorization: c.Get(fiber.HeaderAuthorization),
		Proof:         c.Get(dpop.HeaderName),
		Method:        c.Method(),
		Path:          strings.Clone(c.Path()),
		// Asked before the proof is recorded, so what a node may not do costs
		// the database nothing.
		Admit: func(id Identity) error {
			switch {
			case id.Node == "":
				return nil
			case !allowRegistered:
				return errIssuerScope
			}
			return s.limitNode(id.Node)
		},
		TakesBack: func(id Identity) (bool, error) {
			if id.Node != "" {
				return false, nil // it only asks
			}
			store.SetCaller(c.Context(), strings.Clone(id.DID))
			store.SetMemory(c.Context(), s.memory.revoke)
			return s.takesBack(c, id.DID)
		},
	})
	if err != nil {
		var limited *nodeLimitedError
		if errors.As(err, &limited) {
			c.Set(fiber.HeaderRetryAfter, strconv.Itoa(retryAfterSeconds(limited.wait)))
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": err.Error(), "code": "too_many_requests"})
		}
		if errors.Is(err, errIssuerScope) {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": err.Error(), "code": "issuer_scope"})
		}
		if errors.Is(err, ErrUnauthenticated) {
			c.Set(fiber.HeaderWWWAuthenticate, `DPoP error="invalid_token"`)
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": err.Error(), "code": "invalid_token"})
		}
		if errors.Is(err, ErrRateLimited) {
			c.Set(fiber.HeaderRetryAfter, "60")
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "too many requests from this caller, retry later",
				"code":  "too_many_requests",
			})
		}
		s.log.Warn().Str("error", logErr(err)).Str("path", logText(c.Path())).Msg("could not authenticate the request")
		c.Set(fiber.HeaderRetryAfter, "1")
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error": "could not check the request's credentials, retry shortly",
			"code":  "temporarily_unavailable",
		})
	}
	c.Locals(callerKey, strings.Clone(id.DID))
	c.Locals(scopesKey, id.Scopes)
	c.Locals(nodeKey, id.Node)
	switch { // whose part of the memory it takes
	case id.Node != "": // under whichever DID
		store.SetCaller(c.Context(), "node "+strings.Clone(id.Node))
	case !allowRegistered:
		store.SetCaller(c.Context(), strings.Clone(id.DID))
	}
	return c.Next()
}

// needs refuses a token that does not carry scope, with 403
// insufficient_scope, before the route looks at anything.
func (s *Server) needs(scope string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		scopes, _ := c.Locals(scopesKey).([]string)
		if !slices.Contains(scopes, scope) {
			c.Set(fiber.HeaderWWWAuthenticate, fmt.Sprintf(`DPoP error="insufficient_scope", scope=%q`, scope))
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error": fmt.Sprintf("this needs a token with scope %q; sign in again asking for it", scope),
				"code":  "insufficient_scope", "scope": scope,
			})
		}
		return c.Next()
	}
}

func caller(c *fiber.Ctx) string {
	did, _ := c.Locals(callerKey).(string)
	return did
}

// callerNode is the customer node whose dauth signed the caller's token, "" for
// this host's own issuer.
func callerNode(c *fiber.Ctx) string {
	node, _ := c.Locals(nodeKey).(string)
	return node
}

// committedBy is what the commit records for this caller: "" when the org
// writes as itself (plan §3.2), the member DID otherwise.
func committedBy(c *fiber.Ctx, org string) string {
	if did := caller(c); did != org {
		return did
	}
	return ""
}

// params returns the org, collection and rkey route params as owned strings.
// Fiber params alias a reused request buffer, and these end up inside commits.
func params(c *fiber.Ctx) (org, collection, rkey string) {
	return strings.Clone(c.Params("org")), strings.Clone(c.Params("collection")), strings.Clone(c.Params("rkey"))
}

// register puts an org on this host. Only the org itself may do it: this is
// where its signing key is born, and under KMS each key is billed. So the
// caller must be the org, the org's DID must already name this host as its
// #dimo_org_host, and registers are budgeted: per caller and host-wide each
// minute, and by a daily cap on new orgs. A register that will not make a key
// (refused, malformed, or for an org already here) is answered before any
// budget is charged, so nobody can spend what new orgs need by sending those.
func (s *Server) register(c *fiber.Ctx) error {
	org, _, _ := params(c)
	who := caller(c)
	if who != org {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "only the org itself may register its repository"})
	}
	// Every attempt resolves the DID, uncached, so attempts are bounded per
	// caller first: a flood costs the flooder, and no resolve, past this.
	if ok, wait := s.attempts.allow(who, s.repo.now()); !ok {
		c.Set(fiber.HeaderRetryAfter, strconv.Itoa(retryAfterSeconds(wait)))
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "too many register attempts by this caller, retry later"})
	}
	key, bad := registerKey(c.Body())
	if bad != "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": bad})
	}
	if t, ok := s.repo.Signer.(keyTaker); ok && key != nil && !t.AcceptsKeys() {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "privateKey is not accepted with the KMS signer"})
	}
	if s.documents == nil {
		s.log.Error().Str("org", org).Msg("register: no DID document source configured")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	ours, err := namesThisHost(c.Context(), s.documents, org, s.publicURL)
	if err != nil {
		s.log.Warn().Err(err).Str("org", org).Msg("register: could not resolve the org's DID")
		c.Set(fiber.HeaderRetryAfter, "1")
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error": "could not resolve the org's DID, retry shortly",
			"code":  "temporarily_unavailable",
		})
	}
	if !ours {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": errNotThisHost})
	}
	if _, err := s.repo.Store.GetOrg(c.Context(), org); err == nil {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "org is already registered on this host"})
	} else if !store.IsNotFound(err) {
		return s.fail(c, err)
	}

	// From here the register makes a key. The caller's own budget comes first,
	// so a caller past it spends nothing of anyone else's.
	now := s.repo.now()
	if ok, wait := s.perCaller.allow(who, now); !ok {
		c.Set(fiber.HeaderRetryAfter, strconv.Itoa(retryAfterSeconds(wait)))
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "too many registers by this caller, retry later"})
	}
	if s.maxPerDay > 0 {
		n, err := s.repo.Store.CountOrgsSince(c.Context(), now.Add(-24*time.Hour))
		if err != nil {
			return s.fail(c, err)
		}
		if n >= s.maxPerDay {
			// The alarm: either real demand outgrew the cap, or someone is minting
			// org DIDs that name this host to make it create keys.
			s.log.Error().Str("org", org).Int("orgs_last_24h", n).Int("max_per_day", s.maxPerDay).
				Msg("register refused: the daily cap on new org keys is reached (ORG_REGISTER_MAX_PER_DAY)")
			c.Set(fiber.HeaderRetryAfter, "3600")
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "this host has registered as many orgs as it may today, retry later"})
		}
	}
	if ok, wait := s.registers.allow(now); !ok {
		c.Set(fiber.HeaderRetryAfter, strconv.Itoa(retryAfterSeconds(wait)))
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "too many registers on this host, retry later"})
	}
	didKey, err := s.repo.Register(c.Context(), org, key)
	if errors.Is(err, ErrPrivateKeyNotAccepted) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "privateKey is not accepted with the KMS signer"})
	}
	if errors.Is(err, store.ErrOrgExists) {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "org is already registered on this host"})
	}
	if errors.Is(err, ErrRetryLater) {
		s.log.Warn().Err(err).Str("org", org).Msg("register did not finish; the caller should retry")
		c.Set(fiber.HeaderRetryAfter, "2")
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error": "the register did not finish, retry shortly",
			"code":  "temporarily_unavailable",
		})
	}
	if store.IsBusy(err) {
		return s.fail(c, err)
	}
	if err != nil {
		s.log.Error().Err(err).Str("org", org).Msg("register org")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	s.log.Info().Str("org", org).Str("key", didKey).Msg("org registered")
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"did": org, "key": didKey})
}

// registerKey reads a register body: empty, or {"privateKey": <base64
// PKCS#8>} for an org whose key was generated elsewhere (dimocli create --org
// keeps one). It returns the key, nil for none, or why the body is refused.
func registerKey(body []byte) (*ecdsa.PrivateKey, string) {
	if len(body) == 0 {
		return nil, ""
	}
	var req struct {
		PrivateKey string `json:"privateKey"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Sprintf("invalid JSON: %v", err)
	}
	if req.PrivateKey == "" {
		return nil, ""
	}
	der, err := base64.StdEncoding.DecodeString(req.PrivateKey)
	if err != nil {
		return nil, "privateKey must be base64 PKCS#8"
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Sprintf("privateKey: %v", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		// #dimo_org is a P-256 key (did:key and the commit verifiers take no
		// other), and this is checked before any budget is charged.
		return nil, "privateKey must be a P-256 ECDSA key"
	}
	return key, ""
}

// getOrg answers an org's key, which its DID document publishes anyway, to
// anyone signed in, and its log head only to the org and its members: the
// head says how many commits the repository holds and when it last changed,
// which is the repository's business (spec §6.2).
func (s *Server) getOrg(c *fiber.Ctx) error {
	org, _, _ := params(c)
	key, err := s.repo.Signer.PublicKey(c.Context(), org)
	if err != nil {
		return s.fail(c, err)
	}
	out := fiber.Map{"did": org, "key": key}
	if _, err := s.reader(c.Context(), org, caller(c)); errors.Is(err, ErrForbidden) {
		return c.JSON(out)
	} else if err != nil {
		return s.fail(c, err)
	}
	head, err := s.repo.Store.Head(c.Context(), org)
	if err != nil {
		return s.fail(c, err)
	}
	out["head"] = fiber.Map{"seq": head.Seq, "cid": head.CID, "rev": head.Rev}
	return c.JSON(out)
}

func (s *Server) commits(c *fiber.Ctx) error {
	org, _, _ := params(c)
	if s.feedReaders[caller(c)] {
		if _, err := s.repo.Store.GetOrg(c.Context(), org); err != nil {
			return s.fail(c, err)
		}
	} else {
		r, err := s.reader(c.Context(), org, caller(c))
		if err != nil {
			return s.fail(c, err)
		}
		if err := r.requireAdmin(); err != nil {
			return s.fail(c, err)
		}
	}
	after, err := strconv.ParseInt(c.Query("after", "0"), 10, 64)
	if err != nil || after < 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "after must be a non-negative integer"})
	}
	log, err := s.repo.Log(c.Context(), org, after, s.limit(c))
	if err != nil {
		return s.fail(c, err)
	}
	return c.JSON(fiber.Map{"commits": log})
}

func (s *Server) create(c *fiber.Ctx) error {
	org, collection, _ := params(c)
	return s.write(c, org, collection, repo.NewTID())
}

func (s *Server) put(c *fiber.Ctx) error {
	org, collection, rkey := params(c)
	return s.write(c, org, collection, rkey)
}

// write is the write path (plan §3.2): prepare, check, then commit or park.
func (s *Server) write(c *fiber.Ctx, org, collection, rkey string) error {
	by := committedBy(c, org)
	record, err := s.repo.Prepare(org, collection, rkey, c.Body(), by)
	if err != nil {
		return s.fail(c, err)
	}
	// As the routes that revoke, and so is what tells whether it does.
	store.SetMemory(c.Context(), s.memory.revoke)
	if !isOver(collection, record) {
		if less, err := s.givesLessThanLive(c, org, collection, rkey, record); err != nil || !less {
			store.SetMemory(c.Context(), s.memory.rest)
		}
	}
	w := &write{org: org, collection: collection, rkey: rkey, record: record, committedBy: by}
	// The checks run under the org's write lock, against the head the commit
	// follows (Repository.Check).
	res, err := s.repo.Put(c.Context(), org, collection, rkey, record, by, nil, func(ctx context.Context, _ *store.Stored) error {
		return s.checkWrite(ctx, w)
	})
	if err != nil {
		var need *ApprovalRequiredError
		if !errors.As(err, &need) {
			return s.fail(c, err)
		}
		p := store.Pending{
			ID: repo.NewTID(), Org: org, Collection: collection, RKey: rkey, Record: record,
			CommittedBy: by, Reasons: need.Reasons, CreatedAt: s.repo.now(),
		}
		if err := s.repo.Store.AddPending(c.Context(), p); err != nil {
			return s.fail(c, err)
		}
		s.log.Info().Str("uri", w.uri()).Str("pending", p.ID).Str("by", caller(c)).Strs("reasons", p.Reasons).Msg("write pending approval")
		return c.Status(fiber.StatusAccepted).JSON(fiber.Map{"pending": p.ID, "uri": w.uri(), "reasons": p.Reasons})
	}
	s.log.Info().Str("uri", res.URI).Str("op", res.Op).Str("by", caller(c)).Msg("record committed")
	status := fiber.StatusOK
	if res.Op == repo.OpCreate {
		status = fiber.StatusCreated
	}
	return c.Status(status).JSON(res)
}

func (s *Server) tombstone(c *fiber.Ctx) error {
	org, collection, rkey := params(c)
	who := caller(c)
	res, err := s.repo.Delete(c.Context(), org, collection, rkey, committedBy(c, org), nil, func(ctx context.Context, cur *store.Stored) error {
		if cur == nil || !cur.Live() {
			return nil // Delete answers not found or not live itself
		}
		return s.checkTombstone(ctx, org, who, cur)
	})
	if err != nil {
		return s.fail(c, err)
	}
	s.log.Info().Str("uri", res.URI).Str("by", caller(c)).Msg("record tombstoned")
	return c.JSON(res)
}

func (s *Server) get(c *fiber.Ctx) error {
	org, collection, rkey := params(c)
	// A delegation or role may also be read by its assignee, who need not be
	// a member: /me lists it to them already. A caller refused a reader is
	// refused the same way whether or not the key exists, so the exception
	// tells nobody else anything.
	addressed := collection == delegation.CollectionDelegation || collection == delegation.CollectionRole
	r, refused := s.readerFor(c, org, collection)
	if refused != nil && (!addressed || !errors.Is(refused, ErrForbidden)) {
		return s.fail(c, refused)
	}
	st, err := s.repo.Get(c.Context(), org, collection, rkey)
	if err != nil {
		if refused != nil {
			return s.fail(c, refused)
		}
		return s.fail(c, err)
	}
	ok := false
	if r != nil {
		if ok, err = r.canReadStored(c.Context(), st); err != nil {
			return s.fail(c, err)
		}
	}
	if !ok && addressed {
		rec, err := odrl.Decode(st.Record)
		if err != nil {
			return s.fail(c, err)
		}
		ok = rec.To == caller(c)
	}
	// A record outside the caller's reach is not found, as one never written
	// is: its key alone can name a vehicle or a partner.
	if !ok {
		if refused != nil {
			return s.fail(c, refused)
		}
		return s.fail(c, store.ErrNotFound)
	}
	if !st.Live() {
		// The record existed and was revoked; say so, with what it was, since a
		// tombstone is the fact a dispute turns on (spec §6.2).
		return c.Status(fiber.StatusGone).JSON(st)
	}
	return c.JSON(st)
}

func (s *Server) list(c *fiber.Ctx) error {
	org, collection, _ := params(c)
	r, err := s.readerFor(c, org, collection)
	if err != nil {
		return s.fail(c, err)
	}
	// Pages are filled with what the caller may read, reading on past what they
	// may not, and the last record's key is the cursor for the next one. A page of
	// large records ends early, so only an empty one is the end of the list.
	limit := s.limit(c)
	after := c.Query("after")
	records := []store.Stored{}
	for bytes := 0; len(records) < limit; {
		page, err := s.repo.List(c.Context(), org, collection, after, s.pageSize)
		if err != nil {
			return s.fail(c, err)
		}
		for i := range page {
			ok, err := r.canReadStored(c.Context(), &page[i])
			if err != nil {
				return s.fail(c, err)
			}
			if ok {
				if bytes += len(page[i].Record); bytes > store.MaxPageBytes && len(records) > 0 {
					return c.JSON(fiber.Map{"records": records})
				}
				records = append(records, page[i])
				if len(records) == limit {
					break
				}
			}
		}
		if len(page) == 0 {
			break
		}
		after = page[len(page)-1].RKey
	}
	return c.JSON(fiber.Map{"records": records})
}

// readerFor resolves the caller's read access for a collection route. The
// control openings are refused outright to anyone who does not read
// everything, rather than filtered to nothing.
func (s *Server) readerFor(c *fiber.Ctx, org, collection string) (*reader, error) {
	r, err := s.reader(c.Context(), org, caller(c))
	if err != nil {
		return nil, err
	}
	if collection == delegation.CollectionVehicleControl {
		if err := r.requireAdmin(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (s *Server) limit(c *fiber.Ctx) int {
	n, err := strconv.Atoi(c.Query("limit", ""))
	if err != nil || n <= 0 || n > s.pageSize {
		return s.pageSize
	}
	return n
}

// The codes of a registration refused because another holds what it claims, or
// because a DID it claims doesn't name the node.
const (
	codeIssuerTaken = "issuer_taken"
	codeDIDTaken    = "did_taken"
	codeDIDUnnamed  = "did_unnamed"
)

// codeTooMuch is for what takes more records to judge than are read for one request.
const codeTooMuch = "too_much"

// busy answers a request that needs memory which others have just now, or had to wait
// too long for the database.
func (s *Server) busy(c *fiber.Ctx, err error) error {
	if !errors.Is(err, store.ErrBusy) {
		s.log.Warn().Str("error", logErr(err)).Str("path", logText(c.Path())).Msg("the database took too long")
	}
	c.Set(fiber.HeaderRetryAfter, "1")
	return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": "busy, retry later", "code": "busy"})
}

// fail maps a repository or registry error to a response.
func (s *Server) fail(c *fiber.Ctx, err error) error {
	switch {
	case store.IsBusy(err):
		return s.busy(c, err)
	case errors.Is(err, store.ErrTooMany):
		s.log.Warn().Str("error", logErr(err)).Str("path", logText(c.Path())).Msg("request needs more than it may read")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "this takes more records than are read for one request", "code": codeTooMuch})
	case errors.Is(err, ErrInvalid):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	case errors.Is(err, ErrForbidden):
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": err.Error()})
	case store.IsNotFound(err):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "not found"})
	case errors.Is(err, ErrNotLive):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "record is already tombstoned"})
	case errors.Is(err, store.ErrIssuerTaken):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": err.Error(), "code": codeIssuerTaken})
	case errors.Is(err, store.ErrDIDTaken):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": err.Error(), "code": codeDIDTaken})
	case errors.Is(err, ErrContended):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": err.Error()})
	default:
		s.log.Error().Str("error", logErr(err)).Str("path", logText(c.Path())).Msg("request failed")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
}
