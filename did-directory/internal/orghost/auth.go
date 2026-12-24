package orghost

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/identity"
	"github.com/DIMO-Network/node-services/internal/jwks"
	"github.com/DIMO-Network/node-services/internal/publicdial"
	"github.com/rs/zerolog"
)

// ErrUnauthenticated is returned when a request carries no usable identity.
var ErrUnauthenticated = errors.New("unauthenticated")

// ErrUnavailable is returned when a request's credentials could not be checked
// right now, as when the DPoP replay cache is full. It says nothing about the
// credentials: the same request may pass on retry, so it is answered 503, not
// 401.
var ErrUnavailable = errors.New("authentication temporarily unavailable")

// Authenticator answers "which DID is making this request, and for what". The
// v1 implementation checks a dauth-issued identity token whose sub is the
// member DID (plan §1 decision B), bound to a DPoP key; it is an interface so
// tests and a later service-to-service scheme can supply their own.
type Authenticator interface {
	// Authenticate returns the identity behind the request's credentials,
	// ErrUnauthenticated when they are missing or bad, ErrUnavailable when
	// they could not be checked right now, or what cred.Admit refused it with.
	Authenticate(ctx context.Context, cred Credentials) (Identity, error)
}

// Credentials is what a request presents: its Authorization and DPoP
// headers, and the method and path the proof must name.
type Credentials struct {
	Authorization string
	Proof         string
	Method        string
	// Path is the request path; the proof's htu is this host's public URL
	// (the audience) followed by it.
	Path string
	// Admit, when set, is asked about the caller once its credentials check
	// out, before anything is written down for the request. Its error refuses
	// the request, and Authenticate returns it as it is.
	Admit func(Identity) error
	// TakesBack, when set, is asked about a caller that holds as many live proofs
	// as it may: is all the request does to take access back? Then it is let
	// through, as often again as the caller may do anything else.
	TakesBack func(Identity) (bool, error)
}

// Identity is an authenticated caller: its DID and the scopes its token
// carries.
type Identity struct {
	DID    string
	Scopes []string
	// Node is the registration's node id when a registered issuer signed the
	// token, "" for this host's own issuer.
	Node string
}

// ErrRateLimited is returned for a caller holding as many live proofs as it
// may; it is answered 429, for that caller alone.
var ErrRateLimited = errors.New("too many requests from this caller")

// tokenLeeway is how far a token's exp or nbf may disagree with this host's
// clock.
const tokenLeeway = time.Minute

// JWKSAuthenticator verifies RS256 identity tokens against a JSON Web Key Set,
// the way dauth publishes its signing keys. It enforces the signature, exp,
// nbf, the issuer, the audience, the scope claim and the DPoP binding: the
// token is presented under the DPoP scheme with a fresh proof for this request
// from the key cnf.jkt names, so a copied token is useless without the key. The audience is what keeps a token a
// member signed in with for some other service from writing records here as
// them: dauth issues one kind of identity token to every relying party, and
// aud is the only thing in it that says which.
//
// It holds one static issuer, from the host's config, and with UseRegistry
// also accepts the issuers registered there: customer nodes' dauths. The
// token's iss picks the key set, and a registered issuer's token is good only
// for the DIDs its registration names.
type JWKSAuthenticator struct {
	*jwks.Set // the static issuer's keys

	issuer   string
	audience string
	// proofs checks each DPoP proof; it keeps no replay cache of its own.
	// replay remembers the accepted ones, perSubject bounds one caller's live
	// proofs there, and unlimited are the callers it does not bound.
	proofs     *dpop.Verifier
	replay     store.ProofStore
	perSubject int
	unlimited  map[string]bool

	// registry holds the registered issuers; nil means none.
	registry *IssuerRegistry
	// remote holds a key set per registered issuer that has been used, keyed by
	// its DauthIssuer. Only a registered iss makes an entry, so writes to the
	// registry bound it, not requests.
	remoteMu sync.Mutex
	remote   map[string]*remoteCache
	// newRemoteFetch builds the fetch for a registered JWKS URL; tests replace it.
	newRemoteFetch func(jwksURL string) func(ctx context.Context) ([]byte, error)
}

// remoteCache is a registered issuer's key set and the registration it was
// fetched for.
type remoteCache struct {
	reg store.IssuerRegistration
	*jwks.Set
}

// isFor reports whether the key set belongs to reg. UpdatedAt is when a
// registration last became another, so a node removed and registered again is
// another one even on a replica that never saw it gone, and one that is only
// registered again as it is stays the same.
func (rc *remoteCache) isFor(reg store.IssuerRegistration) bool {
	return rc.reg.NodeID == reg.NodeID && rc.reg.JWKSURL == reg.JWKSURL && rc.reg.UpdatedAt.Equal(reg.UpdatedAt)
}

// The key set is fetched again every jwksTTL whatever the requests name, so a
// key dauth has removed stops verifying within that time (dauth serves its
// JWKS with max-age 300), and on a kid it does not hold at most once every
// jwksRefreshInterval, so a new key is picked up promptly. Each fetch has
// jwksFetchTimeout.
const (
	jwksTTL             = 5 * time.Minute
	jwksRefreshInterval = time.Minute
)

var jwksFetchTimeout = 5 * time.Second

// NewJWKSAuthenticator builds an authenticator over a static key set. issuer
// is the iss claim a token must carry and audience a value its aud must
// contain; both are required.
func NewJWKSAuthenticator(jwksJSON []byte, issuer, audience string) (*JWKSAuthenticator, error) {
	if issuer == "" || audience == "" {
		return nil, errors.New("an identity token issuer and audience are both required")
	}
	keys, err := jwks.Parse(jwksJSON)
	if err != nil {
		return nil, err
	}
	return &JWKSAuthenticator{
		Set: &jwks.Set{
			Keys: keys, AttemptedAt: time.Now(),
			TTL: jwksTTL, Interval: jwksRefreshInterval, Timeout: jwksFetchTimeout,
		},
		issuer: issuer, audience: normalHostURL(audience),
		// A Verifier built this way holds no replay cache: replay is what
		// remembers proofs, per process here and across replicas once the host
		// gives it the database (UseProofStore).
		proofs:     &dpop.Verifier{MaxAge: proofMaxAge, Skew: proofSkew},
		replay:     store.NewMemoryProofs(store.DefaultMaxProofs),
		perSubject: DefaultProofsPerSubject,
		remote:     map[string]*remoteCache{}, newRemoteFetch: remoteJWKSFetch,
	}, nil
}

// A proof is accepted for proofMaxAge after its iat and proofSkew before it,
// so it is remembered for their sum.
const (
	proofMaxAge = 5 * time.Minute
	proofSkew   = time.Minute
)

// DefaultProofsPerSubject bounds how many live proofs one caller may hold: a
// proof lives six minutes, so this is about 41 requests a second, sustained. It
// may hold as many again for requests that only take access back.
const DefaultProofsPerSubject = 15_000

// UseProofStore makes ps where accepted proofs are remembered: the host's
// Postgres store, so a proof one replica accepted is refused by the others.
// perSubject bounds one caller's live proofs (zero or less: no bound), except
// for the DIDs in unlimited, such as the issuer calling /authorize.
func (a *JWKSAuthenticator) UseProofStore(ps store.ProofStore, perSubject int, unlimited []string) {
	a.replay, a.perSubject = ps, perSubject
	a.unlimited = map[string]bool{}
	for _, d := range unlimited {
		a.unlimited[d] = true
	}
}

// UseRegistry makes the authenticator also accept tokens from the issuers r
// holds. It is called before the host serves.
func (a *JWKSAuthenticator) UseRegistry(r *IssuerRegistry) {
	a.registry = r
	r.notifyReload(a.dropRemoved)
}

// NewJWKSAuthenticatorFromURL fetches the key set from url now, again every
// five minutes so removed keys drop, and on a key id it does not hold at most
// once a minute. Every fetch gives up after five seconds.
func NewJWKSAuthenticatorFromURL(ctx context.Context, url, issuer, audience string) (*JWKSAuthenticator, error) {
	fetch := jwks.Fetch(&http.Client{Timeout: jwksFetchTimeout}, url, maxJWKSBytes)
	body, err := fetch(ctx)
	if err != nil {
		return nil, err
	}
	a, err := NewJWKSAuthenticator(body, issuer, audience)
	if err != nil {
		return nil, err
	}
	a.Fetch = fetch
	return a, nil
}

// remoteJWKSFetch is the fetch for a registered issuer's key set.
func remoteJWKSFetch(jwksURL string) func(ctx context.Context) ([]byte, error) {
	return fetchRemoteJWKS(remoteJWKSClient(publicdial.Control), jwksURL)
}

func fetchRemoteJWKS(client *http.Client, jwksURL string) func(ctx context.Context) ([]byte, error) {
	return jwks.Fetch(client, jwksURL, maxRemoteJWKSBytes)
}

// remoteJWKSClient is the HTTP client for registered issuers' key sets. A
// customer controls where those hosts resolve and what they answer, so it
// connects only to addresses control allows, checked on the address dialled so
// a changed DNS answer gains nothing; it uses no proxy, which would dial for
// it; and it follows no redirect. Certificates are checked against the system
// roots. Connections are not kept: a set is fetched every few minutes at most.
func remoteJWKSClient(control func(network, address string, c syscall.RawConn) error) *http.Client {
	return &http.Client{
		Timeout: jwksFetchTimeout,
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       (&net.Dialer{Timeout: jwksFetchTimeout, Control: control}).DialContext,
			ForceAttemptHTTP2: true,
			DisableKeepAlives: true,
			// Go's default is 10 MB.
			MaxResponseHeaderBytes: maxRemoteHeaderBytes,
		},
		// The redirect itself is then the answer, refused for its status.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Limits on a registered issuer's key set. A customer writes it, and every
// token from that customer is verified against it: a huge modulus or exponent
// would make each check as expensive as they like. dauth signs with 2048-bit
// keys or larger, and publishes one or two. The static issuer's set is this
// host's own config and is not held to these.
const (
	minRemoteRSABits      = 2048
	maxRemoteRSABits      = 4096
	maxRemoteExponentBits = 31 // so it is at most 2^31-1, and fits an int
	maxRemoteKeys         = 16
	// maxRemoteJWKSBytes is several times what 16 keys take. A set is parsed
	// whole before its keys are counted, and small entries take far more memory
	// than bytes.
	maxRemoteJWKSBytes = 64 << 10
	// maxRemoteHeaderBytes bounds the headers it comes with.
	maxRemoteHeaderBytes = 16 << 10
)

// maxJWKSBytes bounds the static issuer's set.
const maxJWKSBytes = 1 << 20

// remoteKey reads k within the limits.
func remoteKey(k jwks.Key) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("n: %w", err)
	}
	n := new(big.Int).SetBytes(nb)
	if bits := n.BitLen(); bits < minRemoteRSABits || bits > maxRemoteRSABits {
		return nil, fmt.Errorf("the modulus has %d bits, not %d to %d", bits, minRemoteRSABits, maxRemoteRSABits)
	}
	eb, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("e: %w", err)
	}
	e := new(big.Int).SetBytes(eb)
	if e.BitLen() > maxRemoteExponentBits || e.Bit(0) == 0 || e.Int64() < 3 {
		return nil, errors.New("the exponent is not an odd number from 3 to 2^31-1")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

// parseRemoteJWKS reads issuer's key set, skipping each key outside the limits
// and every key past the first maxRemoteKeys usable ones. What it skips is one
// log line however many there are, and a set is parsed only when it is
// fetched, at most once a minute, so the issuer cannot flood the log.
func parseRemoteJWKS(data []byte, issuer string, log zerolog.Logger) (map[string]*rsa.PublicKey, error) {
	set, err := jwks.Decode(data)
	if err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	skipped, first := 0, error(nil)
	for i, k := range set {
		if len(keys) == maxRemoteKeys {
			skipped += len(set) - i
			if first == nil {
				first = fmt.Errorf("more than %d keys", maxRemoteKeys)
			}
			break
		}
		pub, err := remoteKey(k)
		if err != nil {
			skipped++
			if first == nil {
				first = err
			}
			continue
		}
		keys[k.Kid] = pub
	}
	if skipped > 0 {
		log.Warn().Str("dauth_issuer", logName(issuer)).Int("skipped", skipped).Int("kept", len(keys)).Str("first_reason", logErr(first)).
			Msg("skipped keys in a registered issuer's JWKS")
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS holds no usable RSA signing keys")
	}
	return keys, nil
}

// dropRemoved forgets the key sets of issuers that are no longer registered as
// they were: a node retired because its key leaked must not be trusted under
// that key again when it is rebuilt at the same address.
func (a *JWKSAuthenticator) dropRemoved() {
	a.remoteMu.Lock()
	defer a.remoteMu.Unlock()
	for iss, rc := range a.remote {
		if reg, ok := a.registry.Lookup(iss); !ok || !rc.isFor(reg) {
			delete(a.remote, iss)
		}
	}
}

// remoteFor returns the key set of a registered issuer: an empty one the first
// time, or after its registration was written again, so the first request waits
// for a fetch.
func (a *JWKSAuthenticator) remoteFor(reg store.IssuerRegistration) *jwks.Set {
	a.remoteMu.Lock()
	defer a.remoteMu.Unlock()
	if rc, ok := a.remote[reg.DauthIssuer]; ok && rc.isFor(reg) {
		return rc.Set
	}
	issuer, log := reg.DauthIssuer, a.registry.log
	rc := &remoteCache{reg: reg, Set: &jwks.Set{
		TTL: jwksTTL, Interval: jwksRefreshInterval, Timeout: jwksFetchTimeout,
		Fetch: a.newRemoteFetch(reg.JWKSURL), Now: a.Now,
		Parse: func(data []byte) (map[string]*rsa.PublicKey, error) { return parseRemoteJWKS(data, issuer, log) },
		// At most once a minute, as fetches are. Nothing else says why a node's
		// tokens are refused: to the node it is an unknown signing key.
		Failed: func(err error) {
			log.Warn().Str("error", logErr(err)).Str("dauth_issuer", logName(issuer)).Msg("could not fetch a registered issuer's JWKS")
		},
	}}
	a.remote[reg.DauthIssuer] = rc
	return rc.Set
}

// Authenticate implements Authenticator.
func (a *JWKSAuthenticator) Authenticate(ctx context.Context, cred Credentials) (Identity, error) {
	raw, ok := strings.CutPrefix(cred.Authorization, dpop.TokenType+" ")
	if !ok {
		return Identity{}, fmt.Errorf("%w: authorization header must use the DPoP scheme", ErrUnauthenticated)
	}
	raw = strings.TrimSpace(raw)
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Identity{}, fmt.Errorf("%w: malformed token", ErrUnauthenticated)
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Identity{}, fmt.Errorf("%w: malformed token header", ErrUnauthenticated)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil || header.Alg != "RS256" {
		return Identity{}, fmt.Errorf("%w: token must be RS256", ErrUnauthenticated)
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, fmt.Errorf("%w: malformed claims", ErrUnauthenticated)
	}
	// iss is read before the signature is checked, only to choose whose keys
	// must have made it. An iss this host does not know costs no fetch and no
	// store read, so nobody can make the host call out by naming one.
	var unverified struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(claimsJSON, &unverified); err != nil {
		return Identity{}, fmt.Errorf("%w: malformed claims", ErrUnauthenticated)
	}
	keys, reg := a.Set, (*store.IssuerRegistration)(nil)
	if unverified.Iss != a.issuer {
		r, ok := a.registry.Lookup(unverified.Iss)
		if !ok {
			return Identity{}, fmt.Errorf("%w: unknown issuer", ErrUnauthenticated)
		}
		keys, reg = a.remoteFor(r), &r
	}
	pub, ok := keys.Key(ctx, header.Kid)
	if !ok {
		return Identity{}, fmt.Errorf("%w: unknown signing key", ErrUnauthenticated)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Identity{}, fmt.Errorf("%w: malformed signature", ErrUnauthenticated)
	}
	// An RSA signature is exactly as long as its modulus; anything else is
	// refused before any arithmetic.
	if len(sig) != pub.Size() {
		return Identity{}, fmt.Errorf("%w: invalid signature", ErrUnauthenticated)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return Identity{}, fmt.Errorf("%w: invalid signature", ErrUnauthenticated)
	}

	var claims struct {
		Sub   string                 `json:"sub"`
		Aud   json.RawMessage        `json:"aud"`
		Exp   int64                  `json:"exp"`
		Nbf   int64                  `json:"nbf"`
		Scope string                 `json:"scope"`
		Cnf   *identity.Confirmation `json:"cnf"`
	}
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		return Identity{}, fmt.Errorf("%w: malformed claims", ErrUnauthenticated)
	}
	now := time.Now()
	if claims.Exp == 0 || now.After(time.Unix(claims.Exp, 0).Add(tokenLeeway)) {
		return Identity{}, fmt.Errorf("%w: token expired", ErrUnauthenticated)
	}
	if claims.Nbf != 0 && now.Before(time.Unix(claims.Nbf, 0).Add(-tokenLeeway)) {
		return Identity{}, fmt.Errorf("%w: token not yet valid", ErrUnauthenticated)
	}
	if !audienceContains(claims.Aud, a.audience) {
		return Identity{}, fmt.Errorf("%w: token is not for this host (aud)", ErrUnauthenticated)
	}
	if !strings.HasPrefix(claims.Sub, "did:") || len(claims.Sub) == len("did:") {
		return Identity{}, fmt.Errorf("%w: sub must be a DID", ErrUnauthenticated)
	}
	// A node's dauth speaks for that node's own services, and for nobody else.
	if reg != nil && !slices.Contains(reg.IssuerDIDs, claims.Sub) {
		return Identity{}, fmt.Errorf("%w: sub is not registered for this issuer", ErrUnauthenticated)
	}
	scopes, err := identity.ParseScope(claims.Scope)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	if claims.Cnf == nil || claims.Cnf.JKT == "" {
		return Identity{}, fmt.Errorf("%w: token is not bound to a key (cnf.jkt)", ErrUnauthenticated)
	}
	// The proof is checked last, and recorded only once everything else
	// passed: it is single-use, and a request refused for its token or its
	// key should not spend it.
	if cred.Proof == "" {
		return Identity{}, fmt.Errorf("%w: a DPoP proof header is required", ErrUnauthenticated)
	}
	jkt, err := a.proofs.Verify(cred.Proof, cred.Method, a.audience+cred.Path, raw)
	if err != nil {
		// Every proof failure wraps dpop.ErrInvalid; anything else is this
		// host's trouble, not the caller's credentials. (Replays are caught by
		// remember below, which owns the proof store.)
		if !errors.Is(err, dpop.ErrInvalid) {
			return Identity{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		return Identity{}, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	if jkt != claims.Cnf.JKT {
		return Identity{}, fmt.Errorf("%w: the DPoP proof is not from the key the token is bound to", ErrUnauthenticated)
	}
	id := Identity{DID: claims.Sub, Scopes: scopes}
	subject, limit := claims.Sub, a.perSubject
	switch {
	case reg != nil:
		// Every node's dauth is the same DID, so its budget is counted per node,
		// and a registered issuer is always bounded.
		id.Node = reg.NodeID
		subject = reg.NodeID + " " + claims.Sub
	case a.unlimited[claims.Sub]:
		limit = 0
	}
	if cred.Admit != nil {
		if err := cred.Admit(id); err != nil {
			return Identity{}, err
		}
	}
	err = a.remember(ctx, cred.Proof, jkt, subject, limit)
	if errors.Is(err, ErrRateLimited) && cred.TakesBack != nil {
		back, asked := cred.TakesBack(id)
		if asked != nil {
			return Identity{}, fmt.Errorf("%w: %v", ErrUnavailable, asked)
		}
		if back {
			err = a.remember(ctx, cred.Proof, jkt, takesBackShare+subject, limit)
		}
	}
	if err != nil {
		return Identity{}, err
	}
	return id, nil
}

// takesBackShare before a subject is its second share, for what takes access back.
// No subject begins with it: they are a DID, or a node id and a DID.
const takesBackShare = "takes back: "

// remember records a proof that passed every other check, so it is accepted
// once. Only an accepted request spends its proof, and a caller over its share
// is refused alone: subject is whose share it counts against, and limit how
// many live proofs that share is, zero for no limit.
func (a *JWKSAuthenticator) remember(ctx context.Context, proof, jkt, subject string, limit int) error {
	jti, err := proofID(proof)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	now := time.Now()
	err = a.replay.RecordProof(ctx, store.Proof{JKT: jkt, JTI: jti, Subject: subject, Expires: now.Add(proofMaxAge + proofSkew)}, now, limit)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrProofReplayed):
		return fmt.Errorf("%w: invalid DPoP proof: proof replayed", ErrUnauthenticated)
	case errors.Is(err, store.ErrProofLimit):
		return fmt.Errorf("%w: %v", ErrRateLimited, err)
	default:
		// A full memory store or a database that did not answer: this host's
		// capacity, not the caller's credentials.
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
}

// SweepProofs deletes expired proofs from ps every interval until ctx ends:
// the Postgres store keeps no expiry of its own.
func SweepProofs(ctx context.Context, ps store.ProofStore, every time.Duration, log zerolog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if _, err := ps.DeleteExpiredProofs(ctx, now); err != nil && ctx.Err() == nil {
				log.Warn().Err(err).Msg("could not delete expired DPoP proofs")
			}
		}
	}
}

// proofID reads the jti of a proof Verify has accepted.
func proofID(proof string) (string, error) {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed DPoP proof")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("malformed DPoP proof")
	}
	var c struct {
		JTI string `json:"jti"`
	}
	if err := json.Unmarshal(payload, &c); err != nil || c.JTI == "" {
		return "", errors.New("DPoP proof has no jti")
	}
	return c.JTI, nil
}

// audienceContains reports whether a JWT aud claim, a string or an array of
// strings, names want, this host's normalised URL. Each value is compared
// after the same normalisation (sameHostURL), so the host is one URL wherever
// it is named.
func audienceContains(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want || sameHostURL(one, want)
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want || sameHostURL(a, want) {
				return true
			}
		}
	}
	return false
}
