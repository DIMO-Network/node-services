package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/identity"
	"github.com/golang-jwt/jwt/v5"

	"github.com/DIMO-Network/node-services/relay/internal/checks"
	"github.com/DIMO-Network/node-services/relay/internal/links"
)

// SessionHeader carries a DIMO session token.
const SessionHeader = "X-Dimo-Session"

// Auth checks the two credentials a person can show: which DID they are (an
// identity token of DIMO's dauth, bound to a key they hold) and which wallet is
// theirs (a DIMO session).
type Auth struct {
	// BaseURL is this API's public origin: the audience of identity tokens, and
	// what the proofs name.
	BaseURL string
	// Issuer and Keys are dauth's sign-in surface's.
	Issuer string
	Keys   jwt.Keyfunc
	// SessionIssuer and SessionKeys are dex's, and SessionClient the one dex
	// client whose tokens count. Every app a driver logs in to holds a session
	// with that driver's address, so any other client's says nothing here.
	SessionIssuer string
	SessionKeys   jwt.Keyfunc
	SessionClient string
	// UseProof is links.Store.UseProof.
	UseProof func(ctx context.Context, jkt, jti string, keep time.Duration) error
}

// caller is who a request comes from. Either field may be empty, never both.
type caller struct {
	DID    string // proven by a token with the scope asked for and a fresh proof
	Wallet string // lower case
	// Signed is when the wallet's session was issued, and For the DID it names.
	Signed time.Time
	For    string
}

// connects is whether c's session lets c's DID connect the wallet's vehicles.
//
// A session lasts two weeks and is worth its wallet to whoever holds it, so one
// that leaked must not be enough to send the owner's data to a thief's node.
// Whoever signs in for connecting asks for the session with their DID as its
// nonce, which dex copies into it. The wallet signs in anew for that, and only
// the key of that DID can use the session here.
func (c caller) connects(now time.Time) bool {
	return c.DID != "" && c.For == c.DID && now.Sub(c.Signed) <= sessionAge
}

var (
	errUnauthorized = errors.New("unauthorized")
	errUnavailable  = errors.New("unavailable")
)

const (
	leeway   = 30 * time.Second
	proofAge = 2 * time.Minute
	// sessionAge is how old a session may be to connect a vehicle.
	sessionAge = time.Hour
	// maxToken bounds a credential before it is parsed.
	maxToken = 8 << 10
)

type identityClaims struct {
	jwt.RegisteredClaims
	Scope string                 `json:"scope"`
	CNF   *identity.Confirmation `json:"cnf"`
}

type sessionClaims struct {
	jwt.RegisteredClaims
	Address string `json:"ethereum_address"`
	Nonce   string `json:"nonce"`
}

// caller reads the request's credentials. One that is there and not good is an
// error, also when the other one is.
func (a *Auth) caller(r *http.Request, scope string) (caller, error) {
	var c caller
	var err error
	if r.Header.Get("Authorization") != "" {
		if c.DID, err = a.did(r, scope); err != nil {
			return caller{}, err
		}
	}
	if r.Header.Get(SessionHeader) != "" {
		if err = a.wallet(r, &c); err != nil {
			return caller{}, err
		}
	}
	if c == (caller{}) {
		return caller{}, fmt.Errorf("%w: sign in", errUnauthorized)
	}
	return c, nil
}

func (a *Auth) wallet(r *http.Request, c *caller) error {
	raw, err := single(r, SessionHeader)
	if err != nil {
		return err
	}
	var claims sessionClaims
	_, err = jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(a.SessionIssuer), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(leeway)).
		ParseWithClaims(raw, &claims, a.SessionKeys)
	if err != nil {
		return fmt.Errorf("%w: session: %w", errUnauthorized, err)
	}
	if !slices.Equal(claims.Audience, jwt.ClaimStrings{a.SessionClient}) {
		return fmt.Errorf("%w: the session is for another app", errUnauthorized)
	}
	address := checks.Address(claims.Address)
	if address == "" {
		return fmt.Errorf("%w: the session has no wallet", errUnauthorized)
	}
	c.Wallet, c.For = address, claims.Nonce
	if claims.IssuedAt != nil {
		c.Signed = claims.IssuedAt.Time
	}
	return nil
}

func (a *Auth) did(r *http.Request, scope string) (string, error) {
	value, err := single(r, "Authorization")
	if err != nil {
		return "", err
	}
	scheme, raw, _ := strings.Cut(value, " ")
	if !strings.EqualFold(scheme, dpop.TokenType) {
		return "", fmt.Errorf("%w: the identity token goes under the DPoP scheme", errUnauthorized)
	}
	var claims identityClaims
	_, err = jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(a.Issuer), jwt.WithAudience(a.BaseURL), jwt.WithExpirationRequired(), jwt.WithLeeway(leeway)).
		ParseWithClaims(raw, &claims, a.Keys)
	if err != nil {
		return "", fmt.Errorf("%w: identity token: %w", errUnauthorized, err)
	}
	if !links.ValidDID(claims.Subject) {
		return "", fmt.Errorf("%w: identity token: sub is not a did:dimo", errUnauthorized)
	}
	scopes, err := identity.ParseScope(claims.Scope)
	if err != nil || !slices.Contains(scopes, scope) {
		return "", fmt.Errorf("%w: identity token: it needs the scope %s", errUnauthorized, scope)
	}
	if claims.CNF == nil || claims.CNF.JKT == "" {
		return "", fmt.Errorf("%w: identity token: it is not bound to a key", errUnauthorized)
	}
	proof, err := single(r, dpop.HeaderName)
	if err != nil {
		return "", err
	}
	v := dpop.Verifier{MaxAge: proofAge, Skew: leeway} // UseProof remembers them
	jkt, err := v.Verify(proof, r.Method, a.BaseURL+r.URL.EscapedPath(), raw)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUnauthorized, err)
	}
	if jkt != claims.CNF.JKT {
		return "", fmt.Errorf("%w: the DPoP proof is by another key", errUnauthorized)
	}
	jti, err := proofID(proof)
	if err != nil {
		return "", err
	}
	switch err := a.UseProof(r.Context(), jkt, jti, proofAge+leeway); {
	case errors.Is(err, links.ErrReplayed):
		return "", fmt.Errorf("%w: %w", errUnauthorized, err)
	case err != nil:
		return "", fmt.Errorf("%w: %w", errUnavailable, err)
	}
	return claims.Subject, nil
}

// single is the value of a header that is there once.
func single(r *http.Request, name string) (string, error) {
	v := r.Header.Values(name)
	if len(v) != 1 || len(v[0]) > maxToken {
		return "", fmt.Errorf("%w: one %s header is needed", errUnauthorized, name)
	}
	return v[0], nil
}

// proofID is the jti of a proof that was verified.
func proofID(proof string) (string, error) {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return "", errUnauthorized
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errUnauthorized
	}
	var c struct {
		JTI string `json:"jti"`
	}
	if err := json.Unmarshal(b, &c); err != nil || c.JTI == "" {
		return "", errUnauthorized
	}
	return c.JTI, nil
}
