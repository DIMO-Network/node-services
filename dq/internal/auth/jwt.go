package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/dq/internal/graph"
	"github.com/DIMO-Network/node-services/internal/jwks"
	jwtmiddleware "github.com/auth0/go-jwt-middleware/v2"
	"github.com/auth0/go-jwt-middleware/v2/validator"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog"
)

// keysTTL is how long a key that dauth has removed is still taken, or until dauth
// answers. That answer itself may be cached for as long.
const keysTTL = 5 * time.Minute

// tokenValidator checks dauth's access tokens for the HTTP middleware and the gRPC fetch
// interceptor, so both enforce identical token semantics. The key set outlives dauth's
// answers: while dauth is away, tokens it signed are good until they expire.
type tokenValidator struct {
	*validator.Validator
	keys *jwks.Set
}

// keyID is the context key of the ID of the key a token names, which the validator
// doesn't give its key function.
type keyID struct{}

// newValidator checks RS256, the issuer, the audience, the times and the *DQClaim custom
// claims.
func newValidator(issuer, jwksURI, audience string, log *zerolog.Logger) (*tokenValidator, error) {
	if jwksURI == "" {
		return nil, errors.New("the URL of the token issuer's key set is required")
	}
	if audience == "" {
		return nil, errors.New("token audience is required")
	}
	t := &tokenValidator{keys: jwks.Remote(jwksURI, func(err error) {
		log.Warn().Err(err).Str("url", jwksURI).Msg("fetching dauth's token keys failed")
	})}
	t.keys.TTL = keysTTL
	var err error
	t.Validator, err = validator.New(
		func(ctx context.Context) (any, error) {
			kid, _ := ctx.Value(keyID{}).(string)
			if k, ok := t.keys.Key(ctx, kid); ok {
				return k, nil
			}
			return nil, errors.New("unknown signing key")
		},
		validator.RS256,
		issuer,
		[]string{audience},
		validator.WithCustomClaims(func() validator.CustomClaims { return &DQClaim{} }),
	)
	return t, err
}

// ValidateToken returns the *validator.ValidatedClaims of a good token.
func (t *tokenValidator) ValidateToken(ctx context.Context, raw string) (any, error) {
	head, _, _ := strings.Cut(raw, ".")
	b, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return nil, fmt.Errorf("token header: %w", err)
	}
	var h struct {
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("token header: %w", err)
	}
	return t.Validator.ValidateToken(context.WithValue(ctx, keyID{}, h.KID), raw)
}

// NewJWTMiddleware creates JWT middleware with the given dauth issuer, JWKS
// URI and audience. The token may be presented under the DPoP scheme (RFC
// 9449) or as a Bearer; the DPoP middleware then binds it either way.
func NewJWTMiddleware(issuer, jwksURI, audience string, log *zerolog.Logger) (*jwtmiddleware.JWTMiddleware, error) {
	jwtValidator, err := newValidator(issuer, jwksURI, audience, log)
	if err != nil {
		return nil, fmt.Errorf("failed to create validator: %w", err)
	}
	middleware := jwtmiddleware.New(
		jwtValidator.ValidateToken,
		jwtmiddleware.WithErrorHandler(ErrorHandler),
		jwtmiddleware.WithCredentialsOptional(true),
		jwtmiddleware.WithTokenExtractor(accessTokenFromHeader),
	)
	return middleware, nil
}

// accessTokenFromHeader reads the access token from the Authorization header
// under either the DPoP or the Bearer scheme.
func accessTokenFromHeader(r *http.Request) (string, error) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", nil
	}
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || (!strings.EqualFold(scheme, "DPoP") && !strings.EqualFold(scheme, "Bearer")) {
		return "", errors.New("authorization header must use the DPoP or Bearer scheme")
	}
	return strings.TrimSpace(token), nil
}

// AddClaimHandler extracts the *DQClaim from the validated JWT and stores it in
// the request context under two keys:
//   - DQClaimContextKey{}: used by @requiresVehicleToken and the ability directives
//   - graph.ClaimsContextKey{}: used by the cloud event resolvers and the per-signal filter
func AddClaimHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := GetValidatedClaims(r.Context())
		if !ok || claims.CustomClaims == nil {
			next.ServeHTTP(w, r)
			return
		}
		dqClaim, ok := claims.CustomClaims.(*DQClaim)
		if !ok {
			zerolog.Ctx(r.Context()).Error().Msg("could not cast claims to DQClaim")
			jwtmiddleware.DefaultErrorHandler(w, r, jwtmiddleware.ErrJWTMissing)
			return
		}
		ctx := context.WithValue(r.Context(), DQClaimContextKey{}, dqClaim)
		ctx = context.WithValue(ctx, graph.ClaimsContextKey{}, &dqClaim.Token)
		next.ServeHTTP(w, r.Clone(ctx))
	})
}

// GetValidatedClaims returns the validated JWT claims from the request context.
func GetValidatedClaims(ctx context.Context) (*validator.ValidatedClaims, bool) {
	claim := ctx.Value(jwtmiddleware.ContextKey{})
	if claim == nil {
		return nil, false
	}
	vc, ok := claim.(*validator.ValidatedClaims)
	return vc, ok
}

var jwtRejectedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "dq_jwt_rejected_total",
	Help: "Requests whose access token was rejected, by reason: missing, malformed_header or invalid.",
}, []string{"reason"})

// rejectReason maps a middleware error onto the bounded counter label.
func rejectReason(err error) string {
	switch {
	case errors.Is(err, jwtmiddleware.ErrJWTMissing):
		return "missing"
	case errors.Is(err, jwtmiddleware.ErrJWTInvalid):
		return "invalid"
	default:
		// The only other error the middleware raises is a token extraction failure.
		return "malformed_header"
	}
}

// ErrorHandler counts a rejected token, logs it at debug (any caller can
// trigger it, so it must not flood the error log) and delegates to the default
// error handler, which fixes the HTTP response.
func ErrorHandler(w http.ResponseWriter, r *http.Request, err error) {
	reason := rejectReason(err)
	jwtRejectedTotal.WithLabelValues(reason).Inc()
	zerolog.Ctx(r.Context()).Debug().Err(err).Str("reason", reason).Msg("token rejected")
	jwtmiddleware.DefaultErrorHandler(w, r, err)
}
