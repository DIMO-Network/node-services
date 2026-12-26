package taggrant

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/vektah/gqlparser/v2/gqlerror"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// UnavailableMessage is what a caller is told when the org host gave no
// answer: the request may pass on retry, and says nothing of what the token
// covers.
const UnavailableMessage = "tag membership cannot be checked right now, retry"

// ErrDisabled is that no resolver is installed: this dq does not ask an org
// host, and a tag grant grants nothing here.
var ErrDisabled = errors.New("tag grants are not served here")

type ctxKey struct{}

// scope is one request's use of a resolver. It remembers what each subject
// resolved to, so every check of the request judges a subject by the same
// answer, even when the resolver's cache turns over while the request runs.
type scope struct {
	resolver *Resolver

	mu       sync.Mutex
	resolved map[resolvedKey]*tokenclaims.Token
}

// resolvedKey names one resolution. The token is part of it because a request
// can hold its claim under two context keys, and a test more than one token.
type resolvedKey struct {
	tok     *tokenclaims.Token
	subject string
}

// With returns ctx carrying r for one request: For and Vehicles then resolve
// tag grants with it. Call it once for each request. A nil r returns ctx as it
// is, and tag grants grant nothing.
func With(ctx context.Context, r *Resolver) context.Context {
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, &scope{resolver: r, resolved: map[resolvedKey]*tokenclaims.Token{}})
}

// For returns the token to judge a read of subject by: Resolver.Resolve with
// the resolver in ctx. With none installed it returns tok as it is. An error
// wraps ErrUnavailable.
func For(ctx context.Context, tok *tokenclaims.Token, subject string) (*tokenclaims.Token, error) {
	s, _ := ctx.Value(ctxKey{}).(*scope)
	if s == nil || tok == nil {
		return tok, nil
	}
	key := resolvedKey{tok: tok, subject: subject}
	s.mu.Lock()
	out, ok := s.resolved[key]
	s.mu.Unlock()
	if ok {
		return out, nil
	}
	out, err := s.resolver.Resolve(ctx, tok, subject)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	// Two fields may have resolved at once; the first one stored stands.
	if prev, ok := s.resolved[key]; ok {
		out = prev
	} else {
		s.resolved[key] = out
	}
	s.mu.Unlock()
	return out, nil
}

// Vehicles is Resolver.Vehicles with the resolver in ctx, and ErrDisabled when
// none is installed.
func Vehicles(ctx context.Context, tok *tokenclaims.Token, tag, delegation, after string, limit int) (*Page, error) {
	s, _ := ctx.Value(ctxKey{}).(*scope)
	if s == nil {
		return nil, ErrDisabled
	}
	return s.resolver.Vehicles(ctx, tok, tag, delegation, after, limit)
}

// Middleware installs r for each HTTP request (With). A nil r returns next
// unchanged.
func Middleware(r *Resolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if r == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(With(req.Context(), r)))
		})
	}
}

// UnaryInterceptor installs r for each gRPC call (With).
func UnaryInterceptor(r *Resolver) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(With(ctx, r), req)
	}
}

// GraphQLError is the field error for a resolution that failed: coded
// SERVICE_UNAVAILABLE, so the caller can tell it from a refusal and retry.
func GraphQLError(ctx context.Context, err error) *gqlerror.Error {
	return errorhandler.NewErrorWithMsg(ctx, err, UnavailableMessage, errorhandler.CodeServiceUnavailable)
}

// GRPCError is GraphQLError for a gRPC call: Unavailable, which clients retry.
func GRPCError() error {
	return status.Error(codes.Unavailable, UnavailableMessage)
}
