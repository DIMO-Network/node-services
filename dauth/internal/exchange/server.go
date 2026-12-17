package exchange

import (
	"net/http"

	"github.com/DIMO-Network/node-services/dauth/internal/oidc"
	"github.com/DIMO-Network/node-services/internal/httpmw"
)

// maxRequestBytes caps the exchange request body; the payload is small JSON.
const maxRequestBytes = 64 << 10

// Surface is the exchange's two handlers: the exchange itself, mounted at
// POST /exchange, and the discovery and JWKS routes, mounted under /exchange/.
type Surface struct {
	Exchange  http.Handler
	WellKnown http.Handler
}

// NewSurface wires the exchange behind the identity middleware, and CORS for
// corsOrigins in front of it (withCORS; none for an empty list). limit counts
// requests per caller DID, so it runs after the identity token is verified:
// an unverified DID would let a client pick a fresh bucket per request.
func NewSurface(h *Handler, identity *IdentityVerifier, wk *oidc.WellKnown, corsOrigins []string, limit httpmw.RateLimit) Surface {
	mux := http.NewServeMux()
	mux.Handle("GET /keys", wk.JWKS())
	mux.Handle("GET /.well-known/jwks.json", wk.JWKS())
	mux.Handle("GET /.well-known/openid-configuration", wk.Discovery())
	return Surface{
		Exchange:  withCORS(corsOrigins, httpmw.MaxBytes(maxRequestBytes)(identity.Middleware(rateLimit(limit)(h)))),
		WellKnown: mux,
	}
}

// rateLimit fills in the exchange's key (the verified caller DID) and its
// usual error body for a 429.
func rateLimit(limit httpmw.RateLimit) func(http.Handler) http.Handler {
	limit.Key = func(r *http.Request) string {
		c, _ := CallerFromContext(r.Context())
		return c.DID
	}
	limit.Reject = func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many exchange requests from this caller, retry shortly")
	}
	return limit.Middleware()
}
