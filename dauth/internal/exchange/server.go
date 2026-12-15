package exchange

import (
	"net/http"

	"github.com/DIMO-Network/node-services/dauth/internal/httpmw"
	"github.com/DIMO-Network/node-services/dauth/internal/oidc"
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
// corsOrigins in front of it (withCORS; none for an empty list).
func NewSurface(h *Handler, identity *IdentityVerifier, wk *oidc.WellKnown, corsOrigins []string) Surface {
	mux := http.NewServeMux()
	mux.Handle("GET /keys", wk.JWKS())
	mux.Handle("GET /.well-known/jwks.json", wk.JWKS())
	mux.Handle("GET /.well-known/openid-configuration", wk.Discovery())
	return Surface{
		Exchange:  withCORS(corsOrigins, httpmw.MaxBytes(maxRequestBytes)(identity.Middleware(h))),
		WellKnown: mux,
	}
}
