package exchange

import (
	"net/http"
	"slices"
)

// withCORS lets the listed browser origins call POST /exchange: the login
// exchanges its own dauth session for a token about the person's own car
// (documents:write for din, documents:read for dq). It answers an OPTIONS
// preflight from an allowed origin itself, before the identity middleware,
// and adds the allow-origin header to the real responses, exposing
// Retry-After and WWW-Authenticate. Any other origin gets none of these, and
// the browser blocks the call; the request itself still needs the identity
// token and DPoP proof, so CORS grants nothing. Every response carries Vary:
// Origin. With no origins (EXCHANGE_CORS_ORIGINS unset), /exchange stays
// server-to-server only and sends no CORS headers.
func withCORS(origins []string, next http.Handler) http.Handler {
	if len(origins) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if origin == "" || !slices.Contains(origins, origin) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, DPoP")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Access-Control-Expose-Headers", "Retry-After, WWW-Authenticate")
		next.ServeHTTP(w, r)
	})
}
