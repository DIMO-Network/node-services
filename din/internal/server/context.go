// Package server provides the HTTP listeners for the din ingest path: an
// mTLS connection server, the attestation listener (which since v1 attestation
// was retired serves only POST /v2/documents), and an operational server
// (ping/ready/metrics). On the connection server, middleware injects the
// verified client certificate's source into the request context; the business
// handler is supplied by the caller.
package server

import "context"

type contextKey struct{ name string }

var sourceKey = &contextKey{name: "dimo_cloudevent_source"}

// WithSource returns a copy of ctx carrying the authenticated source: a
// relay's DID from the client certificate's URI SAN, or a connection license
// address from its CN.
func WithSource(ctx context.Context, source string) context.Context {
	return context.WithValue(ctx, sourceKey, source)
}

// SourceFromContext returns the authenticated source address injected by
// the connection server's middleware.
func SourceFromContext(ctx context.Context) (string, bool) {
	source, ok := ctx.Value(sourceKey).(string)
	return source, ok
}
