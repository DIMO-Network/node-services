package server

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// FuzzCertSource drives certSource and CertSourceKey with arbitrary URI SAN
// strings and arbitrary certificate bytes. The relay DID it returns keys the
// per-relay rate limit and body budget and becomes the event's source, so it
// must never panic and must always be a did: URI, or the lookup must say there
// is none and the key must fall back to the remote address.
func FuzzCertSource(f *testing.F) {
	ca := newTestCA(f, "fuzz ca")
	relay := ca.issueRelay(f)

	f.Add(relay.Certificate[0], testRelayDID, "203.0.113.7:4433")
	f.Add([]byte{}, "did:dimo:flespi", "[2001:db8::1]:443")
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00}, "did:", "")
	f.Add([]byte{}, "https://example.com/did:dimo:x", "no-port")
	f.Add([]byte{}, "did:dimo:a b", "203.0.113.7:4433")
	f.Add([]byte{}, "did:%zz", "x")
	f.Add([]byte{}, "DID:dimo:x", "x")
	f.Add([]byte{}, "did:?q=1#f", "x")

	f.Fuzz(func(t *testing.T, der []byte, san, remote string) {
		leaves := []*x509.Certificate{{}}
		if parsed, err := x509.ParseCertificate(der); err == nil {
			leaves = append(leaves, parsed)
		}
		if u, err := url.Parse(san); err == nil {
			leaves = append(leaves, &x509.Certificate{URIs: []*url.URL{{Scheme: "https", Host: "x"}, u}})
		}
		for _, leaf := range leaves {
			source, ok := certSource(leaf)
			if ok != (source != "") {
				t.Fatalf("certSource = %q, %v", source, ok)
			}
			if ok && !strings.HasPrefix(source, "did:") {
				t.Fatalf("source %q is not a DID", source)
			}
			r := &http.Request{RemoteAddr: remote, TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}}
			key := CertSourceKey(r)
			if ok && key != source {
				t.Fatalf("key = %q, want the relay DID %q", key, source)
			}
			if !ok && key != remoteIPKey(r) {
				t.Fatalf("key = %q, want the remote key %q", key, remoteIPKey(r))
			}
		}
	})
}
