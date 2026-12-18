package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func serve(srv *http.Server, method, target, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(`{}`))
	req.RemoteAddr = "10.0.0.1:4444"
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}

// /v2/documents goes to its own handler, which does its own authorization.
func TestDocumentsServer_DocumentsRoute(t *testing.T) {
	docsReached := 0
	docs := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		docsReached++
		w.WriteHeader(http.StatusAccepted)
	})
	srv := NewDocumentsServer(DocumentsServerConfig{Documents: docs})

	for _, method := range []string{http.MethodPost, http.MethodOptions} {
		rec := serve(srv, method, "/v2/documents", "")
		assert.Equal(t, http.StatusAccepted, rec.Code, method)
	}
	assert.Equal(t, 2, docsReached)
}

// v1 attestation is retired: every other path, with or without a Bearer
// token, is 410 Gone and says where documents go now.
func TestDocumentsServer_V1PathsAreGone(t *testing.T) {
	docs := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("only /v2/documents reaches the documents handler")
	})
	srv := NewDocumentsServer(DocumentsServerConfig{Documents: docs})

	for _, path := range []string{"/", "/v2/documents/", "/v2/documents/x", "/v2/document", "/V2/documents", "/attestation"} {
		for _, bearer := range []string{"", "eyJhbGciOiJSUzI1NiJ9.e30.sig"} {
			rec := serve(srv, http.MethodPost, path, bearer)
			assert.Equal(t, http.StatusGone, rec.Code, path)
			assert.Contains(t, rec.Body.String(), RetiredV1Message, path)
		}
	}
}

// Without a documents handler, /v2/documents is 404 and the v1 paths are
// still 410.
func TestDocumentsServer_NoDocumentsHandler(t *testing.T) {
	srv := NewDocumentsServer(DocumentsServerConfig{})
	assert.Equal(t, http.StatusNotFound, serve(srv, http.MethodPost, "/v2/documents", "").Code)
	assert.Equal(t, http.StatusGone, serve(srv, http.MethodPost, "/", "").Code)
}

// The listener is rate limited per remote address.
func TestDocumentsServer_RateLimited(t *testing.T) {
	docs := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	srv := NewDocumentsServer(DocumentsServerConfig{RateLimitRPS: 1, RateLimitBurst: 1, Documents: docs})

	assert.Equal(t, http.StatusAccepted, serve(srv, http.MethodPost, "/v2/documents", "").Code)
	assert.Equal(t, http.StatusTooManyRequests, serve(srv, http.MethodPost, "/v2/documents", "").Code)
}

// A panic in the documents handler is a logged 500, like any other.
func TestDocumentsServer_DocumentsPanicRecovered(t *testing.T) {
	docs := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") })
	srv := NewDocumentsServer(DocumentsServerConfig{Documents: docs})
	assert.Equal(t, http.StatusInternalServerError, serve(srv, http.MethodPost, "/v2/documents", "").Code)
}

// Defaults fill in an empty config.
func TestDocumentsServer_Defaults(t *testing.T) {
	srv := NewDocumentsServer(DocumentsServerConfig{})
	assert.Equal(t, DefaultAttestationAddr, srv.Addr)
	assert.Equal(t, DefaultTimeout, srv.ReadTimeout)
	assert.Equal(t, DefaultWriteTimeout, srv.WriteTimeout)
}
