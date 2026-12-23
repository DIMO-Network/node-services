package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/DIMO-Network/node-services/din/internal/admit"
	"github.com/DIMO-Network/node-services/din/internal/convert"
	"github.com/DIMO-Network/node-services/din/internal/server"
	"github.com/DIMO-Network/node-services/internal/ingest"
)

// A relay that asks gets the list in place of the text; one that doesn't gets
// exactly what it always did.
func TestConnection_ListsRefusals(t *testing.T) {
	refused := []ingest.Refused{{Index: 2, ID: "c", Code: ingest.CodeNoGrant}, {Index: 5, ID: "f", Code: ingest.CodeUnavailable}}
	for name, tc := range map[string]struct {
		err    error
		status int
		header string
		retry  string
	}{
		"no grant":  {fmt.Errorf("%w: %w", admit.ErrForbidden, &admit.Refusal{Code: "not_covered"}), 403, "grant:not_covered", ""},
		"malformed": {fmt.Errorf("%w: time", convert.ErrValidation), 400, "event", ""},
		"down":      {admit.ErrUnavailable, 503, "", "5"},
	} {
		t.Run(name, func(t *testing.T) {
			first := fmt.Errorf("event 2 (c): %w", tc.err)
			post := func(accept string, err error) *httptest.ResponseRecorder {
				h := &Handlers{Admitter: &fakeAdmitter{err: err}, Splitter: passSplitter{}, Publisher: &fakePublisher{}, Log: zerolog.Nop()}
				req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("[]"))
				if accept != "" {
					req.Header.Set("Accept", accept)
				}
				rec := httptest.NewRecorder()
				h.Connection().ServeHTTP(rec, req.WithContext(server.WithSource(req.Context(), "did:dimo:flespi")))
				return rec
			}
			plain := post("", first)
			listed := post(ingest.RefusalsType, &admit.RefusedError{Err: first, Refused: refused})
			for _, rec := range []*httptest.ResponseRecorder{plain, listed} {
				if rec.Code != tc.status || rec.Header().Get(server.RefusalHeader) != tc.header || rec.Header().Get("Retry-After") != tc.retry {
					t.Fatalf("got %d %v", rec.Code, rec.Header())
				}
			}
			if got := plain.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
				t.Fatalf("plain: %q", got)
			}
			if got := listed.Header().Get("Content-Type"); got != ingest.RefusalsType {
				t.Fatalf("listed: %q", got)
			}
			var got ingest.Refusals
			if err := json.Unmarshal(listed.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Message != strings.TrimSpace(plain.Body.String()) || len(got.Refused) != 2 || got.Refused[0] != refused[0] || got.Refused[1] != refused[1] {
				t.Fatalf("got %+v", got)
			}
			// Asked, and nothing to list.
			if rec := post(ingest.RefusalsType, first); rec.Body.String() != plain.Body.String() || rec.Header().Get("Content-Type") != plain.Header().Get("Content-Type") {
				t.Fatalf("got %s", rec.Body)
			}
		})
	}
}
