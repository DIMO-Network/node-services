package handler

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/admit"
	"github.com/DIMO-Network/node-services/din/internal/convert"
	"github.com/DIMO-Network/node-services/din/internal/server"
	"github.com/DIMO-Network/node-services/din/internal/stream"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func admitCount(outcome string) float64 {
	return testutil.ToFloat64(server.AdmitTotal.WithLabelValues(outcome))
}

func connectionAs(t *testing.T, h *Handlers, source, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req = req.WithContext(server.WithSource(req.Context(), source))
	rec := httptest.NewRecorder()
	h.Connection().ServeHTTP(rec, req)
	return rec
}

// Every way a connection request can end lands in din_admit_total under one
// outcome, and an admitted batch counts ok exactly once.
func TestConnection_CountsAdmitOutcome(t *testing.T) {
	ev := []cloudevent.RawEvent{statusEvent("a"), statusEvent("b")}
	cases := []struct {
		name    string
		h       *Handlers
		source  string
		want    int
		outcome string // "" counts nothing
	}{
		{"ok", &Handlers{Admitter: &fakeAdmitter{events: ev}, Publisher: &fakePublisher{}}, "did:dimo:r", 200, server.OutcomeOK},
		{"not a relay", &Handlers{Admitter: &fakeAdmitter{}}, "0xabc", 403, server.OutcomeNotRelay},
		{"relay ingest off", &Handlers{}, "did:dimo:r", 403, server.OutcomeForbidden},
		{"forbidden", &Handlers{Admitter: &fakeAdmitter{err: admit.ErrForbidden}}, "did:dimo:r", 403, server.OutcomeForbidden},
		{"invalid", &Handlers{Admitter: &fakeAdmitter{err: fmt.Errorf("%w: x", convert.ErrValidation)}}, "did:dimo:r", 400, server.OutcomeInvalid},
		{"too many events", &Handlers{Admitter: &fakeAdmitter{err: admit.ErrTooManyEvents}}, "did:dimo:r", 413, server.OutcomeInvalid},
		{"payload too large", &Handlers{Admitter: &fakeAdmitter{events: ev}, Publisher: &fakePublisher{batchErr: stream.ErrPayloadTooLarge}}, "did:dimo:r", 413, server.OutcomeInvalid},
		{"admission unavailable", &Handlers{Admitter: &fakeAdmitter{err: admit.ErrUnavailable}}, "did:dimo:r", 503, server.OutcomeUnavailable},
		{"publish unavailable", &Handlers{Admitter: &fakeAdmitter{events: ev}, Publisher: &fakePublisher{batchErr: stream.ErrUnavailable}}, "did:dimo:r", 503, server.OutcomeUnavailable},
		{"relay event rate", &Handlers{Admitter: &fakeAdmitter{err: &admit.RateLimitedError{RetryAfter: time.Second}}}, "did:dimo:r", 429, server.OutcomeLimited},
		{"internal", &Handlers{Admitter: &fakeAdmitter{events: ev}, Publisher: &fakePublisher{batchErr: errors.New("boom")}}, "did:dimo:r", 500, server.OutcomeUnavailable},
		// The body budget's own hook counts a shed, so the handler adds nothing.
		{"body budget shed", &Handlers{Admitter: &fakeAdmitter{err: httpmw.ErrBodyBudget}}, "did:dimo:r", 429, ""},
	}
	outcomes := []string{server.OutcomeOK, server.OutcomeForbidden, server.OutcomeInvalid, server.OutcomeUnavailable, server.OutcomeLimited, server.OutcomeNotRelay}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.h.Splitter = passSplitter{}
			tc.h.Log = zerolog.Nop()
			before := map[string]float64{}
			for _, o := range outcomes {
				before[o] = admitCount(o)
			}
			rec := connectionAs(t, tc.h, tc.source, "body")
			require.Equal(t, tc.want, rec.Code)
			for _, o := range outcomes {
				want := 0.0
				if o == tc.outcome {
					want = 1
				}
				require.Equal(t, want, admitCount(o)-before[o], "outcome %s", o)
			}
		})
	}
}

type syncBuf struct{ bytes.Buffer }

func TestConnection_ForbiddenWarnIsSampled(t *testing.T) {
	var buf syncBuf
	h := &Handlers{
		Admitter: &fakeAdmitter{err: fmt.Errorf("%w: signature does not match", admit.ErrForbidden)},
		Splitter: passSplitter{},
		Log:      zerolog.New(&buf),
	}
	body := `[{"id":"evt-first","signature":"SECRETSIG"},{"id":"evt-2"}]`
	for range 20 {
		require.Equal(t, 403, connectionAs(t, h, "did:dimo:r", body).Code)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.Len(t, lines, 5, "at most 5 refusal lines a minute")
	require.Contains(t, lines[0], `"source":"did:dimo:r"`)
	require.Contains(t, lines[0], "signature does not match")
	require.Contains(t, lines[0], `"first_event_id":"evt-first"`)
	require.NotContains(t, buf.String(), "SECRETSIG")
}

// The handler's own 401 (no source in the context) is a not_relay outcome.
func TestConnection_MissingIdentityCountsNotRelay(t *testing.T) {
	before := admitCount(server.OutcomeNotRelay)
	h := &Handlers{Admitter: &fakeAdmitter{}, Log: zerolog.Nop()}
	rec := httptest.NewRecorder()
	h.Connection().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x")))
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Equal(t, 1.0, admitCount(server.OutcomeNotRelay)-before)
}

// failingBody fails its first Read, the way a stalled relay hits the
// listener's ReadTimeout or a client disconnects part-way through the body.
type failingBody struct{ err error }

func (b failingBody) Read([]byte) (int, error) { return 0, b.err }

// A body that cannot be read (timeout, disconnect) is the sender's: 408,
// counted invalid, logged through the sampled refusal Warn, never an Error.
// A body over its cap stays 413.
func TestConnection_BodyReadFailure(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"read timeout", os.ErrDeadlineExceeded, http.StatusRequestTimeout},
		{"client gone", io.ErrUnexpectedEOF, http.StatusRequestTimeout},
		{"over the cap", &http.MaxBytesError{Limit: 10}, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf syncBuf
			h := &Handlers{Admitter: &fakeAdmitter{}, Splitter: passSplitter{}, Log: zerolog.New(&buf)}
			invalid, unavailable := admitCount(server.OutcomeInvalid), admitCount(server.OutcomeUnavailable)
			req := httptest.NewRequest(http.MethodPost, "/", failingBody{err: tc.err})
			req = req.WithContext(server.WithSource(req.Context(), "did:dimo:r"))
			rec := httptest.NewRecorder()
			h.Connection().ServeHTTP(rec, req)
			require.Equal(t, tc.want, rec.Code)
			require.Equal(t, 1.0, admitCount(server.OutcomeInvalid)-invalid)
			require.Equal(t, 0.0, admitCount(server.OutcomeUnavailable)-unavailable)
			require.NotContains(t, buf.String(), `"level":"error"`)
			if tc.want == http.StatusRequestTimeout {
				require.Contains(t, buf.String(), `"level":"warn"`)
				require.Contains(t, buf.String(), "request refused")
			}
		})
	}
}
