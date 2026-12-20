package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/admit"
	"github.com/DIMO-Network/node-services/din/internal/server"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// chargingAdmitter parses like admit.Admitter: it counts the events, charges
// them through the request's charge, and only then does its (counted) work.
type chargingAdmitter struct {
	n     int
	works int
}

func (c *chargingAdmitter) Admit(ctx context.Context, _ string, _ []byte) ([]cloudevent.RawEvent, error) {
	if err := admit.Charge(ctx, c.n); err != nil {
		return nil, err
	}
	c.works++
	return make([]cloudevent.RawEvent, c.n), nil
}

func doRelay(h *Handlers, source string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("body"))
	req = req.WithContext(server.WithSource(req.Context(), source))
	rec := httptest.NewRecorder()
	h.Connection().ServeHTTP(rec, req)
	return rec
}

func TestConnection_RelayEventsPerSecond(t *testing.T) {
	adm := &chargingAdmitter{n: 400}
	var limited int
	h := &Handlers{
		Admitter: adm, Splitter: passSplitter{}, Publisher: &fakePublisher{}, Log: zerolog.Nop(),
		EventLimit:    httpmw.NewKeyedLimiter(500, 1000, 100),
		OnRateLimited: func() { limited++ },
	}

	assert.Equal(t, http.StatusOK, doRelay(h, "did:dimo:a").Code)
	assert.Equal(t, http.StatusOK, doRelay(h, "did:dimo:a").Code)
	rec := doRelay(h, "did:dimo:a")
	require.Equal(t, http.StatusTooManyRequests, rec.Code, rec.Body.String())
	secs, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	require.NoError(t, err, "Retry-After is whole seconds")
	assert.GreaterOrEqual(t, secs, 1)
	assert.Equal(t, 1, limited)
	assert.Equal(t, 2, adm.works, "the limited request never reached admission work")

	// Another relay is unaffected.
	assert.Equal(t, http.StatusOK, doRelay(h, "did:dimo:b").Code)
	assert.Equal(t, 1, limited)
}

func TestConnection_RelayEventsRetryAfterIsTheRefill(t *testing.T) {
	adm := &chargingAdmitter{n: 1000}
	h := &Handlers{
		Admitter: adm, Splitter: passSplitter{}, Publisher: &fakePublisher{}, Log: zerolog.Nop(),
		EventLimit: httpmw.NewKeyedLimiter(100, 1000, 100),
	}
	require.Equal(t, http.StatusOK, doRelay(h, "did:dimo:a").Code)
	rec := doRelay(h, "did:dimo:a")
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	got, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	require.NoError(t, err)
	assert.InDelta(t, 10, got, 1, "1000 events at 100/s")
}

func TestConnection_NoEventLimitPassesEverything(t *testing.T) {
	h := &Handlers{
		Admitter: &chargingAdmitter{n: 1000}, Splitter: passSplitter{}, Publisher: &fakePublisher{}, Log: zerolog.Nop(),
	}
	for range 5 {
		require.Equal(t, http.StatusOK, doRelay(h, "did:dimo:a").Code)
	}
}
