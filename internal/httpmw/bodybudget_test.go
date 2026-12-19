package httpmw

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const budgetRejectBody = "server is at its in-flight body limit; retry shortly\n"

func budgetReq(contentLength int64) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(""))
	r.ContentLength = contentLength
	return r
}

// hold serves r through h in a goroutine and returns once the handler is
// running; the returned func releases it and waits for it to finish.
func hold(t *testing.T, mw func(http.Handler) http.Handler, r *http.Request) (release func()) {
	t.Helper()
	entered := make(chan struct{})
	unblock := make(chan struct{})
	done := make(chan struct{})
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-unblock
	}))
	go func() {
		defer close(done)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("held request was not admitted")
	}
	return func() { close(unblock); <-done }
}

func serveBudget(mw func(http.Handler) http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, r)
	return rec
}

func TestBodyBudget_AdmitsWithinBudget(t *testing.T) {
	t.Parallel()
	mw := NewBodyBudget(100, nil).Middleware(1000)
	release := hold(t, mw, budgetReq(40))
	defer release()
	assert.Equal(t, http.StatusOK, serveBudget(mw, budgetReq(40)).Code)
}

func TestBodyBudget_RejectsOverBudget(t *testing.T) {
	t.Parallel()
	var rejected atomic.Int32
	mw := NewBodyBudget(100, func() { rejected.Add(1) }).Middleware(1000)
	release := hold(t, mw, budgetReq(80))

	rec := serveBudget(mw, budgetReq(40))
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, budgetRejectBody, rec.Body.String())
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.EqualValues(t, 1, rejected.Load())

	release()
	assert.Equal(t, http.StatusOK, serveBudget(mw, budgetReq(40)).Code)
}

func TestBodyBudget_UnknownLengthChargesCap(t *testing.T) {
	t.Parallel()
	mw := NewBodyBudget(100, nil).Middleware(60)
	release := hold(t, mw, budgetReq(-1))
	defer release()
	assert.Equal(t, http.StatusTooManyRequests, serveBudget(mw, budgetReq(50)).Code)
}

func TestBodyBudget_ChargeNeverExceedsBudget(t *testing.T) {
	t.Parallel()
	mw := NewBodyBudget(100, nil).Middleware(1000)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- serveBudget(mw, budgetReq(500)) }()
	select {
	case rec := <-done:
		require.Equal(t, http.StatusOK, rec.Code)
	case <-time.After(2 * time.Second):
		t.Fatal("request larger than the whole budget was never admitted")
	}
}

func TestBodyBudget_Disabled(t *testing.T) {
	t.Parallel()
	for _, b := range []*BodyBudget{NewBodyBudget(0, nil), nil} {
		assert.Equal(t, http.StatusOK, serveBudget(b.Middleware(10), budgetReq(1<<30)).Code)
	}
}

// Content-Length 0 is a known empty body (an unknown length is -1), so it is
// charged 1 byte, not maxBody: a flood of empty requests cannot hold the
// budget a real post needs.
func TestBodyBudget_EmptyBodyChargesOne(t *testing.T) {
	t.Parallel()
	mw := NewBodyBudget(100, nil).Middleware(60)
	release := hold(t, mw, budgetReq(0))
	defer release()
	assert.Equal(t, http.StatusOK, serveBudget(mw, budgetReq(99)).Code)
}
