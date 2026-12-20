package httpmw

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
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

// assertBudgetFree fails unless every byte of b, and every per-key share, is
// back: a leaked charge would pin the port at 429 for good.
func assertBudgetFree(t *testing.T, b *BodyBudget) {
	t.Helper()
	require.Eventually(t, func() bool {
		if !b.sem.TryAcquire(b.total) {
			return false
		}
		b.sem.Release(b.total)
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.keys) == 0
	}, 2*time.Second, 5*time.Millisecond, "budget not fully released")
}

// readAllHandler reads the whole body (capped at maxBody) and answers 200, or
// 429 for ErrBodyBudget and 500 for any other read error.
func readAllHandler(maxBody int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		switch {
		case errors.Is(err, ErrBodyBudget):
			w.Header().Set("Retry-After", "1")
			http.Error(w, err.Error(), http.StatusTooManyRequests)
		case err != nil:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
}

// Regression of verify-din §13: four connections that declare 32 MiB and send
// no body bytes used to pin a 128 MiB budget until ReadTimeout (a legitimate
// 2-byte request got 429 for ~5s). Charged as bytes arrive, they hold only the
// admission charge, and a small request is served at once.
func TestBodyBudget_StalledSendersDoNotStarve(t *testing.T) {
	t.Parallel()
	const maxBody = 32 << 20
	b := NewBodyBudget(128<<20, nil)
	srv := httptest.NewUnstartedServer(b.Middleware(maxBody)(readAllHandler(maxBody)))
	srv.Config.ReadTimeout = 5 * time.Second
	srv.Config.ReadHeaderTimeout = 5 * time.Second
	srv.Start()
	defer srv.Close()

	for range 4 {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		_, err = fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", maxBody)
		require.NoError(t, err)
	}
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(`{}`))
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "a small request must not wait behind stalled senders")
	assert.Less(t, time.Since(start), time.Second)
}

// headerKey keys the per-source share on X-Key, standing in for the relay DID.
func headerKey(r *http.Request) string { return r.Header.Get("X-Key") }

func keyedReq(key string, body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	r.Header.Set("X-Key", key)
	return r
}

// One source holds at most its share: while its first full-size request is
// in flight its second is shed, and another source still gets through.
func TestBodyBudget_PerKeyCap(t *testing.T) {
	t.Parallel()
	const maxBody = 256 << 10
	var rejected atomic.Int32
	b := NewBodyBudget(1<<20, func() { rejected.Add(1) }, WithPerKeyCap(headerKey, maxBody))
	mw := b.Middleware(maxBody)
	body := bytes.Repeat([]byte("x"), maxBody)

	read := make(chan struct{})
	unblock := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			close(read)
			<-unblock
		})).ServeHTTP(httptest.NewRecorder(), keyedReq("relay-a", body))
	}()
	select {
	case <-read:
	case <-time.After(2 * time.Second):
		t.Fatal("first request never read its body")
	}

	rec := httptest.NewRecorder()
	mw(readAllHandler(maxBody)).ServeHTTP(rec, keyedReq("relay-a", body))
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "the same source's second full request")
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.EqualValues(t, 1, rejected.Load())

	rec = httptest.NewRecorder()
	mw(readAllHandler(maxBody)).ServeHTTP(rec, keyedReq("relay-b", body))
	assert.Equal(t, http.StatusOK, rec.Code, "another source")

	close(unblock)
	<-done
	assertBudgetFree(t, b)
}

// A request admitted on its small admission charge that cannot get budget for
// the bytes it goes on to read fails the read with ErrBodyBudget, and the shed
// is counted.
func TestBodyBudget_ChargesAsBytesArrive(t *testing.T) {
	t.Parallel()
	const maxBody = 1 << 20
	var rejected atomic.Int32
	b := NewBodyBudget(200<<10, func() { rejected.Add(1) })
	mw := b.Middleware(maxBody)

	read := make(chan struct{})
	unblock := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			close(read)
			<-unblock
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, 120<<10))))
	}()
	select {
	case <-read:
	case <-time.After(2 * time.Second):
		t.Fatal("first request never read its body")
	}

	var readErr error
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusTeapot)
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, 100<<10))))
	assert.Equal(t, http.StatusTeapot, rec.Code, "admitted on the admission charge")
	assert.ErrorIs(t, readErr, ErrBodyBudget)
	assert.EqualValues(t, 1, rejected.Load())

	close(unblock)
	<-done
	assertBudgetFree(t, b)
}

func TestBodyBudget_ReleasedAfterPanic(t *testing.T) {
	t.Parallel()
	b := NewBodyBudget(1<<20, nil, WithPerKeyCap(headerKey, 512<<10))
	h := b.Middleware(512 << 10)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		panic("handler bug")
	}))
	func() {
		defer func() { assert.NotNil(t, recover()) }()
		h.ServeHTTP(httptest.NewRecorder(), keyedReq("relay-a", make([]byte, 300<<10)))
	}()
	assertBudgetFree(t, b)
}

func TestBodyBudget_ReleasedAfterEarlyReturn(t *testing.T) {
	t.Parallel()
	b := NewBodyBudget(1<<20, nil, WithPerKeyCap(headerKey, 512<<10))
	rec := httptest.NewRecorder()
	b.Middleware(512<<10)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", http.StatusForbidden)
	})).ServeHTTP(rec, keyedReq("relay-a", make([]byte, 300<<10)))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assertBudgetFree(t, b)
}

// A client that sends part of its body and hangs up: the read fails, the
// handler returns, and everything it was charged comes back.
func TestBodyBudget_ReleasedAfterClientDisconnect(t *testing.T) {
	t.Parallel()
	const maxBody = 1 << 20
	b := NewBodyBudget(4<<20, nil, WithPerKeyCap(remoteKey, maxBody))
	readErr := make(chan error, 1)
	srv := httptest.NewServer(b.Middleware(maxBody)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		readErr <- err
	})))
	defer srv.Close()

	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	require.NoError(t, err)
	_, err = fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", maxBody)
	require.NoError(t, err)
	_, err = c.Write(make([]byte, 300<<10)) // past the admission charge
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, c.Close())

	select {
	case err := <-readErr:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("handler never saw the disconnect")
	}
	assertBudgetFree(t, b)
}

func remoteKey(r *http.Request) string { return r.RemoteAddr }
