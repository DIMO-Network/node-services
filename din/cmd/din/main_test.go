package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/din/internal/config"
	"github.com/DIMO-Network/node-services/din/internal/handler"
	"github.com/DIMO-Network/node-services/din/internal/server"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
)

// maintConfig must copy every maintenance-tuning field from settings — in
// particular ConsumerStaleness (LAKE_CONSUMER_STALENESS), which was previously
// dropped, silently pinning the consumer-protection floor to its 1h default
// and making it impossible to widen the window for a lagging dq (SR-2).
func TestMaintConfigFromSettings(t *testing.T) {
	s := config.Settings{
		LakeMaintInterval:     5 * time.Minute,
		LakeSnapshotKeep:      48 * time.Hour,
		LakeConsumerStaleness: 2 * time.Hour,
	}
	got := maintConfig(s)
	if got.Interval != s.LakeMaintInterval {
		t.Errorf("Interval = %v, want %v", got.Interval, s.LakeMaintInterval)
	}
	if got.SnapshotKeep != s.LakeSnapshotKeep {
		t.Errorf("SnapshotKeep = %v, want %v", got.SnapshotKeep, s.LakeSnapshotKeep)
	}
	if got.ConsumerStaleness != s.LakeConsumerStaleness {
		t.Errorf("ConsumerStaleness = %v, want %v", got.ConsumerStaleness, s.LakeConsumerStaleness)
	}
}

func TestEraseConfigFromSettings(t *testing.T) {
	s := config.Settings{EraseInterval: 45 * time.Second, EraseSettle: 20 * time.Minute, LakeSnapshotKeep: 72 * time.Hour}
	got := eraseConfig(s)
	if got.Interval != s.EraseInterval || got.Settle != s.EraseSettle || got.SnapshotRetention != s.LakeSnapshotKeep {
		t.Errorf("eraseConfig = %+v, want interval %v settle %v retention %v", got, s.EraseInterval, s.EraseSettle, s.LakeSnapshotKeep)
	}
}

func TestCheckEraseNATS(t *testing.T) {
	if err := checkEraseNATS(config.Settings{EraseDirectoryURL: "https://d.example", NATSMode: "embedded"}); err == nil {
		t.Error("embedded NATS with the eraser on must be refused")
	}
	if err := checkEraseNATS(config.Settings{EraseDirectoryURL: "https://d.example", NATSMode: "external"}); err != nil {
		t.Errorf("external NATS refused: %v", err)
	}
	if err := checkEraseNATS(config.Settings{NATSMode: "embedded"}); err != nil {
		t.Errorf("eraser off must not constrain NATS: %v", err)
	}
}

// Each listener gets its own budget, sized from its own setting: holding the
// documents budget full sheds the next documents request, labelled
// "documents", while the connection budget still admits.
func TestNewBodyBudgets_OnePerListener(t *testing.T) {
	var mu sync.Mutex
	var rejected []string
	conn, docs := newBodyBudgets(config.Settings{MaxInflightBodyBytes: 1000, MaxInflightDocumentBodyBytes: 10}, func(l string) {
		mu.Lock()
		defer mu.Unlock()
		rejected = append(rejected, l)
	})
	if conn == docs {
		t.Fatal("listeners share one budget")
	}
	if conn.Total() != 1000 || docs.Total() != 10 {
		t.Fatalf("totals = %d / %d, want 1000 / 10", conn.Total(), docs.Total())
	}

	entered, unblock := make(chan struct{}), make(chan struct{})
	held := docs.Middleware(10)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-unblock
	}))
	defer close(unblock)
	go held.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", strings.NewReader("0123456789")))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first documents request never reached its handler")
	}

	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	post := func(b *httpmw.BodyBudget) int {
		rec := httptest.NewRecorder()
		b.Middleware(10)(ok).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("0123456789")))
		return rec.Code
	}
	if code := post(docs); code != http.StatusTooManyRequests {
		t.Fatalf("documents request with its budget full = %d, want 429", code)
	}
	if code := post(conn); code != http.StatusOK {
		t.Fatalf("connection request = %d, want 200: the documents port drained its budget", code)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(rejected) != 1 || rejected[0] != "documents" {
		t.Fatalf("rejections = %v, want [documents]", rejected)
	}
}

// The connection budget caps each source's share at
// MaxInflightBodyBytesPerSource: with the total far from full, a second
// request from the source holding its whole share is shed.
func TestNewBodyBudgets_ConnectionPerSourceCap(t *testing.T) {
	var mu sync.Mutex
	var rejected []string
	conn, _ := newBodyBudgets(config.Settings{MaxInflightBodyBytes: 1 << 20, MaxInflightBodyBytesPerSource: 100}, func(l string) {
		mu.Lock()
		defer mu.Unlock()
		rejected = append(rejected, l)
	})
	body := strings.Repeat("x", 100)
	read, unblock := make(chan struct{}), make(chan struct{})
	defer close(unblock)
	go conn.Middleware(100)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		close(read)
		<-unblock
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	select {
	case <-read:
	case <-time.After(5 * time.Second):
		t.Fatal("first connection request never read its body")
	}

	rec := httptest.NewRecorder()
	conn.Middleware(100)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("same source over its share = %d, want 429", rec.Code)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(rejected) != 1 || rejected[0] != "connection" {
		t.Fatalf("rejections = %v, want [connection]", rejected)
	}
}

// A shed on the connection budget counts limited in din_admit_total once
// (never unavailable, which reads as an outage); the documents budget is not
// connection admission and counts nothing.
func TestOnBodyBudgetReject_AdmitOutcome(t *testing.T) {
	count := func(outcome string) float64 {
		return testutil.ToFloat64(server.AdmitTotal.WithLabelValues(outcome))
	}
	limited, unavailable := count(server.OutcomeLimited), count(server.OutcomeUnavailable)
	onBodyBudgetReject("connection")
	if got := count(server.OutcomeLimited) - limited; got != 1 {
		t.Fatalf("connection shed counted limited %v, want 1", got)
	}
	if got := count(server.OutcomeUnavailable) - unavailable; got != 0 {
		t.Fatalf("connection shed counted unavailable %v, want 0", got)
	}
	onBodyBudgetReject("documents")
	if got := count(server.OutcomeLimited) - limited; got != 1 {
		t.Fatalf("documents shed changed din_admit_total: %v", got-1)
	}
}

// A non-POST on the connection port is a 405 counted invalid: every
// connection request lands in one outcome.
func TestPostOnly_CountsInvalid(t *testing.T) {
	invalid := testutil.ToFloat64(server.AdmitTotal.WithLabelValues(server.OutcomeInvalid))
	reached := false
	h := postOnly(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", rec.Code)
	}
	if reached {
		t.Fatal("GET reached the handler")
	}
	if got := testutil.ToFloat64(server.AdmitTotal.WithLabelValues(server.OutcomeInvalid)) - invalid; got != 1 {
		t.Fatalf("405 counted invalid %v, want 1", got)
	}
}

// Shutdown drains for as long as any listener lets a handler write: a request
// the connection or documents port accepted just before SIGTERM still gets
// its answer.
func TestShutdownTimeoutCoversWriteTimeouts(t *testing.T) {
	if shutdownTimeout < connectionWriteTimeout {
		t.Errorf("shutdownTimeout %v < connection WriteTimeout %v", shutdownTimeout, connectionWriteTimeout)
	}
	if shutdownTimeout < documentsWriteTimeout {
		t.Errorf("shutdownTimeout %v < documents WriteTimeout %v", shutdownTimeout, documentsWriteTimeout)
	}
	if shutdownTimeout != 30*time.Second {
		t.Errorf("shutdownTimeout = %v, want 30s (R14)", shutdownTimeout)
	}
}

// Each handler's one request deadline ends before its listener's WriteTimeout,
// so the 503 + Retry-After is written, never cut off.
func TestRequestTimeoutsEndBeforeWriteTimeouts(t *testing.T) {
	if connectionRequestTimeout <= 0 || connectionRequestTimeout >= connectionWriteTimeout {
		t.Errorf("connection request timeout %v, write timeout %v", connectionRequestTimeout, connectionWriteTimeout)
	}
	if documentsRequestTimeout <= 0 || documentsRequestTimeout >= documentsWriteTimeout {
		t.Errorf("documents request timeout %v, write timeout %v", documentsRequestTimeout, documentsWriteTimeout)
	}
	// Admission keeps its own bound inside the connection deadline, with the
	// publish-ack wait still fitting after it.
	if connectionRequestTimeout < handler.AdmitTimeout+publishAckTimeout {
		t.Errorf("connection request timeout %v leaves no room for admission %v + ack %v",
			connectionRequestTimeout, handler.AdmitTimeout, publishAckTimeout)
	}
}

// A request in flight when the context cancels completes with its 200: the
// server stops accepting and waits for the handler instead of cutting it.
func TestServeHTTP_DrainsInFlightRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	entered := make(chan struct{})
	var finished atomic.Bool
	srv := &http.Server{
		Addr:              addr,
		ReadHeaderTimeout: time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(entered)
			time.Sleep(300 * time.Millisecond)
			finished.Store(true)
			w.WriteHeader(http.StatusOK)
		}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- serveHTTP(ctx, srv, false, zerolog.Nop()) }()

	// Wait for the listener.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server never listened: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	type result struct {
		code int
		err  error
	}
	got := make(chan result, 1)
	go func() {
		resp, err := http.Post("http://"+addr+"/", "text/plain", strings.NewReader("x"))
		if err != nil {
			got <- result{err: err}
			return
		}
		_ = resp.Body.Close()
		got <- result{code: resp.StatusCode}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request never reached the handler")
	}
	cancel()

	select {
	case r := <-got:
		if r.err != nil {
			t.Fatalf("in-flight request cut off: %v", r.err)
		}
		if r.code != http.StatusOK {
			t.Fatalf("in-flight request = %d, want 200", r.code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request never answered")
	}
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serveHTTP: %v", err)
		}
		if !finished.Load() {
			t.Fatal("serveHTTP returned before the in-flight handler finished")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveHTTP never returned")
	}
}

// Dropping the relay list here would leave din taking events from any relay the
// CA certified, with no other sign of it.
func TestConnectionConfigFromSettings(t *testing.T) {
	s := config.Settings{
		ConnectionAddr: "a:1", TLSCertFile: "crt", TLSKeyFile: "key", TLSClientCAFile: "ca", MaxBodyBytes: 7,
		SourcesRelayDIDs: []string{"did:dimo:relay"}, RateLimitRPS: 1.5, RateLimitBurst: 3,
	}
	budget := httpmw.NewBodyBudget(1, nil)
	got := connectionConfig(s, budget, zerolog.Nop())
	if got.OnRateLimited == nil {
		t.Error("a rate-limited request must be counted")
	}
	got.OnRateLimited = nil
	want := server.ConnectionConfig{
		Addr: "a:1", TLSCertFile: "crt", TLSKeyFile: "key", ClientCAFiles: []string{"ca"}, MaxBodyBytes: 7,
		AllowedRelays: []string{"did:dimo:relay"}, BodyBudget: budget, RateLimitRPS: 1.5, RateLimitBurst: 3,
		WriteTimeout: connectionWriteTimeout, Logger: zerolog.Nop(),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("connectionConfig = %+v, want %+v", got, want)
	}
}
