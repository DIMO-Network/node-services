package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/din/internal/config"
	"github.com/DIMO-Network/node-services/din/internal/server"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/prometheus/client_golang/prometheus/testutil"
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

// A shed on the connection budget counts unavailable in din_admit_total once;
// the documents budget is not connection admission and counts nothing.
func TestOnBodyBudgetReject_AdmitOutcome(t *testing.T) {
	unavailable := func() float64 {
		return testutil.ToFloat64(server.AdmitTotal.WithLabelValues(server.OutcomeUnavailable))
	}
	before := unavailable()
	onBodyBudgetReject("connection")
	if got := unavailable() - before; got != 1 {
		t.Fatalf("connection shed counted %v, want 1", got)
	}
	onBodyBudgetReject("documents")
	if got := unavailable() - before; got != 1 {
		t.Fatalf("documents shed changed din_admit_total: %v", got-1)
	}
}
