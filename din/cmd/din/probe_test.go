package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/din/internal/admit"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
)

func readyGauge(reason string) float64 { return testutil.ToFloat64(admitReady.WithLabelValues(reason)) }

func probeOver(t *testing.T, status int, body string) func(context.Context) (bool, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	key, err := dpop.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	a := &admit.Admitter{ProbeCaller: "did:dimo:din", Authorizer: &admit.OrgHost{
		BaseURL: srv.URL, Key: key,
		Identity: func(context.Context) (string, error) { return "t", nil },
	}}
	return a.Probe
}

func TestRecordAdmitReady(t *testing.T) {
	recordAdmitReady(false, admit.ReasonOrgHostNotIssuer)
	if readyGauge("orghost_not_issuer") != 0 || readyGauge("dauth") != 1 || readyGauge("orghost_down") != 1 {
		t.Fatalf("failing reason must be the only 0: %v %v %v", readyGauge("dauth"), readyGauge("orghost_not_issuer"), readyGauge("orghost_down"))
	}
	recordAdmitReady(true, "")
	for _, r := range []string{"dauth", "orghost_not_issuer", "orghost_busy", "orghost_down"} {
		if readyGauge(r) != 1 {
			t.Fatalf("reason %s stale after recovery", r)
		}
	}
}

func TestRecordProbe_Gauge(t *testing.T) {
	log := zerolog.Nop()
	ok, reason := probeOver(t, 403, `{"error":"x"}`)(context.Background())
	state := recordProbe(ok, reason, nil, log)
	if state.ok || readyGauge("orghost_not_issuer") != 0 {
		t.Fatalf("403 without code: want gauge 0 for orghost_not_issuer, got %v", readyGauge("orghost_not_issuer"))
	}
	ok, reason = probeOver(t, 403, `{"error":"x","code":"not_covered"}`)(context.Background())
	state = recordProbe(ok, reason, &state, log)
	if !state.ok || readyGauge("orghost_not_issuer") != 1 {
		t.Fatal("not_covered: want gauge 1")
	}
}

// The loop probes at boot, backs off while failing, settles to the interval
// once ready, and stops on cancel.
func TestRunAdmitProbe(t *testing.T) {
	var mu sync.Mutex
	var calls atomic.Int32
	results := []bool{false, false, true}
	probe := func(context.Context) (bool, string) {
		n := int(calls.Add(1)) - 1
		mu.Lock()
		defer mu.Unlock()
		if n < len(results) {
			return results[n], map[bool]string{false: "orghost_down"}[results[n]]
		}
		return true, ""
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runAdmitProbe(ctx, probe, time.Hour, time.Millisecond, 4*time.Millisecond, zerolog.Nop())
		close(done)
	}()
	deadline := time.After(5 * time.Second)
	for calls.Load() < 3 {
		select {
		case <-deadline:
			t.Fatal("failures were not retried with backoff")
		case <-time.After(time.Millisecond):
		}
	}
	time.Sleep(50 * time.Millisecond)
	if got := calls.Load(); got != 3 {
		t.Fatalf("ready state should wait the interval, got %d probes", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("loop did not stop on cancel")
	}
}
