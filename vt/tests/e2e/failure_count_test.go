package e2e_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/stretchr/testify/require"
)

// kept is the status and the failures of the owner's only webhook.
func (n *node) kept(d *developer) (status string, failures int) {
	n.t.Helper()
	var hooks []struct {
		Status       string
		FailureCount int
	}
	require.NoError(n.t, json.Unmarshal([]byte(n.api(d, http.MethodGet, "/v1/webhooks", nil)), &hooks))
	require.Len(n.t, hooks, 1)
	return hooks[0].Status, hooks[0].FailureCount
}

func fast(kmh float64) vss.SignalData {
	return vss.SignalData{Name: "speed", Timestamp: time.Now(), ValueNumber: kmh}
}

// A call is under way when the owner has mended the endpoint and says so. That it
// fails switches nothing off, and is no failure since. The next one is.
func TestAFailureFromBeforeAPUTDoesNotCount(t *testing.T) {
	t.Parallel()
	n := startNode(t, func(s *config.Settings) { s.MaxWebhookFailureCount = 1 })
	const car = "did:dimo:vehmended"
	owner := n.owner(time.Now().Add(-time.Hour))
	hook := n.webhook(owner, "vss.speed", "value > 50", "/hang", car)
	settle()
	n.refuses.Store(true)
	n.send(car, fast(60))
	require.Eventually(t, func() bool { return n.called("/hang") == 1 }, 10*time.Second, 10*time.Millisecond)
	n.api(owner, http.MethodPut, "/v1/webhooks/"+hook.ID, map[string]any{"status": "enabled"})
	n.release()
	time.Sleep(3 * time.Second) // it is written within a second
	status, failures := n.kept(owner)
	require.Equal(t, "enabled", status)
	require.Zero(t, failures)

	n.send(car, fast(70))
	require.Eventually(t, func() bool { status, _ := n.kept(owner); return status == "failed" }, 10*time.Second, 50*time.Millisecond)
}

// One replica saw calls fail and another sees one that is delivered, without
// knowing of the failures: they were not in a row with what fails later.
func TestADeliveryOfAnotherReplicaEndsTheRow(t *testing.T) {
	t.Parallel()
	first, second := startNode(t), startNode(t)
	const car = "did:dimo:vehreplicas"
	owner := first.owner(time.Now().Add(-time.Hour))
	first.webhook(owner, "vss.speed", "value > 50", "/both", car)
	second.webhook(second.owner(time.Now()), "vss.speed", "value > 50", "/none", "did:dimo:nobody") // it reads all of them
	settle()
	first.refuses.Store(true)
	for i := range 3 {
		first.send(car, fast(60+float64(i)))
	}
	require.Eventually(t, func() bool { _, failures := first.kept(owner); return failures == 3 }, 10*time.Second, 50*time.Millisecond)
	first.refuses.Store(false)
	second.send(car, fast(80))
	require.Eventually(t, func() bool { return first.called("/both") == 4 }, 10*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { _, failures := first.kept(owner); return failures == 0 }, 5*time.Second, 50*time.Millisecond)
}
