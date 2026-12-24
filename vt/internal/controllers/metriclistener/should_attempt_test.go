package metriclistener

import (
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookdispatcher"
	"github.com/stretchr/testify/require"
)

type fakeGate struct{ tripped map[string]bool }

func (f fakeGate) Tripped(id string) bool { return f.tripped[id] }

// TestShouldAttemptWebhook_LiveGate covers finding #3(d): the live gate blocks
// enqueue for a tripped trigger even when the cached failure count is still 0,
// alongside the existing disabled / cached-threshold checks.
func TestShouldAttemptWebhook_LiveGate(t *testing.T) {
	t.Parallel()

	settings := &config.Settings{MaxWebhookFailureCount: 5}
	gate := fakeGate{tripped: map[string]bool{webhookdispatcher.GateKey(&models.Trigger{ID: "tripped"}): true}}
	m := NewMetricsListener(nil, nil, nil, gate, settings)

	t.Run("enabled healthy trigger is attempted", func(t *testing.T) {
		trig := &models.Trigger{ID: "healthy", Status: triggersrepo.StatusEnabled, FailureCount: 0}
		require.True(t, m.ShouldAttemptWebhook(trig))
	})

	t.Run("tripped in live gate is blocked despite zero cached failures", func(t *testing.T) {
		trig := &models.Trigger{ID: "tripped", Status: triggersrepo.StatusEnabled, FailureCount: 0}
		require.False(t, m.ShouldAttemptWebhook(trig))
	})

	t.Run("changed by its owner since is attempted", func(t *testing.T) {
		trig := &models.Trigger{ID: "tripped", Status: triggersrepo.StatusEnabled, UpdatedAt: time.Now()}
		require.True(t, m.ShouldAttemptWebhook(trig))
	})

	t.Run("disabled trigger is blocked", func(t *testing.T) {
		trig := &models.Trigger{ID: "healthy", Status: triggersrepo.StatusDisabled, FailureCount: 0}
		require.False(t, m.ShouldAttemptWebhook(trig))
	})

	t.Run("cached failure threshold still blocks", func(t *testing.T) {
		trig := &models.Trigger{ID: "healthy", Status: triggersrepo.StatusEnabled, FailureCount: 5}
		require.False(t, m.ShouldAttemptWebhook(trig))
	})

	t.Run("nil gate falls back to cached count only", func(t *testing.T) {
		m2 := NewMetricsListener(nil, nil, nil, nil, settings)
		trig := &models.Trigger{ID: "tripped", Status: triggersrepo.StatusEnabled, FailureCount: 0}
		require.True(t, m2.ShouldAttemptWebhook(trig), "without a gate the cached count governs")
	})
}
