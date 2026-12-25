package triggersrepo

import (
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/tests"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/stretchr/testify/require"
)

// The conditions of all of an owner's webhooks have a limit together. What is over it
// already can be made less, and changed in everything else.
func TestConditionBytesOfAnOwner(t *testing.T) {
	t.Parallel()
	tc := tests.SetupTestContainer(t)
	repo := NewRepository(tc.DB)
	ctx, owner := t.Context(), tests.RandomDID(t)
	hook := func(owner string, bytes int) (*models.Trigger, error) {
		return repo.CreateTrigger(ctx, CreateTriggerRequest{Service: ServiceSignal, MetricName: "vss.speed", Condition: strings.Repeat("x", bytes), TargetURI: "https://a.example",
			Status: StatusEnabled, OwnerDID: owner})
	}
	refused := func(err error) {
		t.Helper()
		var rich richerrors.Error
		require.ErrorAs(t, err, &rich)
		require.Equal(t, http.StatusBadRequest, rich.Code)
		require.Contains(t, rich.ExternalMsg, "and may have 1000 here")
	}
	set := func(h *models.Trigger, change func(*models.Trigger)) error {
		return repo.UpdateTrigger(ctx, h.ID, h.OwnerDid, change)
	}
	condition := func(bytes int) func(*models.Trigger) {
		return func(row *models.Trigger) { row.Condition = strings.Repeat("y", bytes) }
	}

	old, err := hook(owner, 1500) // from before the limit
	require.NoError(t, err)
	repo.SetMaxConditionBytes(1000)
	_, err = hook(owner, 1)
	refused(err)
	refused(set(old, condition(1501)))
	require.NoError(t, set(old, func(row *models.Trigger) { row.CooldownPeriod = 5 }))
	require.NoError(t, set(old, condition(1400)), "less, and still over it")
	require.NoError(t, set(old, condition(600)))
	second, err := hook(owner, 400)
	require.NoError(t, err, "exactly as much as it may have")
	refused(set(second, condition(401)))
	_, err = hook(tests.RandomDID(t), 1000)
	require.NoError(t, err, "another owner's")
	require.NoError(t, repo.DeleteTrigger(ctx, second.ID, owner))

	// 20 at once with room for 4.
	var wg sync.WaitGroup
	var made atomic.Int32
	for range 20 {
		wg.Go(func() {
			if _, err := hook(owner, 100); err == nil {
				made.Add(1)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 4, made.Load())
}
