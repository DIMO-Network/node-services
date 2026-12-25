package triggersrepo

import (
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/tests"
	"github.com/stretchr/testify/require"
)

// The owner's other requests get through while a long list is written.
func TestALongListLetsOthersThrough(t *testing.T) {
	t.Parallel()
	tc := tests.SetupTestContainer(t)
	repo := NewRepository(tc.DB)
	ctx := t.Context()
	hook := createTestTriggerWithFailures(t, repo, ctx, 0, StatusEnabled)
	cars := make([]string, 4*transactionsInARow*subscribeAtOnce)
	for i := range cars {
		cars[i] = fmt.Sprintf("did:dimo:long-%d", i)
	}
	written := make(chan error)
	started := time.Now()
	go func() {
		_, err := repo.SubscribeVehicles(ctx, hook.OwnerDid, hook.ID, cars, 0)
		written <- err
	}()
	require.Eventually(t, func() bool {
		n, err := repo.CountVehicleSubscriptionsByOwner(ctx, hook.OwnerDid)
		return err == nil && n > 0
	}, 10*time.Second, time.Millisecond)
	require.NoError(t, repo.UpdateTrigger(ctx, hook.ID, hook.OwnerDid, func(*models.Trigger) {}))
	n, err := repo.CountVehicleSubscriptionsByOwner(ctx, hook.OwnerDid)
	require.NoError(t, err)
	require.Less(t, n, len(cars), "it had to wait for the whole list")
	require.NoError(t, <-written)
	require.GreaterOrEqual(t, time.Since(started), 3*pauseForOthers, "others may also have been lucky")
}
