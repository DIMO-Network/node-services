package triggersrepo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/tests"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/stretchr/testify/require"
)

// CreateVehicleSubscription subscribes one vehicle as the webhook's owner does, for
// the tests that need some.
func (r *Repository) CreateVehicleSubscription(ctx context.Context, assetDID, triggerID string) (*models.VehicleSubscription, error) {
	owner := ""
	if triggerID != "" {
		trigger, err := models.FindTrigger(ctx, r.db, triggerID)
		if errors.Is(err, sql.ErrNoRows) {
			trigger, err = &models.Trigger{}, nil
		}
		if err != nil {
			return nil, err
		}
		owner = trigger.OwnerDid
	}
	failed, err := r.SubscribeVehicles(ctx, owner, triggerID, []string{assetDID}, 0)
	if err != nil {
		return nil, err
	}
	if failed[assetDID] != nil {
		return nil, failed[assetDID]
	}
	return models.FindVehicleSubscription(ctx, r.db, assetDID, triggerID)
}

// Requests that start together all see the same count before any of them writes.
// The owner still ends at the limit, and others don't wait for it.
func TestLimitsHoldForRequestsAtOnce(t *testing.T) {
	t.Parallel()
	tc := tests.SetupTestContainer(t)
	settings := tc.Settings
	db, err := sql.Open("postgres", settings.BuildConnectionString(true))
	require.NoError(t, err)
	defer db.Close()      //nolint:errcheck // fine for tests
	db.SetMaxOpenConns(8) // as on a node
	repo := NewRepository(db)
	ctx := t.Context()
	hook := func(owner string, max int) (*models.Trigger, error) {
		return repo.CreateTrigger(ctx, CreateTriggerRequest{Service: ServiceSignal, MetricName: "vss.speed", Condition: "value > 1", TargetURI: "https://a.example",
			Status: StatusEnabled, OwnerDID: owner, MaxPerOwner: max})
	}
	const at = 20
	atOnce := func(do func(i int) error) (ok int32) {
		var wg sync.WaitGroup
		var done, over atomic.Int32
		start := make(chan struct{})
		for i := range at {
			wg.Go(func() {
				<-start
				err := do(i)
				var limit *OverLimitError
				switch {
				case err == nil:
					done.Add(1)
				case errors.As(err, &limit):
					over.Add(1)
				default:
					t.Errorf("request %d: %v", i, err)
				}
			})
		}
		close(start)
		wg.Wait()
		require.EqualValues(t, at, done.Load()+over.Load())
		return done.Load()
	}

	owner := tests.RandomDID(t)
	first, err := hook(owner, 4)
	require.NoError(t, err)
	require.EqualValues(t, 3, atOnce(func(int) error { _, err := hook(owner, 4); return err }))
	n, err := repo.CountTriggersByOwner(ctx, owner)
	require.NoError(t, err)
	require.Equal(t, 4, n)

	// Lists of 5 vehicles and single ones, with room for 3 vehicles.
	var added atomic.Int32
	atOnce(func(i int) error {
		cars := []string{fmt.Sprintf("did:dimo:%d", i)}
		if i%2 == 0 {
			cars = nil
			for c := range 5 {
				cars = append(cars, fmt.Sprintf("did:dimo:%d-%d", i, c))
			}
		}
		failed, err := repo.SubscribeVehicles(ctx, owner, first.ID, cars, 3)
		added.Add(int32(len(cars) - len(failed)))
		return err
	})
	require.EqualValues(t, 3, added.Load())
	n, err = repo.CountVehicleSubscriptionsByOwner(ctx, owner)
	require.NoError(t, err)
	require.Equal(t, 3, n)

	// While one owner's requests wait for its lock, another's are written.
	locked, release := make(chan struct{}), make(chan struct{})
	var waiting sync.WaitGroup
	waiting.Go(func() {
		_ = repo.underOwnerLock(ctx, owner, func(*sql.Tx) error { close(locked); <-release; return nil })
	})
	<-locked
	for range at {
		waiting.Go(func() { _, _ = hook(owner, 4) })
	}
	started := time.Now()
	for range 5 {
		_, err := hook(tests.RandomDID(t), 4)
		require.NoError(t, err)
	}
	require.Less(t, time.Since(started), 2*time.Second)
	close(release)
	waiting.Wait()
}

func TestSubscribeVehicles(t *testing.T) {
	t.Parallel()
	tc := tests.SetupTestContainer(t)
	repo := NewRepository(tc.DB)
	ctx := t.Context()
	hook := createTestTriggerWithFailures(t, repo, ctx, 0, StatusEnabled)

	cars := make([]string, subscribeAtOnce+10)
	for i := range cars {
		cars[i] = fmt.Sprintf("did:dimo:many-%d", i)
	}
	failed, err := repo.SubscribeVehicles(ctx, hook.OwnerDid, hook.ID, cars[:2], 0)
	require.NoError(t, err)
	require.Empty(t, failed)
	failed, err = repo.SubscribeVehicles(ctx, hook.OwnerDid, hook.ID, cars, len(cars)-1)
	require.NoError(t, err)
	require.Len(t, failed, 3)
	require.ErrorIs(t, failed[cars[0]], ErrAlreadySubscribed)
	var over *OverLimitError
	require.ErrorAs(t, failed[cars[len(cars)-1]], &over)
	subs, err := repo.GetVehicleSubscriptionsByTriggerID(ctx, hook.ID)
	require.NoError(t, err)
	require.Len(t, subs, len(cars)-1)

	_, err = repo.SubscribeVehicles(ctx, tests.RandomDID(t), hook.ID, []string{"did:dimo:x"}, 0)
	var rich richerrors.Error
	require.ErrorAs(t, err, &rich, "somebody else's webhook")
	require.Equal(t, http.StatusNotFound, rich.Code)

	failed, err = repo.SubscribeVehicles(ctx, hook.OwnerDid, hook.ID, []string{"did:dimo:twice", "did:dimo:twice"}, 0)
	require.NoError(t, err)
	require.Empty(t, failed)
	require.NoError(t, repo.DeleteTrigger(ctx, hook.ID, hook.OwnerDid))
	_, err = repo.SubscribeVehicles(ctx, hook.OwnerDid, hook.ID, []string{"did:dimo:x"}, 0)
	require.ErrorAs(t, err, &rich, "a deleted webhook")
	require.Equal(t, http.StatusNotFound, rich.Code)
}
