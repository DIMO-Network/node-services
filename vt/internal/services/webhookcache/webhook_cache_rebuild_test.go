package webhookcache

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Of two rebuilds at once, the one that read the database first doesn't replace what
// the other found: here that the vehicle was unsubscribed.
func TestPopulateCache_TheLaterRebuildWins(t *testing.T) {
	t.Parallel()
	repo := NewMockRepository(gomock.NewController(t))
	cache := NewWebhookCache(repo, &config.Settings{})
	const car = "did:dimo:car"
	var mu sync.Mutex
	subscribed := []*models.VehicleSubscription{{AssetDid: car, TriggerID: "t"}}
	repo.EXPECT().InternalGetAllVehicleSubscriptions(gomock.Any()).DoAndReturn(func(context.Context) ([]*models.VehicleSubscription, error) {
		mu.Lock()
		defer mu.Unlock()
		return subscribed, nil
	}).Times(2)
	read, goOn := make(chan struct{}), make(chan struct{})
	first := true
	repo.EXPECT().InternalGetSubscribedTriggers(gomock.Any()).DoAndReturn(func(context.Context) ([]*models.Trigger, error) {
		mu.Lock()
		wait := first
		first = false
		mu.Unlock()
		if wait {
			close(read)
			<-goOn
		}
		return []*models.Trigger{{ID: "t", Service: triggersrepo.ServiceSignal, MetricName: "vss.speed", Condition: "true", Status: triggersrepo.StatusEnabled}}, nil
	}).Times(2)

	var rebuilds sync.WaitGroup
	rebuilds.Go(func() { require.NoError(t, cache.PopulateCache(t.Context())) })
	<-read
	mu.Lock()
	subscribed = nil
	mu.Unlock()
	later := make(chan struct{})
	rebuilds.Go(func() { require.NoError(t, cache.PopulateCache(t.Context())); close(later) })
	select {
	case <-later: // it didn't wait for the first
	case <-time.After(100 * time.Millisecond):
	}
	close(goOn)
	rebuilds.Wait()
	require.Empty(t, cache.GetWebhooks(car, triggersrepo.ServiceSignal, "vss.speed"))
}
