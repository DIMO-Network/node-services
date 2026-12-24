//go:generate go tool mockgen -source=webhook_cache.go -destination=webhook_cache_mock_test.go -package=webhookcache
package webhookcache

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/aarondl/null/v8"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestWebhookCache_PopulateCache(t *testing.T) {
	t.Parallel()

	t.Run("successful population", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})
		ctx := context.Background()

		// Create test data
		assetDid1 := randAssetDID(t)
		assetDid2 := randAssetDID(t)

		subs := []*models.VehicleSubscription{
			{
				AssetDid:  assetDid1,
				TriggerID: "trigger-1",
			},
			{
				AssetDid:  assetDid2,
				TriggerID: "trigger-1",
			},
			{
				AssetDid:  assetDid1,
				TriggerID: "trigger-2",
			},
		}

		trigger1 := &models.Trigger{
			ID:         "trigger-1",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed",
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		trigger2 := &models.Trigger{
			ID:         "trigger-2",
			Service:    triggersrepo.ServiceSignal,
			MetricName: vss.FieldPowertrainTransmissionTravelledDistance,
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		// Set expectations
		mockRepo.EXPECT().
			InternalGetAllVehicleSubscriptions(ctx).
			Return(subs, nil).
			Times(1)

		mockRepo.EXPECT().
			InternalGetSubscribedTriggers(ctx).
			Return([]*models.Trigger{trigger1, trigger2}, nil).
			Times(1)

		// Execute
		err := cache.PopulateCache(ctx)

		// Verify
		require.NoError(t, err)

		// Check that cache was populated correctly
		webhooks := cache.GetWebhooks(assetDid1, triggersrepo.ServiceSignal, "vss.speed")
		require.Len(t, webhooks, 1)
		assert.Equal(t, "trigger-1", webhooks[0].Trigger.ID)

		webhooks = cache.GetWebhooks(assetDid2, triggersrepo.ServiceSignal, "vss.speed")
		require.Len(t, webhooks, 1)
		assert.Equal(t, "trigger-1", webhooks[0].Trigger.ID)

		webhooks = cache.GetWebhooks(assetDid1, triggersrepo.ServiceSignal, vss.FieldPowertrainTransmissionTravelledDistance)
		require.Len(t, webhooks, 1)
		assert.Equal(t, "trigger-2", webhooks[0].Trigger.ID)

		webhooks = cache.GetWebhooks(assetDid2, triggersrepo.ServiceSignal, vss.FieldPowertrainTransmissionTravelledDistance)
		require.Nil(t, webhooks)
	})

	t.Run("handles no webhook configurations", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})
		ctx := context.Background()

		// Return empty subscriptions
		mockRepo.EXPECT().
			InternalGetAllVehicleSubscriptions(ctx).
			Return([]*models.VehicleSubscription{}, nil).
			Times(1)
		mockRepo.EXPECT().InternalGetSubscribedTriggers(ctx).Return(nil, nil)

		// Execute
		err := cache.PopulateCache(ctx)

		// Verify
		require.NoError(t, err)

		// Cache should be empty
		webhooks := cache.GetWebhooks(randAssetDID(t), triggersrepo.ServiceSignal, "vss.speed")
		assert.Nil(t, webhooks)
	})

	t.Run("handles database error when getting subscriptions", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})
		ctx := context.Background()

		expectedErr := errors.New("database error")
		mockRepo.EXPECT().
			InternalGetAllVehicleSubscriptions(ctx).
			Return(nil, expectedErr).
			Times(1)

		// Execute
		err := cache.PopulateCache(ctx)

		// Verify
		require.Error(t, err)
		assert.ErrorIs(t, err, expectedErr)
	})

	t.Run("keeps what it has when the triggers can't be read", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})
		ctx := context.Background()

		assetDid := randAssetDID(t)
		subs := []*models.VehicleSubscription{
			{
				AssetDid:  assetDid,
				TriggerID: "trigger-1",
			},
		}

		expectedErr := errors.New("connection refused")
		before := &Webhook{Trigger: &models.Trigger{ID: "trigger-1"}}
		cache.Update(map[string]map[string][]*Webhook{assetDid: {webhookKey(triggersrepo.ServiceSignal, "vss.speed"): {before}}})
		mockRepo.EXPECT().
			InternalGetAllVehicleSubscriptions(ctx).
			Return(subs, nil).
			Times(1)

		mockRepo.EXPECT().
			InternalGetSubscribedTriggers(ctx).
			Return(nil, expectedErr).
			Times(1)

		require.ErrorIs(t, cache.PopulateCache(ctx), expectedErr)
		assert.Equal(t, []*Webhook{before}, cache.GetWebhooks(assetDid, triggersrepo.ServiceSignal, "vss.speed"))
	})

	t.Run("goes by a trigger's new row, and compiles again only for a new condition", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()
		mockRepo := NewMockRepository(ctrl)
		mockRepo.EXPECT().DecryptSigningSecret(gomock.Any()).DoAndReturn(func(s string) (string, error) { return s, nil }).AnyTimes()
		cache := NewWebhookCache(mockRepo, &config.Settings{})
		ctx := context.Background()
		assetDid := randAssetDID(t)
		mockRepo.EXPECT().InternalGetAllVehicleSubscriptions(ctx).
			Return([]*models.VehicleSubscription{{AssetDid: assetDid, TriggerID: "trigger-1"}}, nil).AnyTimes()
		row := models.Trigger{
			ID: "trigger-1", Service: triggersrepo.ServiceSignal, MetricName: "vss.speed", Status: triggersrepo.StatusEnabled,
			Condition: "valueNumber > 10", TargetURI: "https://a.example", SigningSecret: null.StringFrom("one"),
		}
		// read rebuilds the cache with the row as it is now.
		read := func() []*Webhook {
			t.Helper()
			now := row
			mockRepo.EXPECT().InternalGetSubscribedTriggers(ctx).Return([]*models.Trigger{&now}, nil)
			require.NoError(t, cache.PopulateCache(ctx))
			return cache.GetWebhooks(assetDid, triggersrepo.ServiceSignal, "vss.speed")
		}
		first := read()
		require.Len(t, first, 1)

		row.TargetURI, row.SigningSecret, row.FailureCount = "https://b.example", null.StringFrom("two"), 3
		second := read()
		require.Len(t, second, 1)
		assert.Equal(t, "https://b.example", second[0].Trigger.TargetURI)
		assert.Equal(t, "two", second[0].Trigger.SigningSecret.String)
		assert.Equal(t, 3, second[0].Trigger.FailureCount)
		assert.Equal(t, first[0].Program, second[0].Program, "compiled again for nothing")
		assert.Equal(t, "https://a.example", first[0].Trigger.TargetURI, "an evaluation under way must keep its row")

		row.Condition = "valueNumber > 100"
		third := read()
		require.Len(t, third, 1)
		assert.NotEqual(t, first[0].Program, third[0].Program)

		row.Status = triggersrepo.StatusFailed
		assert.Empty(t, read(), "a webhook that was switched off still runs")
		row.Status = triggersrepo.StatusEnabled
		assert.Len(t, read(), 1)
	})

	t.Run("skips disabled triggers", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})
		ctx := context.Background()

		assetDid := randAssetDID(t)
		subs := []*models.VehicleSubscription{
			{
				AssetDid:  assetDid,
				TriggerID: "trigger-1",
			},
		}

		disabledTrigger := &models.Trigger{
			ID:         "trigger-1",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed",
			Status:     triggersrepo.StatusDisabled,
			Condition:  "valueNumber > 10",
		}

		mockRepo.EXPECT().
			InternalGetAllVehicleSubscriptions(ctx).
			Return(subs, nil).
			Times(1)

		mockRepo.EXPECT().
			InternalGetSubscribedTriggers(ctx).
			Return([]*models.Trigger{disabledTrigger}, nil).
			Times(1)

		// Execute
		err := cache.PopulateCache(ctx)

		// Verify
		require.NoError(t, err)

		// Cache should be empty since trigger is disabled
		webhooks := cache.GetWebhooks(assetDid, triggersrepo.ServiceSignal, "vss.speed")
		assert.Nil(t, webhooks)
	})

	t.Run("handles multiple triggers with same metric name", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})
		ctx := context.Background()

		assetDid := randAssetDID(t)
		subs := []*models.VehicleSubscription{
			{
				AssetDid:  assetDid,
				TriggerID: "trigger-1",
			},
			{
				AssetDid:  assetDid,
				TriggerID: "trigger-2",
			},
		}

		trigger1 := &models.Trigger{
			ID:         "trigger-1",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed",
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		trigger2 := &models.Trigger{
			ID:         "trigger-2",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed", // Same metric name
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		mockRepo.EXPECT().
			InternalGetAllVehicleSubscriptions(ctx).
			Return(subs, nil).
			Times(1)

		mockRepo.EXPECT().
			InternalGetSubscribedTriggers(ctx).
			Return([]*models.Trigger{trigger1, trigger2}, nil).
			Times(1)

		// Execute
		err := cache.PopulateCache(ctx)

		// Verify
		require.NoError(t, err)

		// Should have both triggers for the same metric
		webhooks := cache.GetWebhooks(assetDid, triggersrepo.ServiceSignal, "vss.speed")
		require.Len(t, webhooks, 2)

		triggerIDs := []string{webhooks[0].Trigger.ID, webhooks[1].Trigger.ID}
		assert.Contains(t, triggerIDs, "trigger-1")
		assert.Contains(t, triggerIDs, "trigger-2")
	})

	t.Run("shares trigger objects for memory efficiency", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})
		ctx := context.Background()

		assetDid1 := randAssetDID(t)
		assetDid2 := randAssetDID(t)

		// Multiple subscriptions for same trigger
		subs := []*models.VehicleSubscription{
			{
				AssetDid:  assetDid1,
				TriggerID: "trigger-1",
			},
			{
				AssetDid:  assetDid2,
				TriggerID: "trigger-1",
			},
		}

		trigger1 := &models.Trigger{
			ID:         "trigger-1",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed",
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		mockRepo.EXPECT().
			InternalGetAllVehicleSubscriptions(ctx).
			Return(subs, nil).
			Times(1)

		// Should only be called once due to caching
		mockRepo.EXPECT().
			InternalGetSubscribedTriggers(ctx).
			Return([]*models.Trigger{trigger1}, nil).
			Times(1)

		// Execute
		err := cache.PopulateCache(ctx)

		// Verify
		require.NoError(t, err)

		webhooks1 := cache.GetWebhooks(assetDid1, triggersrepo.ServiceSignal, "vss.speed")
		webhooks2 := cache.GetWebhooks(assetDid2, triggersrepo.ServiceSignal, "vss.speed")

		require.Len(t, webhooks1, 1)
		require.Len(t, webhooks2, 1)

		// Should be the exact same object reference
		assert.True(t, webhooks1[0] == webhooks2[0], "Expected same trigger object reference")
	})
}

func TestWebhookCache_GetWebhooks(t *testing.T) {
	t.Parallel()

	t.Run("returns webhooks for existing vehicle and metric", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})

		// Manually populate cache
		trigger := &models.Trigger{
			ID:         "trigger-1",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed",
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		assetDid := randAssetDID(t)
		testData := map[string]map[string][]*Webhook{
			assetDid: {
				webhookKey(triggersrepo.ServiceSignal, "vss.speed"): []*Webhook{
					{
						Trigger: trigger,
						Program: nil,
					},
				},
			},
		}

		cache.Update(testData)

		// Test
		webhooks := cache.GetWebhooks(assetDid, triggersrepo.ServiceSignal, "vss.speed")

		// Verify
		require.Len(t, webhooks, 1)
		assert.Equal(t, "trigger-1", webhooks[0].Trigger.ID)
	})

	t.Run("returns nil for non-existent vehicle", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})

		// Test with empty cache
		webhooks := cache.GetWebhooks(randAssetDID(t), triggersrepo.ServiceSignal, "vss.speed")

		// Verify
		assert.Nil(t, webhooks)
	})

	t.Run("returns nil for non-existent metric", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})

		// Manually populate cache with different metric
		trigger := &models.Trigger{
			ID:         "trigger-1",
			Service:    triggersrepo.ServiceSignal,
			MetricName: vss.FieldPowertrainTransmissionTravelledDistance,
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		assetDid := randAssetDID(t)
		testData := map[string]map[string][]*Webhook{
			assetDid: {
				vss.FieldPowertrainTransmissionTravelledDistance: []*Webhook{
					{
						Trigger: trigger,
						Program: nil,
					},
				},
			},
		}

		cache.Update(testData)

		// Test with different metric
		webhooks := cache.GetWebhooks(assetDid, triggersrepo.ServiceSignal, "vss.speed")

		// Verify
		assert.Nil(t, webhooks)
	})

	t.Run("returns multiple webhooks for same vehicle and metric", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})

		// Create multiple triggers for same metric
		trigger1 := &models.Trigger{
			ID:         "trigger-1",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed",
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		trigger2 := &models.Trigger{
			ID:         "trigger-2",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed",
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		assetDid := randAssetDID(t)
		testData := map[string]map[string][]*Webhook{
			assetDid: {
				webhookKey(triggersrepo.ServiceSignal, "vss.speed"): []*Webhook{
					{
						Trigger: trigger1,
						Program: nil,
					},
					{
						Trigger: trigger2,
						Program: nil,
					},
				},
			},
		}

		cache.Update(testData)

		// Test
		webhooks := cache.GetWebhooks(assetDid, triggersrepo.ServiceSignal, "vss.speed")

		// Verify
		require.Len(t, webhooks, 2)
		triggerIDs := []string{webhooks[0].Trigger.ID, webhooks[1].Trigger.ID}
		assert.Contains(t, triggerIDs, "trigger-1")
		assert.Contains(t, triggerIDs, "trigger-2")
	})
}

func TestWebhookCache_Update(t *testing.T) {
	t.Parallel()

	t.Run("updates cache with new data", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})

		// Initial data
		trigger1 := &models.Trigger{
			ID:         "trigger-1",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed",
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		assetDid1 := randAssetDID(t)
		initialData := map[string]map[string][]*Webhook{
			assetDid1: {
				webhookKey(triggersrepo.ServiceSignal, "vss.speed"): []*Webhook{
					{
						Trigger: trigger1,
						Program: nil,
					},
				},
			},
		}

		cache.Update(initialData)

		// Verify initial state
		webhooks := cache.GetWebhooks(assetDid1, triggersrepo.ServiceSignal, "vss.speed")
		require.Len(t, webhooks, 1)
		assert.Equal(t, "trigger-1", webhooks[0].Trigger.ID)

		// New data
		trigger2 := &models.Trigger{
			ID:         "trigger-2",
			Service:    triggersrepo.ServiceSignal,
			MetricName: vss.FieldPowertrainTransmissionTravelledDistance,
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		assetDid2 := randAssetDID(t)
		newData := map[string]map[string][]*Webhook{
			assetDid2: {
				webhookKey(triggersrepo.ServiceSignal, vss.FieldPowertrainTransmissionTravelledDistance): []*Webhook{
					{
						Trigger: trigger2,
						Program: nil,
					},
				},
			},
		}

		cache.Update(newData)

		// Verify old data is gone and new data is present
		webhooks = cache.GetWebhooks(assetDid1, triggersrepo.ServiceSignal, "vss.speed")
		assert.Nil(t, webhooks)

		webhooks = cache.GetWebhooks(assetDid2, triggersrepo.ServiceSignal, vss.FieldPowertrainTransmissionTravelledDistance)
		require.Len(t, webhooks, 1)
		assert.Equal(t, "trigger-2", webhooks[0].Trigger.ID)
	})

	t.Run("handles empty update", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockRepo := NewMockRepository(ctrl)
		cache := NewWebhookCache(mockRepo, &config.Settings{})

		// Initial data
		trigger := &models.Trigger{
			ID:         "trigger-1",
			Service:    triggersrepo.ServiceSignal,
			MetricName: "vss.speed",
			Status:     triggersrepo.StatusEnabled,
			Condition:  "valueNumber > 10",
		}

		assetDid := randAssetDID(t)
		initialData := map[string]map[string][]*Webhook{
			assetDid: {
				webhookKey(triggersrepo.ServiceSignal, "vss.speed"): []*Webhook{
					{
						Trigger: trigger,
						Program: nil,
					},
				},
			},
		}

		cache.Update(initialData)

		// Update with empty data
		cache.Update(map[string]map[string][]*Webhook{})

		// Verify cache is now empty
		webhooks := cache.GetWebhooks(assetDid, triggersrepo.ServiceSignal, "vss.speed")
		assert.Nil(t, webhooks)
	})
}

func randAssetDID(t *testing.T) string {
	tokenID := make([]byte, 32)
	_, err := rand.Read(tokenID)
	if err != nil {
		t.Fatalf("couldn't create a test token ID: %v", err)
	}
	return "did:dimo:" + hex.EncodeToString(tokenID)
}
