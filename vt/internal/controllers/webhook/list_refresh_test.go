package webhook

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// A list with a vehicle that can't be (un)subscribed changes the others, and vt
// goes by them at once.
func TestLists_RefreshWhenSomeFail(t *testing.T) {
	t.Parallel()
	const webhookID, owner = "550e8400-e29b-41d4-a716-446655440000", "did:dimo:owner"
	for method, path := range map[string]string{http.MethodPost: "/webhooks/" + webhookID + "/subscribe/list", http.MethodDelete: "/webhooks/" + webhookID + "/unsubscribe/list"} {
		c := NewVehicleSubscriptionControllerAndMocks(t)
		app := newApp()
		app.Use(tokenInjector(owner))
		app.Post("/webhooks/:webhookId/subscribe/list", c.controller.SubscribeVehiclesFromList)
		app.Delete("/webhooks/:webhookId/unsubscribe/list", c.controller.UnsubscribeVehiclesFromList)
		c.mockRepo.EXPECT().GetTriggerByIDAndOwner(gomock.Any(), webhookID, owner).
			Return(&models.Trigger{ID: webhookID, OwnerDid: owner, Service: triggersrepo.ServiceSignal, MetricName: "vss.speed"}, nil)
		c.mockAccess.EXPECT().Check(gomock.Any(), owner, gomock.Any(), gomock.Any(), gomock.Any()).Return(access.Allowed, nil).AnyTimes()
		c.mockRepo.EXPECT().SubscribeVehicles(gomock.Any(), owner, webhookID, []string{"did:dimo:a", "did:dimo:b"}, 0).
			Return(map[string]error{"did:dimo:a": triggersrepo.ErrAlreadySubscribed}, nil).AnyTimes()
		c.mockRepo.EXPECT().DeleteVehicleSubscription(gomock.Any(), webhookID, "did:dimo:a").Return(int64(0), errors.New("no")).AnyTimes()
		c.mockRepo.EXPECT().DeleteVehicleSubscription(gomock.Any(), webhookID, "did:dimo:b").Return(int64(1), nil).AnyTimes()
		c.mockCache.EXPECT().ScheduleRefresh(gomock.Any()).Times(1)

		req := httptest.NewRequest(method, path, strings.NewReader(`{"assetDIDs":["did:dimo:a","did:dimo:b"]}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
}

// Of a long list a part can be written when an error comes, and vt goes by that too.
func TestLists_RefreshAfterAnError(t *testing.T) {
	t.Parallel()
	const webhookID, owner = "550e8400-e29b-41d4-a716-446655440000", "did:dimo:owner"
	c := NewVehicleSubscriptionControllerAndMocks(t)
	app := newApp()
	app.Use(tokenInjector(owner))
	app.Post("/webhooks/:webhookId/subscribe/list", c.controller.SubscribeVehiclesFromList)
	c.mockRepo.EXPECT().GetTriggerByIDAndOwner(gomock.Any(), webhookID, owner).
		Return(&models.Trigger{ID: webhookID, OwnerDid: owner, Service: triggersrepo.ServiceSignal, MetricName: "vss.speed"}, nil)
	c.mockAccess.EXPECT().Check(gomock.Any(), owner, gomock.Any(), gomock.Any(), gomock.Any()).Return(access.Allowed, nil)
	c.mockRepo.EXPECT().SubscribeVehicles(gomock.Any(), owner, webhookID, []string{"did:dimo:a"}, 0).Return(nil, errors.New("the database is gone"))
	c.mockCache.EXPECT().ScheduleRefresh(gomock.Any()).Times(1)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/"+webhookID+"/subscribe/list", strings.NewReader(`{"assetDIDs":["did:dimo:a"]}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
}
