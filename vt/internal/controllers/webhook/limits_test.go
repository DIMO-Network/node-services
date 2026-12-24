package webhook

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestLimits_Webhooks(t *testing.T) {
	t.Parallel()
	const owner = "did:dimo:owner"
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("token")) }))
	defer endpoint.Close()
	var created error
	register := func(have int, change map[string]string) (int, string) {
		t.Helper()
		c, repo, _ := newWebhookControllerAndMocks(t)
		c.WithLimits(Limits{Webhooks: 3, ConditionBytes: 40})
		repo.EXPECT().CountTriggersByOwner(gomock.Any(), owner).Return(have, nil).AnyTimes()
		repo.EXPECT().CreateTrigger(gomock.Any(), gomock.Cond(func(req triggersrepo.CreateTriggerRequest) bool { return req.MaxPerOwner == 3 })).
			Return(&models.Trigger{ID: "new"}, created).MaxTimes(1)
		app := newApp()
		app.Use(tokenInjector(owner))
		app.Post("/webhooks", c.RegisterWebhook)
		body := map[string]string{"service": triggersrepo.ServiceSignal, "metricName": "vss.speed", "condition": "value > 1", "targetURL": endpoint.URL, "verificationToken": "token"}
		for k, v := range change {
			body[k] = v
		}
		b, err := json.Marshal(body)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/webhooks", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req)
		require.NoError(t, err)
		answer, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		return resp.StatusCode, string(answer)
	}

	status, body := register(2, nil)
	require.Equal(t, http.StatusCreated, status, body)
	status, body = register(3, nil)
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, body, "You have 3 webhooks, and may have 3 here")
	created = &triggersrepo.OverLimitError{Have: 3, Max: 3} // others were quicker
	status, body = register(2, nil)
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, body, "You have 3 webhooks, and may have 3 here")
	created = richerrors.Error{ExternalMsg: "try again", Code: http.StatusTooManyRequests} // the repository's own word
	status, body = register(2, nil)
	require.Equal(t, http.StatusTooManyRequests, status)
	require.Contains(t, body, "try again")
	created = nil
	for field, max := range map[string]int{"condition": 40, "targetURL": maxURLBytes, "metricName": maxNameBytes, "displayName": maxNameBytes, "description": maxDescriptionBytes} {
		status, body = register(0, map[string]string{field: strings.Repeat("x", max+1)})
		require.Equal(t, http.StatusBadRequest, status, field)
		require.Contains(t, body, field+" has ", field)
		if field == "displayName" || field == "description" {
			status, body = register(0, map[string]string{field: strings.Repeat("x", max)})
			require.Equal(t, http.StatusCreated, status, body)
		}
	}
}

func TestLimits_Subscriptions(t *testing.T) {
	t.Parallel()
	const webhookID, owner = "550e8400-e29b-41d4-a716-446655440000", "did:dimo:owner"
	subscribe := func(have int, asked bool, failed map[string]error, path, body string) (int, string) {
		t.Helper()
		c := NewVehicleSubscriptionControllerAndMocks(t)
		c.controller.WithLimits(Limits{Subscriptions: 10})
		app := newApp()
		app.Use(tokenInjector(owner))
		app.Post("/webhooks/:webhookId/subscribe/list", c.controller.SubscribeVehiclesFromList)
		app.Post("/webhooks/:webhookId/subscribe/:assetDID", c.controller.AssignVehicleToWebhook)
		c.mockRepo.EXPECT().GetTriggerByIDAndOwner(gomock.Any(), webhookID, owner).
			Return(&models.Trigger{ID: webhookID, OwnerDid: owner, Service: triggersrepo.ServiceSignal, MetricName: "vss.speed"}, nil)
		c.mockAccess.EXPECT().Check(gomock.Any(), owner, gomock.Any(), gomock.Any(), gomock.Any()).Return(access.Allowed, nil).AnyTimes()
		c.mockRepo.EXPECT().CountVehicleSubscriptionsByOwner(gomock.Any(), owner).Return(have, nil)
		if asked {
			c.mockRepo.EXPECT().SubscribeVehicles(gomock.Any(), owner, webhookID, gomock.Any(), 10).Return(failed, nil)
		}
		c.mockCache.EXPECT().ScheduleRefresh(gomock.Any()).AnyTimes()
		req := httptest.NewRequest(http.MethodPost, "/webhooks/"+webhookID+"/subscribe/"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req)
		require.NoError(t, err)
		answer, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		return resp.StatusCode, string(answer)
	}
	const three = `{"assetDIDs":["did:dimo:a","did:dimo:b","did:dimo:c"]}`

	over := &triggersrepo.OverLimitError{Have: 10, Max: 10}

	status, body := subscribe(9, true, nil, "did:dimo:a", "")
	require.Equal(t, http.StatusCreated, status, body)
	status, body = subscribe(9, true, map[string]error{"did:dimo:a": over}, "did:dimo:a", "") // others were quicker
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, body, "may have 10 here")
	status, body = subscribe(9, true, map[string]error{"did:dimo:a": triggersrepo.ErrAlreadySubscribed}, "did:dimo:a", "")
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, body, "Already subscribed")
	for path, body := range map[string]string{"did:dimo:a": "", "list": three} {
		status, answer := subscribe(10, false, nil, path, body)
		require.Equal(t, http.StatusBadRequest, status)
		require.Contains(t, answer, "may have 10 here")
	}
	status, body = subscribe(8, true, map[string]error{"did:dimo:c": over}, "list", three)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, body, "did:dimo:c")
	require.Contains(t, body, "over the limit")
	require.NotContains(t, body, "did:dimo:b")
	status, body = subscribe(7, true, nil, "list", three)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, body, "Subscribed 3 assets")
}
