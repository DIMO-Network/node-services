package webhook

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/internal/services/configaudit"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/tests"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const (
	testWebhookID = "550e8400-e29b-41d4-a716-446655440000"
	testTag       = "at://did:web:org.example/network.dimo.org.tag/night-shift"
	testGrant     = "at://did:web:org.example/network.dimo.delegation/3mb2xyzabc"
)

// tagHostAnswer is a TagHost with one answer, which records what it was asked.
type tagHostAnswer struct {
	abilities []string
	err       error
	asked     []tagQuestion
}

type tagQuestion struct {
	uri, caller, tag string
	abilities        []string
	after            string
	limit            int
}

func (h *tagHostAnswer) AuthorizeTag(_ context.Context, uri, caller, tag string, abilities []string, after string, limit int) (*access.TagAnswer, error) {
	h.asked = append(h.asked, tagQuestion{uri, caller, tag, abilities, after, limit})
	if h.err != nil {
		return nil, h.err
	}
	return &access.TagAnswer{Tag: tag, Delegation: uri, Abilities: h.abilities, At: time.Now()}, nil
}

// auditLog keeps the config changes a controller published.
type auditLog struct{ events []configaudit.Event }

func (a *auditLog) Publish(_ context.Context, e configaudit.Event) error {
	a.events = append(a.events, e)
	return nil
}

type tagFixture struct {
	ControllerWithMocks
	host  *tagHostAnswer
	audit *auditLog
	app   *fiber.App
	owner string
}

func newTagFixture(t *testing.T, host *tagHostAnswer) tagFixture {
	t.Helper()
	f := tagFixture{ControllerWithMocks: NewVehicleSubscriptionControllerAndMocks(t), host: host, audit: &auditLog{}, app: newApp(), owner: tests.RandomDID(t)}
	f.controller.WithTags(host).WithAudit(f.audit)
	f.app.Use(tokenInjector(f.owner))
	f.app.Post("/webhooks/:webhookId/subscribe/tag", f.controller.SubscribeTagToWebhook)
	f.app.Delete("/webhooks/:webhookId/unsubscribe/tag", f.controller.UnsubscribeTagFromWebhook)
	f.app.Get("/webhooks/:webhookId/tags", f.controller.ListTagsForWebhook)
	return f
}

// owns has the repository find the webhook for its owner.
func (f tagFixture) owns(metric string) {
	f.mockRepo.EXPECT().GetTriggerByIDAndOwner(gomock.Any(), testWebhookID, f.owner).
		Return(&models.Trigger{ID: testWebhookID, OwnerDid: f.owner, Service: triggersrepo.ServiceSignal, MetricName: metric}, nil).Times(1)
}

func (f tagFixture) do(t *testing.T, method, path string, body any) (int, string) {
	t.Helper()
	var payload []byte
	if s, ok := body.(string); ok {
		payload = []byte(s)
	} else if body != nil {
		var err error
		payload, err = json.Marshal(body)
		require.NoError(t, err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.app.Test(req)
	require.NoError(t, err)
	defer resp.Body.Close() //nolint:errcheck // fine for tests
	var buf bytes.Buffer
	_, err = buf.ReadFrom(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, buf.String()
}

const subscribeTagPath = "/webhooks/" + testWebhookID + "/subscribe/tag"

func TestSubscribeTagToWebhook(t *testing.T) {
	t.Parallel()

	t.Run("subscribes under a grant that gives what the webhook needs", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{abilities: []string{"telemetry:read"}})
		f.owns("vss.speed")
		f.mockRepo.EXPECT().SubscribeTag(gomock.Any(), f.owner, testWebhookID, testTag, testGrant, maxTagsPerWebhook).Return(true, nil).Times(1)
		f.mockCache.EXPECT().ScheduleRefresh(gomock.Any()).Times(1)

		status, body := f.do(t, http.MethodPost, subscribeTagPath, TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
		assert.Equal(t, http.StatusCreated, status, body)
		assert.Contains(t, body, "Tag subscribed successfully")
		// The standing alone is asked for: no page of vehicles.
		assert.Equal(t, []tagQuestion{{testGrant, f.owner, testTag, []string{"telemetry:read"}, "", 0}}, f.host.asked)
		require.Len(t, f.audit.events, 1)
		assert.Equal(t, configaudit.Event{Op: configaudit.OpSubscribeTag, WebhookID: testWebhookID, Tag: testTag, Grant: testGrant, Owner: f.owner}, f.audit.events[0])
	})

	t.Run("asks for the abilities of the webhook's signal", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{abilities: []string{"location:precise"}})
		f.owns("vss.currentLocationCoordinates")
		f.mockRepo.EXPECT().SubscribeTag(gomock.Any(), f.owner, testWebhookID, testTag, testGrant, maxTagsPerWebhook).Return(true, nil).Times(1)
		f.mockCache.EXPECT().ScheduleRefresh(gomock.Any()).Times(1)

		status, body := f.do(t, http.MethodPost, subscribeTagPath, TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
		assert.Equal(t, http.StatusCreated, status, body)
		assert.Equal(t, []string{"location:precise"}, f.host.asked[0].abilities)
	})

	t.Run("already subscribed", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{abilities: []string{"telemetry:read"}})
		f.owns("vss.speed")
		f.mockRepo.EXPECT().SubscribeTag(gomock.Any(), f.owner, testWebhookID, testTag, testGrant, maxTagsPerWebhook).Return(false, nil).Times(1)
		f.mockCache.EXPECT().ScheduleRefresh(gomock.Any()).Times(1)

		status, body := f.do(t, http.MethodPost, subscribeTagPath, TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
		assert.Equal(t, http.StatusOK, status, body)
	})

	t.Run("the grant lacks an ability the webhook needs", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{abilities: []string{"telemetry:read"}})
		f.owns("vss.currentLocationCoordinates")

		status, body := f.do(t, http.MethodPost, subscribeTagPath, TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
		assert.Equal(t, http.StatusForbidden, status, body)
		assert.Contains(t, body, "Insufficient permissions for tag")
		assert.Empty(t, f.audit.events)
	})

	for _, code := range []string{"revoked", "not_covered", "unauthorized", "not_valid", "not_found"} {
		t.Run("the org host refuses: "+code, func(t *testing.T) {
			f := newTagFixture(t, &tagHostAnswer{err: &access.Refusal{Code: code, Message: "no"}})
			f.owns("vss.speed")

			status, body := f.do(t, http.MethodPost, subscribeTagPath, TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Contains(t, body, "Insufficient permissions for tag")
			assert.NotContains(t, body, code, "why is the org's to know")
		})
	}

	t.Run("no answer from the org host is no refusal", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{err: fmt.Errorf("%w: %w: connection refused", access.ErrUnavailable, vtnats.ErrUpstream)})
		f.owns("vss.speed")

		status, body := f.do(t, http.MethodPost, subscribeTagPath, TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
		assert.Equal(t, http.StatusInternalServerError, status, body)
		assert.Contains(t, body, "Failed to validate permissions for tag")
	})

	t.Run("somebody else's webhook", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{abilities: []string{"telemetry:read"}})
		f.mockRepo.EXPECT().GetTriggerByIDAndOwner(gomock.Any(), testWebhookID, f.owner).Return(nil, sql.ErrNoRows).Times(1)

		status, body := f.do(t, http.MethodPost, subscribeTagPath, TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
		assert.Equal(t, http.StatusNotFound, status, body)
		assert.Empty(t, f.host.asked, "nothing is asked for a webhook that is not the caller's")
	})

	t.Run("the webhook has as many tags as it may", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{abilities: []string{"telemetry:read"}})
		f.owns("vss.speed")
		f.mockRepo.EXPECT().SubscribeTag(gomock.Any(), f.owner, testWebhookID, testTag, testGrant, maxTagsPerWebhook).
			Return(false, &triggersrepo.OverLimitError{Have: maxTagsPerWebhook, Max: maxTagsPerWebhook}).Times(1)

		status, body := f.do(t, http.MethodPost, subscribeTagPath, TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
		assert.Equal(t, http.StatusBadRequest, status, body)
		assert.Contains(t, body, "may be to 20")
	})

	for name, req := range map[string]any{
		"no tag":                      TagSubscriptionRequest{Grant: testGrant},
		"no grant":                    TagSubscriptionRequest{Tag: testTag},
		"a tag that is no URI":        TagSubscriptionRequest{Tag: "night-shift", Grant: testGrant},
		"a grant in place of the tag": TagSubscriptionRequest{Tag: testGrant, Grant: testGrant},
		"a tag in place of the grant": TagSubscriptionRequest{Tag: testTag, Grant: testTag},
		"a tag of no DID":             TagSubscriptionRequest{Tag: "at://org.example/network.dimo.org.tag/night-shift", Grant: testGrant},
		"a tag with more path":        TagSubscriptionRequest{Tag: testTag + "/more", Grant: testGrant},
		"a vehicle in place of a tag": TagSubscriptionRequest{Tag: "did:dimo:veh12345", Grant: testGrant},
		"not JSON":                    "tag=" + testTag,
	} {
		t.Run("bad request: "+name, func(t *testing.T) {
			f := newTagFixture(t, &tagHostAnswer{abilities: []string{"telemetry:read"}})
			status, body := f.do(t, http.MethodPost, subscribeTagPath, req)
			assert.Equal(t, http.StatusBadRequest, status, body)
			assert.Empty(t, f.host.asked)
		})
	}

	t.Run("invalid webhook ID", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{})
		status, _ := f.do(t, http.MethodPost, "/webhooks/not-a-uuid/subscribe/tag", TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
		assert.Equal(t, http.StatusBadRequest, status)
	})

	t.Run("without an org host to ask", func(t *testing.T) {
		f := newTagFixture(t, nil)
		f.controller.WithTags(nil)
		f.owns("vss.speed")
		status, _ := f.do(t, http.MethodPost, subscribeTagPath, TagSubscriptionRequest{Tag: testTag, Grant: testGrant})
		assert.Equal(t, http.StatusNotImplemented, status)
	})
}

func TestUnsubscribeTagFromWebhook(t *testing.T) {
	t.Parallel()
	const path = "/webhooks/" + testWebhookID + "/unsubscribe/tag"

	t.Run("removes the subscription", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{})
		f.owns("vss.speed")
		f.mockRepo.EXPECT().DeleteTagSubscription(gomock.Any(), testWebhookID, testTag).Return(int64(1), nil).Times(1)
		f.mockCache.EXPECT().ScheduleRefresh(gomock.Any()).Times(1)

		status, body := f.do(t, http.MethodDelete, path, TagSubscriptionRequest{Tag: testTag})
		assert.Equal(t, http.StatusOK, status, body)
		assert.Contains(t, body, "Tag unsubscribed successfully")
		assert.Empty(t, f.host.asked, "leaving takes no grant")
		require.Len(t, f.audit.events, 1)
		assert.Equal(t, configaudit.Event{Op: configaudit.OpUnsubscribeTag, WebhookID: testWebhookID, Tag: testTag, Owner: f.owner}, f.audit.events[0])
	})

	t.Run("somebody else's webhook", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{})
		f.mockRepo.EXPECT().GetTriggerByIDAndOwner(gomock.Any(), testWebhookID, f.owner).Return(nil, sql.ErrNoRows).Times(1)
		status, _ := f.do(t, http.MethodDelete, path, TagSubscriptionRequest{Tag: testTag})
		assert.Equal(t, http.StatusNotFound, status)
	})

	t.Run("a tag that is no URI", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{})
		status, _ := f.do(t, http.MethodDelete, path, TagSubscriptionRequest{Tag: "night-shift"})
		assert.Equal(t, http.StatusBadRequest, status)
	})
}

func TestListTagsForWebhook(t *testing.T) {
	t.Parallel()
	const path = "/webhooks/" + testWebhookID + "/tags"

	t.Run("lists each tag with its grant", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{})
		f.owns("vss.speed")
		created := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
		f.mockRepo.EXPECT().GetTagSubscriptionsByTriggerID(gomock.Any(), testWebhookID).
			Return([]*models.TagSubscription{{TriggerID: testWebhookID, Tag: testTag, Delegation: testGrant, CreatedAt: created}}, nil).Times(1)

		status, body := f.do(t, http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, status, body)
		assert.JSONEq(t, `[{"tag":"`+testTag+`","grant":"`+testGrant+`","createdAt":"2026-12-25T10:00:00Z"}]`, body)
	})

	t.Run("none is an empty list", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{})
		f.owns("vss.speed")
		f.mockRepo.EXPECT().GetTagSubscriptionsByTriggerID(gomock.Any(), testWebhookID).Return(nil, nil).Times(1)
		status, body := f.do(t, http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, status, body)
		assert.JSONEq(t, `[]`, body)
	})

	t.Run("somebody else's webhook", func(t *testing.T) {
		f := newTagFixture(t, &tagHostAnswer{})
		f.mockRepo.EXPECT().GetTriggerByIDAndOwner(gomock.Any(), testWebhookID, f.owner).Return(nil, sql.ErrNoRows).Times(1)
		status, _ := f.do(t, http.MethodGet, path, nil)
		assert.Equal(t, http.StatusNotFound, status)
	})
}

// "Unsubscribe all" leaves the webhook without tags as well.
func TestUnsubscribeAllAlsoRemovesTheTags(t *testing.T) {
	t.Parallel()
	f := newTagFixture(t, &tagHostAnswer{})
	f.app.Delete("/webhooks/:webhookId/unsubscribe/all", f.controller.UnsubscribeAllVehiclesFromWebhook)
	f.owns("vss.speed")
	f.mockRepo.EXPECT().DeleteAllVehicleSubscriptionsForTrigger(gomock.Any(), testWebhookID).Return(int64(5), nil).Times(1)
	f.mockRepo.EXPECT().DeleteAllTagSubscriptionsForTrigger(gomock.Any(), testWebhookID).Return(int64(2), nil).Times(1)
	f.mockCache.EXPECT().ScheduleRefresh(gomock.Any()).Times(1)

	status, body := f.do(t, http.MethodDelete, "/webhooks/"+testWebhookID+"/unsubscribe/all", nil)
	assert.Equal(t, http.StatusOK, status, body)
	assert.Contains(t, body, "Unsubscribed 5 vehicles and 2 tags")
}
