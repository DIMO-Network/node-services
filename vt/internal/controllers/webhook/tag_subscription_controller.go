package webhook

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/services/configaudit"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/gofiber/fiber/v2"
)

// TagHost says what a delegation over a tag gives its recipient: the org
// host's tag form of /authorize (access.OrgHost.AuthorizeTag). An error that
// is no *access.Refusal means there was no answer.
type TagHost interface {
	AuthorizeTag(ctx context.Context, uri, caller, tag string, abilities []string, after string, limit int) (*access.TagAnswer, error)
}

// WithTags lets webhooks be subscribed to tags, which the org host answers
// for. Without it those requests are refused.
func (v *VehicleSubscriptionController) WithTags(host TagHost) *VehicleSubscriptionController {
	v.tags = host
	return v
}

// publishTagAudit emits a tag subscription change event. Best-effort.
func (v *VehicleSubscriptionController) publishTagAudit(ctx context.Context, op configaudit.Op, webhookID, tag, grant, owner string) {
	if v.audit == nil {
		return
	}
	_ = v.audit.Publish(ctx, configaudit.Event{
		Op:        op,
		WebhookID: webhookID,
		Tag:       tag,
		Grant:     grant,
		Owner:     owner,
	})
}

// SubscribeTagToWebhook godoc
// @Summary      Subscribe a webhook to a tag
// @Description  Makes a tag the webhook's subject: every vehicle in the tag is covered while it is in it, without a subscription of its own, under the grant the tag's org gave you over the tag. Subscribing again to a tag the webhook has replaces the grant.
// @Tags         Webhooks
// @Accept       json
// @Produce      json
// @Param        webhookId  path      string                  true  "Webhook ID"
// @Param        request    body      TagSubscriptionRequest  true  "Tag and grant"
// @Success      201        {object}  GenericResponse  "Tag subscribed"
// @Success      200        {object}  GenericResponse  "The webhook was subscribed to the tag already"
// @Failure      400        {object}  map[string]string  "Bad request"
// @Failure      401        {object}  map[string]string  "Unauthorized"
// @Failure      403        {object}  map[string]string  "The grant does not give you what the webhook needs over the tag"
// @Failure      404        {object}  map[string]string  "Webhook not found"
// @Failure      500        {object}  map[string]string  "Internal server error"
// @Security     DPoPAuth
// @Router       /v1/webhooks/{webhookId}/subscribe/tag [post]
func (v *VehicleSubscriptionController) SubscribeTagToWebhook(c *fiber.Ctx) error {
	webhookID, err := getWebhookID(c)
	if err != nil {
		return err
	}
	owner, err := getOwner(c)
	if err != nil {
		return err
	}
	var req TagSubscriptionRequest
	if err := c.BodyParser(&req); err != nil {
		return richerrors.Error{
			ExternalMsg: "Invalid request body",
			Err:         err,
			Code:        http.StatusBadRequest,
		}
	}
	if err := validTag(req.Tag); err != nil {
		return err
	}
	if err := validGrant(req.Grant); err != nil {
		return err
	}

	trigger, err := ownerCheck(c.Context(), v.repo, webhookID, owner)
	if err != nil {
		return err
	}
	if err := v.grantCoversTag(c.Context(), owner, req.Tag, req.Grant, triggersrepo.Abilities(trigger)); err != nil {
		return err
	}

	created, err := v.repo.SubscribeTag(c.Context(), owner, webhookID, req.Tag, req.Grant, maxTagsPerWebhook)
	if err != nil {
		var over *triggersrepo.OverLimitError
		if errors.As(err, &over) {
			return overLimit("The webhook is subscribed to %d tags, and may be to %d.", over.Have, over.Max)
		}
		return fmt.Errorf("failed to subscribe tag: %w", err)
	}

	v.cache.ScheduleRefresh(c.Context())
	v.publishTagAudit(c.Context(), configaudit.OpSubscribeTag, webhookID, req.Tag, req.Grant, owner)
	if !created {
		return c.JSON(GenericResponse{Message: "Tag already subscribed"})
	}
	return c.Status(http.StatusCreated).JSON(GenericResponse{Message: "Tag subscribed successfully"})
}

// UnsubscribeTagFromWebhook godoc
// @Summary      Unsubscribe a webhook from a tag
// @Description  Removes the webhook's subscription to the tag. Vehicles subscribed one by one stay subscribed.
// @Tags         Webhooks
// @Accept       json
// @Produce      json
// @Param        webhookId  path      string                  true  "Webhook ID"
// @Param        request    body      TagSubscriptionRequest  true  "Tag"
// @Success      200        {object}  GenericResponse  "Tag unsubscribed"
// @Failure      400        {object}  map[string]string  "Bad request"
// @Failure      401        {object}  map[string]string  "Unauthorized"
// @Failure      404        {object}  map[string]string  "Webhook not found"
// @Failure      500        {object}  map[string]string  "Internal server error"
// @Security     DPoPAuth
// @Router       /v1/webhooks/{webhookId}/unsubscribe/tag [delete]
func (v *VehicleSubscriptionController) UnsubscribeTagFromWebhook(c *fiber.Ctx) error {
	webhookID, err := getWebhookID(c)
	if err != nil {
		return err
	}
	owner, err := getOwner(c)
	if err != nil {
		return err
	}
	var req TagSubscriptionRequest
	if err := c.BodyParser(&req); err != nil {
		return richerrors.Error{
			ExternalMsg: "Invalid request body",
			Err:         err,
			Code:        http.StatusBadRequest,
		}
	}
	if err := validTag(req.Tag); err != nil {
		return err
	}
	if _, err := ownerCheck(c.Context(), v.repo, webhookID, owner); err != nil {
		return err
	}

	if _, err := v.repo.DeleteTagSubscription(c.Context(), webhookID, req.Tag); err != nil {
		return richerrors.Error{ExternalMsg: "Failed to unsubscribe", Err: err, Code: http.StatusInternalServerError}
	}
	v.cache.ScheduleRefresh(c.Context())
	v.publishTagAudit(c.Context(), configaudit.OpUnsubscribeTag, webhookID, req.Tag, "", owner)
	return c.JSON(GenericResponse{Message: "Tag unsubscribed successfully"})
}

// ListTagsForWebhook godoc
// @Summary      List the tags a webhook is subscribed to
// @Description  Returns every tag the webhook is subscribed to, with the grant each subscription stands on.
// @Tags         Webhooks
// @Produce      json
// @Param        webhookId  path  string  true  "Webhook ID"
// @Success      200        {array}   TagSubscriptionView
// @Failure      401        {object}  map[string]string  "Unauthorized"
// @Failure      404        {object}  map[string]string  "Webhook not found"
// @Failure      500        {object}  map[string]string  "Internal server error"
// @Security     DPoPAuth
// @Router       /v1/webhooks/{webhookId}/tags [get]
func (v *VehicleSubscriptionController) ListTagsForWebhook(c *fiber.Ctx) error {
	webhookID, err := getWebhookID(c)
	if err != nil {
		return err
	}
	owner, err := getOwner(c)
	if err != nil {
		return err
	}
	if _, err := ownerCheck(c.Context(), v.repo, webhookID, owner); err != nil {
		return err
	}

	subs, err := v.repo.GetTagSubscriptionsByTriggerID(c.Context(), webhookID)
	if err != nil {
		return fmt.Errorf("failed to get tag subscriptions: %w", err)
	}
	out := make([]TagSubscriptionView, len(subs))
	for i, s := range subs {
		out[i] = TagSubscriptionView{Tag: s.Tag, Grant: s.Delegation, CreatedAt: s.CreatedAt}
	}
	return c.JSON(out)
}

// grantCoversTag answers a tag subscription request: nil when the grant gives
// owner every one of abilities over the tag as of now, and the error to return
// otherwise. No vehicle is asked about: each one's readings are checked under
// the grant as they arrive.
func (v *VehicleSubscriptionController) grantCoversTag(ctx context.Context, owner, tag, grant string, abilities []string) error {
	if v.tags == nil {
		return richerrors.Error{
			ExternalMsg: "Tags can not be subscribed here",
			Err:         errors.New("no org host to ask about tags"),
			Code:        http.StatusNotImplemented,
		}
	}
	standing, err := v.tags.AuthorizeTag(ctx, grant, owner, tag, abilities, "", 0)
	var refusal *access.Refusal
	switch {
	case errors.As(err, &refusal):
		return insufficientForTag(tag, fmt.Errorf("%s under %s: %w", owner, grant, refusal))
	case err != nil:
		return richerrors.Error{
			ExternalMsg: "Failed to validate permissions for tag " + tag,
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	for _, ability := range abilities {
		if !slices.Contains(standing.Abilities, ability) {
			return insufficientForTag(tag, fmt.Errorf("%s gives %s %v over the tag, and the webhook needs %v", grant, owner, standing.Abilities, abilities))
		}
	}
	return nil
}

func insufficientForTag(tag string, err error) error {
	return richerrors.Error{
		ExternalMsg: "Insufficient permissions for tag " + tag,
		Err:         err,
		Code:        http.StatusForbidden,
	}
}

// validTag checks that tag is a tag's record URI.
func validTag(tag string) error {
	if len(tag) > maxURLBytes {
		return richerrors.Error{ExternalMsg: "Invalid tag: too long", Code: http.StatusBadRequest}
	}
	if _, err := delegation.TagAuthority(tag); err != nil {
		return richerrors.Error{
			ExternalMsg: "Invalid tag: it must be at://<org DID>/" + delegation.CollectionTag + "/<slug>",
			Err:         err,
			Code:        http.StatusBadRequest,
		}
	}
	return nil
}

// validGrant checks that grant is a delegation's record URI.
func validGrant(grant string) error {
	if len(grant) > maxURLBytes {
		return richerrors.Error{ExternalMsg: "Invalid grant: too long", Code: http.StatusBadRequest}
	}
	_, collection, _, err := delegation.ParseURI(grant)
	if err == nil && collection != delegation.CollectionDelegation {
		err = fmt.Errorf("not a delegation URI: %s", grant)
	}
	if err != nil {
		return richerrors.Error{
			ExternalMsg: "Invalid grant: it must be at://<org DID>/" + delegation.CollectionDelegation + "/<record key>",
			Err:         err,
			Code:        http.StatusBadRequest,
		}
	}
	return nil
}
