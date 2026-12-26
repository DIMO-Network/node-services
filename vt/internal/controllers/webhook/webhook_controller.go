package webhook

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/safetransport"
	"github.com/DIMO-Network/node-services/vt/internal/services/configaudit"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/signals"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/aarondl/null/v8"
	"github.com/gofiber/fiber/v2"
)

type Repository interface {
	CreateTrigger(ctx context.Context, req triggersrepo.CreateTriggerRequest) (*models.Trigger, error)
	CountTriggersByOwner(ctx context.Context, owner string) (int, error)
	GetTriggersByOwner(ctx context.Context, owner string) ([]*models.Trigger, error)
	GetTriggerByIDAndOwner(ctx context.Context, triggerID string, owner string) (*models.Trigger, error)
	UpdateTrigger(ctx context.Context, triggerID, owner string, change func(row *models.Trigger)) error
	DeleteTrigger(ctx context.Context, triggerID string, owner string) error
	RotateSigningSecret(ctx context.Context, triggerID string, owner string) (string, error)

	// subscriptions
	CountVehicleSubscriptionsByOwner(ctx context.Context, owner string) (int, error)
	SubscribeVehicles(ctx context.Context, owner, triggerID string, assetDIDs []string, max int) (map[string]error, error)
	GetVehicleSubscriptionsByTriggerID(ctx context.Context, triggerID string) ([]*models.VehicleSubscription, error)
	GetVehicleSubscriptionsByVehicleAndOwner(ctx context.Context, assetDID string, owner string) ([]*models.VehicleSubscription, error)
	DeleteVehicleSubscription(ctx context.Context, triggerID string, assetDID string) (int64, error)
	DeleteAllVehicleSubscriptionsForTrigger(ctx context.Context, triggerID string) (int64, error)

	// tag subscriptions
	SubscribeTag(ctx context.Context, owner, triggerID, tag, delegation string, max int) (created bool, err error)
	GetTagSubscriptionsByTriggerID(ctx context.Context, triggerID string) ([]*models.TagSubscription, error)
	DeleteTagSubscription(ctx context.Context, triggerID string, tag string) (int64, error)
	DeleteAllTagSubscriptionsForTrigger(ctx context.Context, triggerID string) (int64, error)
}

type WebhookCache interface {
	ScheduleRefresh(ctx context.Context)
}

// ConfigAudit publishes config-change events for downstream compliance and
// change-management. Best-effort: failures are logged, never block the API.
type ConfigAudit interface {
	Publish(ctx context.Context, e configaudit.Event) error
}

// WebhookController is the controller for creating and managing webhooks.
type WebhookController struct {
	repo              Repository
	signalDefs        []signals.SignalDefinition
	cache             WebhookCache
	audit             ConfigAudit
	maxCooldownPeriod int
	urlPolicy         *safetransport.Policy
	verifyClient      *http.Client
	limits            Limits
}

// NewWebhookController creates a new WebhookController. maxCooldownPeriod
// caps trigger.cooldown_period at registration; the cap is required so the
// trigger_state KV bucket TTL can be sized to cover any allowed cooldown
// (enforced by Settings.Validate). urlPolicy decides which target URLs may be
// registered and guards the verification request.
func NewWebhookController(repo Repository, cache WebhookCache, maxCooldownPeriod int, urlPolicy *safetransport.Policy) (*WebhookController, error) {
	if urlPolicy == nil {
		return nil, errors.New("url policy is required")
	}
	return &WebhookController{
		repo:              repo,
		signalDefs:        signals.GetAllSignalDefinitions(),
		cache:             cache,
		audit:             configaudit.Noop{},
		maxCooldownPeriod: maxCooldownPeriod,
		urlPolicy:         urlPolicy,
		verifyClient:      probeClient(urlPolicy),
	}, nil
}

// probeClient is the guarded client with redirects turned off: the
// verification request goes to exactly the URL being registered, so a 3xx is
// answered as a failure instead of steering the probe somewhere else.
func probeClient(urlPolicy *safetransport.Policy) *http.Client {
	c := urlPolicy.Client(verificationTimeout)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// WithAudit wires the controller to publish config-change events. Returns
// the same controller for fluent chaining at construction time.
func (w *WebhookController) WithAudit(a ConfigAudit) *WebhookController {
	if a == nil {
		a = configaudit.Noop{}
	}
	w.audit = a
	return w
}

// WithLimits sets what one owner may have.
func (w *WebhookController) WithLimits(l Limits) *WebhookController {
	w.limits = l
	return w
}

// publishAudit emits a config-change event for the audit trail. Failures are
// logged via the audit publisher's own logging; the controller continues.
func (w *WebhookController) publishAudit(ctx context.Context, op configaudit.Op, webhookID, owner string, snapshot map[string]any) {
	if w.audit == nil {
		return
	}
	_ = w.audit.Publish(ctx, configaudit.Event{
		Op:        op,
		WebhookID: webhookID,
		Owner:     owner,
		Snapshot:  snapshot,
	})
}

// RegisterWebhook godoc
// @Summary      Register a new webhook
// @Description  Registers a new webhook with the specified configuration. The target URI is validated to ensure it is a valid URL, responds with 200 within a timeout, and returns a verification token.
// @Tags         Webhooks
// @Accept       json
// @Produce      json
// @Param        request  body      RegisterWebhookRequest     true  "Webhook configuration"
// @Success      201      {object}  RegisterWebhookResponse    "Webhook registered successfully"
// @Failure      400      "Invalid request payload or target URI"
// @Failure      500      "Internal server error"
// @Security     DPoPAuth
// @Router       /v1/webhooks [post]
func (w *WebhookController) RegisterWebhook(c *fiber.Ctx) error {
	var payload RegisterWebhookRequest
	if err := c.BodyParser(&payload); err != nil {
		return richerrors.Error{
			ExternalMsg: "Invalid request payload",
			Err:         err,
			Code:        fiber.StatusBadRequest,
		}
	}

	if err := w.limits.validateSizes(payload.Condition, payload.TargetURL, payload.MetricName, payload.DisplayName, payload.Description); err != nil {
		return err
	}
	if err := w.validateTargetURL(c.Context(), payload.TargetURL); err != nil {
		return err
	}

	if err := validateServiceAndMetricNameAndCondition(payload.Service, payload.MetricName, payload.Condition); err != nil {
		return err
	}

	if err := validateCoolDownPeriod(payload.CoolDownPeriod, w.maxCooldownPeriod); err != nil {
		return err
	}

	if payload.Status == "" {
		payload.Status = triggersrepo.StatusEnabled
	}
	if err := validateStatus(payload.Status); err != nil {
		return err
	}

	owner, err := getOwner(c)
	if err != nil {
		return err
	}
	if w.limits.Webhooks > 0 {
		// A quick answer. The count that holds is CreateTrigger's.
		n, err := w.repo.CountTriggersByOwner(c.Context(), owner)
		if err != nil {
			return err
		}
		if n >= w.limits.Webhooks {
			return tooManyWebhooks(&triggersrepo.OverLimitError{Have: n, Max: w.limits.Webhooks})
		}
	}

	if err := w.verifyWebhookURL(c.Context(), payload.TargetURL, payload.VerificationToken); err != nil {
		return err
	}

	req := triggersrepo.CreateTriggerRequest{
		Service:        payload.Service,
		MetricName:     payload.MetricName,
		Condition:      payload.Condition,
		TargetURI:      payload.TargetURL,
		Status:         payload.Status,
		Description:    payload.Description,
		CooldownPeriod: payload.CoolDownPeriod,
		OwnerDID:       owner,
		DisplayName:    payload.DisplayName,
		MaxPerOwner:    w.limits.Webhooks,
	}

	trigger, err := w.repo.CreateTrigger(c.Context(), req)
	if err != nil {
		if _, ok := richerrors.AsRichError(err); ok {
			return err
		}
		var over *triggersrepo.OverLimitError
		if errors.As(err, &over) {
			return tooManyWebhooks(over)
		}
		return richerrors.Error{
			ExternalMsg: "Failed to add webhook",
			Err:         err,
			Code:        fiber.StatusInternalServerError,
		}
	}

	secret := ""
	if trigger.SigningSecret.Valid {
		secret = trigger.SigningSecret.String
	}
	w.publishAudit(c.Context(), configaudit.OpWebhookCreate, trigger.ID, owner, map[string]any{
		"service":    trigger.Service,
		"metricName": trigger.MetricName,
		"targetUri":  trigger.TargetURI,
		"status":     trigger.Status,
		"cooldown":   trigger.CooldownPeriod,
	})
	return c.Status(fiber.StatusCreated).JSON(RegisterWebhookResponse{
		ID:                 trigger.ID,
		Message:            "Webhook registered successfully",
		SigningSecret:      secret,
		SignatureAlgorithm: "HMAC-SHA256(timestamp + \".\" + body)",
	})
}

// ListWebhooks godoc
// @Summary      List all webhooks
// @Description  Retrieves all registered webhooks for the developer.
// @Tags         Webhooks
// @Produce      json
// @Success      200  {array}  WebhookView  "List of webhooks"
// @Failure      401  "Unauthorized"
// @Failure      500  "Internal server error"
// @Security     DPoPAuth
// @Router       /v1/webhooks [get]
func (w *WebhookController) ListWebhooks(c *fiber.Ctx) error {
	owner, err := getOwner(c)
	if err != nil {
		return err
	}

	triggers, err := w.repo.GetTriggersByOwner(c.Context(), owner)
	if err != nil {
		return fmt.Errorf("failed to retrieve webhooks: %w", err)
	}

	out := make([]WebhookView, 0, len(triggers))
	for _, t := range triggers {
		desc := ""
		if t.Description.Valid {
			desc = t.Description.String
		}
		out = append(out, WebhookView{
			ID:             t.ID,
			Service:        t.Service,
			MetricName:     t.MetricName,
			Condition:      t.Condition,
			TargetURL:      t.TargetURI,
			CoolDownPeriod: t.CooldownPeriod,
			Status:         t.Status,
			Description:    desc,
			CreatedAt:      t.CreatedAt,
			UpdatedAt:      t.UpdatedAt,
			FailureCount:   t.FailureCount,
			DisplayName:    t.DisplayName,
		})
	}
	return c.JSON(out)
}

// UpdateWebhook godoc
// @Summary      Update a webhook
// @Description  Updates the configuration of a webhook by its ID. Only the fields provided are changed. The failure count is reset to 0 when updating a webhook.
// @Description  Changing targetURL requires verificationToken: the new URL is verified exactly as during registration (a POST that must return 200 with the token as the body) before the change is saved. Sending the current targetURL unchanged needs no token.
// @Tags         Webhooks
// @Accept       json
// @Produce      json
// @Param        webhookId       path      string  true  "Webhook ID"
// @Param        request  body      UpdateWebhookRequest   true  "Webhook configuration"
// @Success      200      {object}  UpdateWebhookResponse  "Webhook updated successfully"
// @Failure      400      "Invalid request payload or target URL, missing verificationToken for a targetURL change, or failed verification"
// @Failure      404      "Webhook not found"
// @Failure      500      "Internal server error"
// @Security     DPoPAuth
// @Router       /v1/webhooks/{webhookId} [put]
func (w *WebhookController) UpdateWebhook(c *fiber.Ctx) error {
	webhookID, err := getWebhookID(c)
	if err != nil {
		return err
	}
	owner, err := getOwner(c)
	if err != nil {
		return err
	}

	event, err := ownerCheck(c.Context(), w.repo, webhookID, owner)
	if err != nil {
		return err
	}

	var payload UpdateWebhookRequest
	if err := c.BodyParser(&payload); err != nil {
		return richerrors.Error{
			ExternalMsg: "Invalid request payload: " + err.Error(),
			Err:         err,
			Code:        fiber.StatusBadRequest,
		}
	}

	if err := w.limits.validateSizes(deref(payload.Condition), deref(payload.TargetURL), "", deref(payload.DisplayName), deref(payload.Description)); err != nil {
		return err
	}

	targetURLChanged := payload.TargetURL != nil && *payload.TargetURL != event.TargetURI
	if payload.TargetURL != nil {
		if err := w.validateTargetURL(c.Context(), *payload.TargetURL); err != nil {
			return err
		}
	}
	if targetURLChanged && (payload.VerificationToken == nil || *payload.VerificationToken == "") {
		return richerrors.Error{
			ExternalMsg: errMsgVerificationTokenRequired,
			Code:        fiber.StatusBadRequest,
		}
	}
	if payload.Status != nil {
		if err := validateStatus(*payload.Status); err != nil {
			return err
		}
	}
	condition := payload.Condition
	if condition == nil && payload.Status != nil && *payload.Status == triggersrepo.StatusEnabled {
		// It may be from before a check, and the reason that the webhook is off.
		condition = &event.Condition
	}
	if condition != nil {
		if err := validateServiceAndMetricNameAndCondition(event.Service, event.MetricName, *condition); err != nil {
			return err
		}
	}
	if payload.CoolDownPeriod != nil {
		if err := validateCoolDownPeriod(*payload.CoolDownPeriod, w.maxCooldownPeriod); err != nil {
			return err
		}
	}
	if targetURLChanged {
		// Prove ownership of the new endpoint, as registration does, before
		// any delivery can go to it. Runs last so a request that fails other
		// validation never triggers an outbound call.
		if err := w.verifyWebhookURL(c.Context(), *payload.TargetURL, *payload.VerificationToken); err != nil {
			return err
		}
	}

	if err := w.repo.UpdateTrigger(c.Context(), event.ID, owner, func(row *models.Trigger) {
		if payload.Status != nil {
			row.Status = *payload.Status
		}
		if payload.Condition != nil {
			row.Condition = *payload.Condition
		}
		if payload.CoolDownPeriod != nil {
			row.CooldownPeriod = *payload.CoolDownPeriod
		}
		if payload.Description != nil {
			row.Description = null.StringFrom(*payload.Description)
		}
		if payload.DisplayName != nil {
			row.DisplayName = *payload.DisplayName
		}
		if targetURLChanged {
			row.TargetURI = *payload.TargetURL
		}
		// Always reset failure count to 0 when updating a webhook
		row.FailureCount = 0
		event = row
	}); err != nil {
		return fmt.Errorf("failed to update webhook: %w", err)
	}

	w.cache.ScheduleRefresh(c.Context())
	w.publishAudit(c.Context(), configaudit.OpWebhookUpdate, event.ID, event.OwnerDid, map[string]any{
		"status":    event.Status,
		"targetUri": event.TargetURI,
		"condition": event.Condition,
		"cooldown":  event.CooldownPeriod,
	})

	return c.Status(fiber.StatusOK).JSON(UpdateWebhookResponse{ID: event.ID, Message: "Webhook updated successfully"})
}

// RotateSigningSecret godoc
// @Summary      Rotate a webhook signing secret
// @Description  Generates and persists a new HMAC-SHA256 signing secret for
// @Description  the webhook. The new secret is returned exactly once - store
// @Description  it on the receiver side before the response leaves the wire.
// @Tags         Webhooks
// @Produce      json
// @Param        webhookId  path  string  true  "Webhook ID"
// @Success      200  {object}  RotateSigningSecretResponse  "New signing secret"
// @Failure      404  "Webhook not found"
// @Failure      500  "Internal server error"
// @Security     DPoPAuth
// @Router       /v1/webhooks/{webhookId}/rotate-secret [post]
func (w *WebhookController) RotateSigningSecret(c *fiber.Ctx) error {
	webhookID, err := getWebhookID(c)
	if err != nil {
		return err
	}
	owner, err := getOwner(c)
	if err != nil {
		return err
	}
	secret, err := w.repo.RotateSigningSecret(c.Context(), webhookID, owner)
	if err != nil {
		return err
	}
	w.publishAudit(c.Context(), configaudit.OpWebhookUpdate, webhookID, owner, map[string]any{
		"secretRotated": true,
	})
	w.cache.ScheduleRefresh(c.Context())
	return c.Status(fiber.StatusOK).JSON(RotateSigningSecretResponse{
		ID:                 webhookID,
		Message:            "Signing secret rotated",
		SigningSecret:      secret,
		SignatureAlgorithm: "HMAC-SHA256(timestamp + \".\" + body)",
	})
}

// DeleteWebhook godoc
// @Summary      Delete a webhook
// @Description  Deletes a webhook by its ID.
// @Tags         Webhooks
// @Produce      json
// @Param        webhookId  path  string  true  "Webhook ID"
// @Success      200  {object}  GenericResponse  "Webhook deleted successfully"
// @Failure      404  "Webhook not found"
// @Failure      500  "Internal server error"
// @Security     DPoPAuth
// @Router       /v1/webhooks/{webhookId} [delete]
func (w *WebhookController) DeleteWebhook(c *fiber.Ctx) error {
	webhookID, err := getWebhookID(c)
	if err != nil {
		return err
	}
	owner, err := getOwner(c)
	if err != nil {
		return err
	}

	_, err = ownerCheck(c.Context(), w.repo, webhookID, owner)
	if err != nil {
		return err
	}

	if err := w.repo.DeleteTrigger(c.Context(), webhookID, owner); err != nil {
		return fmt.Errorf("failed to delete webhook: %w", err)
	}
	w.cache.ScheduleRefresh(c.Context())
	w.publishAudit(c.Context(), configaudit.OpWebhookDelete, webhookID, owner, nil)

	return c.Status(fiber.StatusOK).JSON(GenericResponse{Message: "Webhook deleted successfully"})
}

// GetSignalNames godoc
// @Summary      Get signal names
// @Description  Fetches the list of signal names available for the data field.
// @Tags         Webhooks
// @Produce      json
// @Success      200  {array}  signals.SignalDefinition  "List of signal names"
// @Failure      500  "Internal server error"
// @Security     DPoPAuth
// @Router       /v1/webhooks/signals [get]
func (w *WebhookController) GetSignalNames(c *fiber.Ctx) error {
	return c.JSON(w.signalDefs)
}
