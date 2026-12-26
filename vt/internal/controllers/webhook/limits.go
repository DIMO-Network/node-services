package webhook

import (
	"fmt"

	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/gofiber/fiber/v2"
)

// Limits are what one owner may have. Zero is no limit.
type Limits struct {
	Webhooks int
	// Subscriptions counts the vehicles of all of the owner's webhooks together.
	Subscriptions  int
	ConditionBytes int
}

// maxTagsPerWebhook is how many tags one webhook may be subscribed to. Each is
// a list of vehicles that every replica asks the org host for again and again,
// however many vehicles the owner may subscribe one by one.
const maxTagsPerWebhook = 20

// Texts of a webhook that are kept in memory or sent with each call.
const (
	maxURLBytes         = 2048
	maxNameBytes        = 256
	maxDescriptionBytes = 2048
)

func (l Limits) validateSizes(condition, targetURL, metricName, displayName, description string) error {
	for _, f := range []struct {
		name, value string
		max         int
	}{
		{"condition", condition, l.ConditionBytes},
		{"targetURL", targetURL, maxURLBytes},
		{"metricName", metricName, maxNameBytes},
		{"displayName", displayName, maxNameBytes},
		{"description", description, maxDescriptionBytes},
	} {
		if f.max > 0 && len(f.value) > f.max {
			return overLimit("%s has %d bytes, and may have %d", f.name, len(f.value), f.max)
		}
	}
	return nil
}

func tooManyWebhooks(e *triggersrepo.OverLimitError) error {
	return overLimit("You have %d webhooks, and may have %d here. Delete some that you no longer need.", e.Have, e.Max)
}

func tooManySubscriptions(e *triggersrepo.OverLimitError) error {
	return overLimit("Your webhooks have %d vehicles subscribed, all together, and may have %d here.", e.Have, e.Max)
}

func overLimit(format string, args ...any) error {
	return richerrors.Error{ExternalMsg: fmt.Sprintf(format, args...), Code: fiber.StatusBadRequest}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
