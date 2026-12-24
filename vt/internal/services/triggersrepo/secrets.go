package triggersrepo

import (
	"context"
	"net/http"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/aarondl/null/v8"
)

// RotateSigningSecret generates a fresh per-trigger HMAC signing secret,
// writes it under the developer's ownership check, and returns the new
// value. Returns the secret only via the function result - it must be
// surfaced to the API caller exactly once. Subsequent reads via GetTrigger*
// expose only the stored value, which is the same secret until the next
// rotation.
func (r *Repository) RotateSigningSecret(ctx context.Context, triggerID string, owner string) (string, error) {
	secret, err := randomHex(32)
	if err != nil {
		return "", richerrors.Error{
			ExternalMsg: "Failed to generate signing secret",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	stored, err := r.encryptSecret(secret)
	if err != nil {
		return "", richerrors.Error{
			ExternalMsg: "Failed to encrypt signing secret",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	if err := r.UpdateTrigger(ctx, triggerID, owner, func(row *models.Trigger) { row.SigningSecret = null.StringFrom(stored) }); err != nil {
		return "", err
	}
	return secret, nil
}
