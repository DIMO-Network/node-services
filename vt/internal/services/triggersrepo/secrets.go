package triggersrepo

import (
	"context"
	"fmt"
	"net/http"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/aarondl/null/v8"
	"github.com/aarondl/sqlboiler/v4/queries/qm"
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

// CheckSigningSecrets fails when the wired cipher can't read a signing secret
// that a webhook has, because the key is another one or missing. The webhook's
// calls would go out unsigned, its receiver would refuse them, and vt would switch
// it off.
func (r *Repository) CheckSigningSecrets(ctx context.Context) error {
	triggers, err := models.Triggers(
		qm.Select(models.TriggerColumns.SigningSecret),
		models.TriggerWhere.SigningSecret.IsNotNull(),
		models.TriggerWhere.Status.NEQ(StatusDeleted),
	).All(ctx, r.db)
	if err != nil {
		return fmt.Errorf("failed to read signing secrets: %w", err)
	}
	var unreadable int
	var last error
	for _, t := range triggers {
		if _, err := r.DecryptSigningSecret(t.SigningSecret.String); err != nil {
			unreadable, last = unreadable+1, err
		}
	}
	if unreadable > 0 {
		return fmt.Errorf("%d of %d signing secrets of webhooks can't be read: %w", unreadable, len(triggers), last)
	}
	return nil
}
