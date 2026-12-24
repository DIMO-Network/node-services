package triggersrepo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/rs/zerolog"
)

// The two below write what became of a delivery. It may have been under way
// for a while, so what its owner did to the webhook meanwhile goes before it:
// one that was deleted, or sends to another URL now, isn't touched.

// ResetTriggerFailureCount zeroes the circuit-breaker counter and re-enables
// the trigger if it was previously knocked into StatusFailed. One that its
// owner disabled stays so.
func (r *Repository) ResetTriggerFailureCount(ctx context.Context, trigger *models.Trigger) error {
	err := r.updateTrigger(ctx, trigger.ID, trigger.OwnerDid, func(row *models.Trigger) bool {
		if row.TargetURI != trigger.TargetURI || (row.FailureCount < 1 && row.Status != StatusFailed) {
			return false
		}
		row.FailureCount = 0
		if row.Status == StatusFailed {
			row.Status = StatusEnabled
		}
		return true
	})
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("failed to reset failure count: %w", err)
	}
	return nil
}

// IncrementTriggerFailureCount bumps the per-trigger failure counter and
// flips the trigger to StatusFailed when it hits maxFailureCount. Only an
// enabled one: the status of any other is its owner's word, or failed already.
// The circuit-breaker check on the listener / dispatcher side reads Status +
// FailureCount; once failed, the trigger is dropped from the cache on the
// next refresh.
func (r *Repository) IncrementTriggerFailureCount(ctx context.Context, trigger *models.Trigger, failureReason error, maxFailureCount int) error {
	failed := false
	err := r.updateTrigger(ctx, trigger.ID, trigger.OwnerDid, func(row *models.Trigger) bool {
		if row.TargetURI != trigger.TargetURI || row.Status != StatusEnabled {
			return false
		}
		row.FailureCount++
		if row.FailureCount >= maxFailureCount {
			row.Status, failed = StatusFailed, true
		}
		return true
	})
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("failed to update failure count: %w", err)
	}
	if err == nil && failed {
		zerolog.Ctx(ctx).Warn().
			Str("triggerId", trigger.ID).
			Int("maxFailures", maxFailureCount).
			Msg("webhook disabled due to excessive failures")
	}
	return nil
}

// InternalFailCondition sets an enabled trigger to StatusFailed because its
// condition can't be used, unless its owner has changed the condition since. The
// condition was checked when it was made, so it is one from before a check.
func (r *Repository) InternalFailCondition(ctx context.Context, trigger *models.Trigger) error {
	err := r.updateTrigger(ctx, trigger.ID, trigger.OwnerDid, func(row *models.Trigger) bool {
		if row.Condition != trigger.Condition || row.Status != StatusEnabled {
			return false
		}
		row.Status = StatusFailed
		return true
	})
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("failed to fail the trigger: %w", err)
	}
	return nil
}
