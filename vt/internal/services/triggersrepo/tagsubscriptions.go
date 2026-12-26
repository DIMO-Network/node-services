package triggersrepo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/DIMO-Network/node-services/vt/internal/db/migrations"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/aarondl/sqlboiler/v4/boil"
	"github.com/aarondl/sqlboiler/v4/queries/qm"
)

// SubscribeTag subscribes a webhook of the owner's to a tag, under the
// delegation the owner holds over it. Asked again for a tag the webhook has,
// it keeps the one row and writes the delegation given now, so that an owner
// with a new grant over the same tag does not have to unsubscribe first.
// created is false then.
//
// It returns an OverLimitError when the webhook has max tags. A max of 0 is no
// limit.
func (r *Repository) SubscribeTag(ctx context.Context, owner, triggerID, tag, delegation string, max int) (created bool, err error) {
	if triggerID == "" || tag == "" || delegation == "" {
		return false, richerrors.Error{
			ExternalMsg: "Webhook id, tag and grant are required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	err = r.underOwnerLock(ctx, owner, func(tx *sql.Tx) error {
		// Locked, so that the webhook isn't deleted before the tag is written.
		exists, err := models.Triggers(
			models.TriggerWhere.ID.EQ(triggerID),
			models.TriggerWhere.OwnerDid.EQ(owner),
			models.TriggerWhere.Status.NEQ(StatusDeleted),
			qm.For("SHARE"),
		).All(ctx, tx)
		if err != nil {
			return err
		}
		if len(exists) == 0 {
			return richerrors.Error{
				ExternalMsg: "Webhook not found",
				Err:         sql.ErrNoRows,
				Code:        http.StatusNotFound,
			}
		}
		has, err := models.TagSubscriptions(models.TagSubscriptionWhere.TriggerID.EQ(triggerID)).All(ctx, tx)
		if err != nil {
			return err
		}
		for _, sub := range has {
			if sub.Tag != tag {
				continue
			}
			if sub.Delegation == delegation {
				return nil
			}
			sub.Delegation = delegation
			_, err := sub.Update(ctx, tx, boil.Whitelist(models.TagSubscriptionColumns.Delegation))
			return err
		}
		if max > 0 && len(has) >= max {
			return &OverLimitError{Have: len(has), Max: max}
		}
		created = true
		sub := models.TagSubscription{TriggerID: triggerID, Tag: tag, Delegation: delegation}
		return sub.Insert(ctx, tx, boil.Infer())
	})
	if err == nil {
		return created, nil
	}
	var (
		rich richerrors.Error
		over *OverLimitError
	)
	if errors.As(err, &rich) || errors.As(err, &over) {
		return false, err
	}
	return false, richerrors.Error{
		ExternalMsg: "Failed to create tag subscription",
		Err:         err,
		Code:        http.StatusInternalServerError,
	}
}

// GetTagSubscriptionsByTriggerID retrieves the tags a trigger is subscribed to.
func (r *Repository) GetTagSubscriptionsByTriggerID(ctx context.Context, triggerID string) ([]*models.TagSubscription, error) {
	subscriptions, err := models.TagSubscriptions(
		models.TagSubscriptionWhere.TriggerID.EQ(triggerID),
		qm.OrderBy(models.TagSubscriptionColumns.Tag),
	).All(ctx, r.db)
	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Failed to get tag subscriptions",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return subscriptions, nil
}

// DeleteTagSubscription deletes a trigger's subscription to one tag.
func (r *Repository) DeleteTagSubscription(ctx context.Context, triggerID string, tag string) (int64, error) {
	if triggerID == "" || tag == "" {
		return 0, richerrors.Error{
			ExternalMsg: "Trigger id and tag are required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	deleteCount, err := models.TagSubscriptions(
		models.TagSubscriptionWhere.TriggerID.EQ(triggerID),
		models.TagSubscriptionWhere.Tag.EQ(tag),
	).DeleteAll(ctx, r.db)
	if err != nil {
		return 0, richerrors.Error{
			ExternalMsg: "Failed to delete tag subscription",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return deleteCount, nil
}

// DeleteAllTagSubscriptionsForTrigger deletes all tag subscriptions for a trigger.
func (r *Repository) DeleteAllTagSubscriptionsForTrigger(ctx context.Context, triggerID string) (int64, error) {
	if triggerID == "" {
		return 0, richerrors.Error{
			ExternalMsg: "Trigger id is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	deleteCount, err := models.TagSubscriptions(
		models.TagSubscriptionWhere.TriggerID.EQ(triggerID),
	).DeleteAll(ctx, r.db)
	if err != nil {
		return 0, richerrors.Error{
			ExternalMsg: "Failed to delete tag subscriptions",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return deleteCount, nil
}

// InternalGetAllTagSubscriptions returns every tag subscription of an enabled
// webhook that a DID owns, with its trigger loaded (R.Trigger). Used by the
// refresh of the tags' members: only an enabled webhook is worth asking the
// org host about. Never call from a request handler: it has no owner scoping.
func (r *Repository) InternalGetAllTagSubscriptions(ctx context.Context) ([]*models.TagSubscription, error) {
	subs, err := models.TagSubscriptions(
		qm.InnerJoin(fmt.Sprintf("%s.%s on %s = %s",
			migrations.SchemaName,
			models.TableNames.Triggers,
			models.TriggerTableColumns.ID,
			models.TagSubscriptionTableColumns.TriggerID,
		)),
		qm.Where(fmt.Sprintf("%s = ?", models.TriggerTableColumns.Status), StatusEnabled),
		qm.Where(fmt.Sprintf("%s LIKE 'did:%%'", models.TriggerTableColumns.OwnerDid)),
		qm.OrderBy(models.TagSubscriptionTableColumns.Tag+", "+models.TagSubscriptionTableColumns.Delegation+", "+models.TagSubscriptionTableColumns.TriggerID),
		qm.Load(models.TagSubscriptionRels.Trigger),
	).All(ctx, r.db)
	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Failed to get all tag subscriptions",
			Err:         fmt.Errorf("failed to get all tag subscriptions: %w", err),
			Code:        http.StatusInternalServerError,
		}
	}
	return subs, nil
}
