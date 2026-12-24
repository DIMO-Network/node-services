package triggersrepo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/migrations"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/aarondl/sqlboiler/v4/boil"
	"github.com/aarondl/sqlboiler/v4/queries/qm"
	"github.com/lib/pq"
)

// ErrAlreadySubscribed is why a vehicle was not subscribed again.
var ErrAlreadySubscribed = errors.New("already subscribed")

const (
	// subscribeAtOnce is how many vehicles one transaction subscribes.
	subscribeAtOnce = 1000
	// After this many of them a long list lets the owner's other requests through.
	// They try for the lock at least every 150 ms, and between two transactions it is
	// free for less than one.
	transactionsInARow = 5
	pauseForOthers     = 200 * time.Millisecond
)

// SubscribeVehicles subscribes the vehicles to a webhook of the owner's, and
// returns why not for those that it didn't: ErrAlreadySubscribed, or an
// OverLimitError when the owner's webhooks have max vehicles, all together. A max
// of 0 is no limit.
//
// An error is for all vehicles that are not written yet.
func (r *Repository) SubscribeVehicles(ctx context.Context, owner, triggerID string, assetDIDs []string, max int) (map[string]error, error) {
	if triggerID == "" {
		return nil, richerrors.Error{
			ExternalMsg: "Webhook id is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	if slices.Contains(assetDIDs, "") {
		return nil, richerrors.Error{
			ExternalMsg: "Asset DID is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	failed := map[string]error{}
	written := 0
	for some := range slices.Chunk(assetDIDs, subscribeAtOnce) {
		if written++; written > transactionsInARow {
			written = 1
			select {
			case <-time.After(pauseForOthers):
			case <-ctx.Done():
				return failed, ctx.Err()
			}
		}
		var refused map[string]error
		err := r.underOwnerLock(ctx, owner, func(tx *sql.Tx) (err error) {
			refused, err = subscribe(ctx, tx, owner, triggerID, some, max)
			return err
		})
		if err != nil {
			var rich richerrors.Error
			if errors.As(err, &rich) {
				return failed, err
			}
			return failed, richerrors.Error{
				ExternalMsg: "Failed to create vehicle subscription",
				Err:         err,
				Code:        http.StatusInternalServerError,
			}
		}
		maps.Copy(failed, refused)
	}
	return failed, nil
}

func subscribe(ctx context.Context, tx *sql.Tx, owner, triggerID string, assetDIDs []string, max int) (map[string]error, error) {
	// Locked, so that the webhook isn't deleted before the vehicles are written.
	exists, err := models.Triggers(
		models.TriggerWhere.ID.EQ(triggerID),
		models.TriggerWhere.OwnerDid.EQ(owner),
		models.TriggerWhere.Status.NEQ(StatusDeleted),
		qm.For("SHARE"),
	).All(ctx, tx)
	if err != nil {
		return nil, err
	}
	if len(exists) == 0 {
		return nil, richerrors.Error{
			ExternalMsg: "Webhook not found",
			Err:         sql.ErrNoRows,
			Code:        http.StatusNotFound,
		}
	}
	has, err := models.VehicleSubscriptions(
		models.VehicleSubscriptionWhere.TriggerID.EQ(triggerID),
		models.VehicleSubscriptionWhere.AssetDid.IN(assetDIDs),
	).All(ctx, tx)
	if err != nil {
		return nil, err
	}
	failed := map[string]error{}
	for _, s := range has {
		failed[s.AssetDid] = ErrAlreadySubscribed
	}
	have := 0
	if max > 0 {
		if have, err = countSubscriptions(ctx, tx, owner); err != nil {
			return nil, err
		}
	}
	var add []string
	for _, car := range assetDIDs {
		switch {
		case failed[car] != nil || slices.Contains(add, car):
		case max > 0 && have+len(add) >= max:
			failed[car] = &OverLimitError{Have: have + len(add), Max: max}
		default:
			add = append(add, car)
		}
	}
	_, err = tx.ExecContext(ctx, fmt.Sprintf("INSERT INTO %s.%s (asset_did, trigger_id) SELECT unnest($1::text[]), $2::uuid",
		migrations.SchemaName, models.TableNames.VehicleSubscriptions), pq.Array(add), triggerID)
	return failed, err
}

// GetVehicleSubscriptionsByTriggerID retrieves all vehicle subscriptions for a trigger.
func (r *Repository) GetVehicleSubscriptionsByTriggerID(ctx context.Context, triggerID string) ([]*models.VehicleSubscription, error) {
	subscriptions, err := models.VehicleSubscriptions(
		models.VehicleSubscriptionWhere.TriggerID.EQ(triggerID),
	).All(ctx, r.db)

	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Failed to get vehicle subscriptions",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	return subscriptions, nil
}

// GetVehicleSubscriptionsByVehicleAndOwner retrieves all
// subscriptions for trigger IDs owned by owner.
func (r *Repository) GetVehicleSubscriptionsByVehicleAndOwner(ctx context.Context, assetDid string, owner string) ([]*models.VehicleSubscription, error) {
	if owner == "" {
		return nil, richerrors.Error{
			ExternalMsg: "Webhook owner is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	if assetDid == "" {
		return nil, richerrors.Error{
			ExternalMsg: "Asset DID is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	subscriptions, err := models.VehicleSubscriptions(
		models.VehicleSubscriptionWhere.AssetDid.EQ(assetDid),
		qm.InnerJoin(fmt.Sprintf("%s.%s on %s = %s",
			migrations.SchemaName,
			models.TableNames.Triggers,
			models.TriggerTableColumns.ID,
			models.VehicleSubscriptionTableColumns.TriggerID,
		)),
		qm.Where(fmt.Sprintf("%s = ?",
			models.TriggerTableColumns.OwnerDid,
		), owner),
		qm.Where(fmt.Sprintf("%s != ?", models.TriggerTableColumns.Status), StatusDeleted),
	).All(ctx, r.db)

	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Failed to get vehicle subscriptions",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	return subscriptions, nil
}

// CountVehicleSubscriptionsByOwner is how many vehicles owner's webhooks have, each
// webhook's counted.
func (r *Repository) CountVehicleSubscriptionsByOwner(ctx context.Context, owner string) (int, error) {
	return countSubscriptions(ctx, r.db, owner)
}

func countSubscriptions(ctx context.Context, db boil.ContextExecutor, owner string) (int, error) {
	n, err := models.VehicleSubscriptions(
		qm.InnerJoin(fmt.Sprintf("%s.%s on %s = %s",
			migrations.SchemaName,
			models.TableNames.Triggers,
			models.TriggerTableColumns.ID,
			models.VehicleSubscriptionTableColumns.TriggerID,
		)),
		qm.Where(fmt.Sprintf("%s = ?", models.TriggerTableColumns.OwnerDid), owner),
		qm.Where(fmt.Sprintf("%s != ?", models.TriggerTableColumns.Status), StatusDeleted),
	).Count(ctx, db)
	if err != nil {
		return 0, richerrors.Error{
			ExternalMsg: "Failed to get vehicle subscriptions",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return int(n), nil
}

// DeleteVehicleSubscription deletes a specific vehicle subscription.
func (r *Repository) DeleteVehicleSubscription(ctx context.Context, triggerID string, assetDid string) (int64, error) {
	if triggerID == "" {
		return 0, richerrors.Error{
			ExternalMsg: "Trigger id is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	if assetDid == "" {
		return 0, richerrors.Error{
			ExternalMsg: "Asset DID is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	deleteCount, err := models.VehicleSubscriptions(
		models.VehicleSubscriptionWhere.TriggerID.EQ(triggerID),
		models.VehicleSubscriptionWhere.AssetDid.EQ(assetDid),
	).DeleteAll(ctx, r.db)
	if err != nil {
		return 0, richerrors.Error{
			ExternalMsg: "Failed to delete vehicle subscription",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return deleteCount, nil
}

// DeleteAllVehicleSubscriptionsForTrigger deletes all vehicle subscriptions for a trigger.
func (r *Repository) DeleteAllVehicleSubscriptionsForTrigger(ctx context.Context, triggerID string) (int64, error) {
	if triggerID == "" {
		return 0, richerrors.Error{
			ExternalMsg: "Trigger id is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	deleteCount, err := models.VehicleSubscriptions(
		models.VehicleSubscriptionWhere.TriggerID.EQ(triggerID),
	).DeleteAll(ctx, r.db)
	if err != nil {
		return 0, richerrors.Error{
			ExternalMsg: "Failed to delete vehicle subscriptions",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return deleteCount, nil
}
