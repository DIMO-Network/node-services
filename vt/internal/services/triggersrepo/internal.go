package triggersrepo

import (
	"context"
	"fmt"
	"net/http"

	"github.com/DIMO-Network/node-services/vt/internal/db/migrations"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/aarondl/sqlboiler/v4/queries/qm"
)

// InternalGetAllVehicleSubscriptions returns every active subscription joined
// against its trigger. Used by the cache rebuild; never call from a request
// handler - it has no owner scoping and the result set is the full configured
// fleet.
//
// Only webhooks a DID owns are returned. One made before owners were DIDs
// keeps its row under a 'legacy:' owner (migration 00007): nobody can sign in
// as that owner and the org host has no grant to it, so it is not evaluated.
func (r *Repository) InternalGetAllVehicleSubscriptions(ctx context.Context) ([]*models.VehicleSubscription, error) {
	subs, err := models.VehicleSubscriptions(
		qm.InnerJoin(fmt.Sprintf("%s.%s on %s = %s",
			migrations.SchemaName,
			models.TableNames.Triggers,
			models.TriggerTableColumns.ID,
			models.VehicleSubscriptionTableColumns.TriggerID,
		)),
		qm.Where(fmt.Sprintf("%s != ?", models.TriggerTableColumns.Status), StatusDeleted),
		qm.Where(fmt.Sprintf("%s LIKE 'did:%%'", models.TriggerTableColumns.OwnerDid)),
	).All(ctx, r.db)
	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Failed to get all vehicle subscriptions",
			Err:         fmt.Errorf("failed to get all vehicle subscriptions: %w", err),
			Code:        http.StatusInternalServerError,
		}
	}
	return subs, nil
}

// InternalGetSubscribedTriggers returns the trigger of every subscription that
// InternalGetAllVehicleSubscriptions returns, and of every tag subscription,
// each once. The cache reads them
// again at every rebuild, so that it goes by what they say now. Never call from
// a request handler: it has no owner scoping.
func (r *Repository) InternalGetSubscribedTriggers(ctx context.Context) ([]*models.Trigger, error) {
	triggers, err := models.Triggers(
		models.TriggerWhere.Status.NEQ(StatusDeleted),
		qm.Where(fmt.Sprintf("%s LIKE 'did:%%'", models.TriggerTableColumns.OwnerDid)),
		qm.Where(fmt.Sprintf("(EXISTS (SELECT 1 FROM %s.%s WHERE %s = %s) OR EXISTS (SELECT 1 FROM %s.%s WHERE %s = %s))",
			migrations.SchemaName,
			models.TableNames.VehicleSubscriptions,
			models.VehicleSubscriptionTableColumns.TriggerID,
			models.TriggerTableColumns.ID,
			migrations.SchemaName,
			models.TableNames.TagSubscriptions,
			models.TagSubscriptionTableColumns.TriggerID,
			models.TriggerTableColumns.ID,
		)),
	).All(ctx, r.db)
	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Failed to get the subscribed triggers",
			Err:         fmt.Errorf("failed to get the subscribed triggers: %w", err),
			Code:        http.StatusInternalServerError,
		}
	}
	return triggers, nil
}
