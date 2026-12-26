package triggersrepo

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/migrations"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/did"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/aarondl/null/v8"
	"github.com/aarondl/sqlboiler/v4/boil"
	"github.com/aarondl/sqlboiler/v4/queries/qm"
	"github.com/google/uuid"
)

// CreateTriggerRequest represents the data needed to create a new trigger.
type CreateTriggerRequest struct {
	DisplayName    string
	Service        string
	MetricName     string
	Condition      string
	TargetURI      string
	Status         string
	Description    string
	CooldownPeriod int
	// OwnerDID is the DID that signed in to make the webhook.
	OwnerDID string
	// MaxPerOwner is how many the owner may have with this one; 0 is no limit.
	MaxPerOwner int
}

func (req CreateTriggerRequest) Validate() error {
	if req.MetricName == "" {
		return fmt.Errorf("%w metricName is required", ValidationError)
	}
	if !did.Valid(req.OwnerDID) {
		return fmt.Errorf("%w ownerDID must be a DID", ValidationError)
	}
	if req.Service == "" {
		return fmt.Errorf("%w service is required", ValidationError)
	}
	if req.Condition == "" {
		return fmt.Errorf("%w condition is required", ValidationError)
	}
	if req.TargetURI == "" {
		return fmt.Errorf("%w target_uri is required", ValidationError)
	}
	if req.Status == "" {
		return fmt.Errorf("%w status is required", ValidationError)
	}
	if req.CooldownPeriod < 0 {
		return fmt.Errorf("%w cooldownPeriod cannot be negative", ValidationError)
	}
	return nil
}

// CreateTrigger creates a new trigger/webhook. The returned one has its signing
// secret as the owner uses it, not as it is stored.
func (r *Repository) CreateTrigger(ctx context.Context, req CreateTriggerRequest) (*models.Trigger, error) {
	if err := req.Validate(); err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Invalid request: " + err.Error(),
			Err:         err,
			Code:        http.StatusBadRequest,
		}
	}
	id := uuid.New().String()
	displayName := req.DisplayName
	if displayName == "" {
		displayName = id
	}
	currTime := time.Now().UTC()

	// Per-trigger HMAC signing secret. 32 bytes (256 bits) is enough margin
	// for collision-resistant HMAC-SHA256. The plaintext value is returned
	// in the registration response exactly once; the column stores the
	// cipher-encrypted form so a DB compromise doesn't leak signing keys.
	plaintextSecret, err := randomHex(32)
	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Failed to generate signing secret",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	storedSecret, err := r.encryptSecret(plaintextSecret)
	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Failed to encrypt signing secret",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	trigger := &models.Trigger{
		ID:             id,
		DisplayName:    displayName,
		Service:        req.Service,
		MetricName:     req.MetricName,
		Condition:      req.Condition,
		Description:    null.StringFrom(req.Description),
		TargetURI:      req.TargetURI,
		CooldownPeriod: req.CooldownPeriod,
		OwnerDid:       req.OwnerDID,
		Status:         req.Status,
		SigningSecret:  null.StringFrom(storedSecret),
		CreatedAt:      currTime,
		UpdatedAt:      currTime,
	}

	insert := func(db boil.ContextExecutor) error { return trigger.Insert(ctx, db, boil.Infer()) }
	if req.MaxPerOwner > 0 || r.maxConditionBytes > 0 {
		err = r.underOwnerLock(ctx, req.OwnerDID, func(tx *sql.Tx) error {
			n, err := countTriggers(ctx, tx, req.OwnerDID)
			if err != nil {
				return err
			}
			if req.MaxPerOwner > 0 && n >= req.MaxPerOwner {
				return &OverLimitError{Have: n, Max: req.MaxPerOwner}
			}
			if err := r.roomForCondition(ctx, tx, req.OwnerDID, "", req.Condition); err != nil {
				return err
			}
			return insert(tx)
		})
	} else {
		err = insert(r.db)
	}
	if _, ok := richerrors.AsRichError(err); ok {
		return nil, err // it says what its caller may know
	}
	var over *OverLimitError
	if errors.As(err, &over) {
		return nil, over
	}
	if err != nil {
		if isDuplicateDisplayNameError(err) {
			return nil, richerrors.Error{
				ExternalMsg: "Display name must be unique",
				Err:         err,
				Code:        http.StatusBadRequest,
			}
		}
		return nil, richerrors.Error{
			ExternalMsg: "Error during creation",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	// For the answer to the owner, who gets it only here.
	trigger.SigningSecret = null.StringFrom(plaintextSecret)
	return trigger, nil
}

// GetTriggersByOwner retrieves all triggers for a developer license.
func (r *Repository) GetTriggersByOwner(ctx context.Context, owner string) ([]*models.Trigger, error) {
	triggers, err := models.Triggers(
		models.TriggerWhere.OwnerDid.EQ(owner),
		models.TriggerWhere.Status.NEQ(StatusDeleted),
		qm.OrderBy("id"),
	).All(ctx, r.db)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, richerrors.Error{
				ExternalMsg: "No triggers found",
				Err:         err,
				Code:        http.StatusNotFound,
			}
		}
		return nil, richerrors.Error{
			ExternalMsg: "Error getting triggers",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	if triggers == nil {
		triggers = make([]*models.Trigger, 0)
	}

	return triggers, nil
}

// CountTriggersByOwner is how many webhooks owner has.
func (r *Repository) CountTriggersByOwner(ctx context.Context, owner string) (int, error) {
	return countTriggers(ctx, r.db, owner)
}

func countTriggers(ctx context.Context, db boil.ContextExecutor, owner string) (int, error) {
	n, err := models.Triggers(
		models.TriggerWhere.OwnerDid.EQ(owner),
		models.TriggerWhere.Status.NEQ(StatusDeleted),
	).Count(ctx, db)
	if err != nil {
		return 0, richerrors.Error{
			ExternalMsg: "Error getting triggers",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return int(n), nil
}

// GetTriggerByIDAndOwner retrieves a specific trigger by ID and developer license.
func (r *Repository) GetTriggerByIDAndOwner(ctx context.Context, triggerID string, owner string) (*models.Trigger, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Error starting transaction",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	defer RollbackTx(ctx, tx)
	trigger, err := r.getTriggerByIDAndOwner(tx, ctx, triggerID, owner, false)
	if err != nil {
		return nil, err
	}
	err = tx.Commit()
	if err != nil {
		return nil, richerrors.Error{
			ExternalMsg: "Error committing transaction",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return trigger, nil
}

func (r *Repository) getTriggerByIDAndOwner(tx *sql.Tx, ctx context.Context, triggerID string, owner string, forUpdate bool) (*models.Trigger, error) {
	if triggerID == "" {
		return nil, richerrors.Error{
			ExternalMsg: "Webhook id is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	if owner == "" {
		return nil, richerrors.Error{
			ExternalMsg: "Webhook owner is required",
			Err:         ValidationError,
			Code:        http.StatusBadRequest,
		}
	}
	mods := []qm.QueryMod{
		models.TriggerWhere.ID.EQ(triggerID),
		models.TriggerWhere.OwnerDid.EQ(owner),
		models.TriggerWhere.Status.NEQ(StatusDeleted),
	}
	if forUpdate {
		mods = append(mods, qm.For("UPDATE"))
	}
	trigger, err := models.Triggers(mods...).One(ctx, tx)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, richerrors.Error{
				ExternalMsg: "Webhook not found",
				Err:         err,
				Code:        http.StatusNotFound,
			}
		}
		return nil, richerrors.Error{
			ExternalMsg: "Error getting trigger",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	return trigger, nil
}

// UpdateTrigger changes a trigger of the owner's. change gets the row as it is
// now, locked, and sets only what is to be different: whatever another request
// or a delivery has written since the caller read the row stays.
func (r *Repository) UpdateTrigger(ctx context.Context, triggerID, owner string, change func(row *models.Trigger)) error {
	return r.underOwnerLock(ctx, owner, func(tx *sql.Tx) error {
		var tooMuch error
		err := r.updateTriggerIn(ctx, tx, triggerID, owner, func(row *models.Trigger) bool {
			before := row.Condition
			change(row)
			row.UpdatedAt = time.Now().UTC()
			if row.Condition != before {
				tooMuch = r.roomForCondition(ctx, tx, owner, before, row.Condition)
			}
			return tooMuch == nil
		})
		return cmp.Or(tooMuch, err)
	})
}

// roomForCondition refuses a condition with which the owner's would be over
// maxConditionBytes, all together. It takes the place of before.
func (r *Repository) roomForCondition(ctx context.Context, tx *sql.Tx, owner, before, condition string) error {
	if r.maxConditionBytes <= 0 || len(condition) <= len(before) {
		return nil
	}
	var have int
	if err := tx.QueryRowContext(ctx, fmt.Sprintf("SELECT coalesce(sum(octet_length(condition)), 0) FROM %s.%s WHERE owner_did = $1 AND status <> $2",
		migrations.SchemaName, models.TableNames.Triggers), owner, StatusDeleted).Scan(&have); err != nil {
		return ownerLockError(err)
	}
	if would := have - len(before) + len(condition); would > r.maxConditionBytes {
		return richerrors.Error{
			ExternalMsg: fmt.Sprintf("The conditions of your webhooks would have %d bytes, all together, and may have %d here. Delete webhooks that you no longer need, or make their conditions shorter.", would, r.maxConditionBytes),
			Err:         &OverLimitError{Have: would, Max: r.maxConditionBytes},
			Code:        http.StatusBadRequest,
		}
	}
	return nil
}

// updateTrigger writes the row if change says that it changed it. It leaves UpdatedAt,
// which is when the owner last did.
func (r *Repository) updateTrigger(ctx context.Context, triggerID, owner string, change func(row *models.Trigger) bool) error {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return richerrors.Error{
			ExternalMsg: "Error starting transaction",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	defer RollbackTx(ctx, tx)
	if err := r.updateTriggerIn(ctx, tx, triggerID, owner, change); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return richerrors.Error{
			ExternalMsg: "Failed to commit Update.",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return nil
}

func (r *Repository) updateTriggerIn(ctx context.Context, tx *sql.Tx, triggerID, owner string, change func(row *models.Trigger) bool) error {
	trigger, err := r.getTriggerByIDAndOwner(tx, ctx, triggerID, owner, true)
	if err != nil {
		return err
	}
	if !change(trigger) {
		return nil
	}
	// SkipTimestamps: Update sets UpdatedAt itself otherwise.
	if _, err := trigger.Update(boil.SkipTimestamps(ctx), tx, boil.Blacklist(models.TriggerColumns.ID,
		models.TriggerColumns.OwnerDid,
		models.TriggerColumns.Service,
		models.TriggerColumns.CreatedAt,
	)); err != nil {
		if isDuplicateDisplayNameError(err) {
			return richerrors.Error{
				ExternalMsg: "Display name must be unique",
				Err:         err,
				Code:        http.StatusBadRequest,
			}
		}

		return richerrors.Error{
			ExternalMsg: "Error updating trigger",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return nil
}

// DeleteTrigger soft-deletes a trigger and removes all of its vehicle and tag
// subscriptions in one transaction. The trigger row stays so audit / billing
// can still resolve historical fires.
func (r *Repository) DeleteTrigger(ctx context.Context, triggerID string, owner string) error {
	trigger, err := models.Triggers(
		models.TriggerWhere.ID.EQ(triggerID),
		models.TriggerWhere.OwnerDid.EQ(owner),
		models.TriggerWhere.Status.NEQ(StatusDeleted),
	).One(ctx, r.db)
	if err != nil {
		return richerrors.Error{
			ExternalMsg: "Error deleting trigger",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return richerrors.Error{
			ExternalMsg: "Error deleting trigger",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	defer RollbackTx(ctx, tx)

	trigger.Status = StatusDeleted
	trigger.UpdatedAt = time.Now().UTC()
	if _, err := trigger.Update(ctx, tx, boil.Whitelist(models.TriggerColumns.Status, models.TriggerColumns.UpdatedAt)); err != nil {
		return richerrors.Error{
			ExternalMsg: "Error deleting trigger",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	if _, err := models.VehicleSubscriptions(
		models.VehicleSubscriptionWhere.TriggerID.EQ(trigger.ID),
	).DeleteAll(ctx, tx); err != nil {
		return richerrors.Error{
			ExternalMsg: "Error deleting trigger",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	// The row stays, so nothing cascades to its tags.
	if _, err := models.TagSubscriptions(
		models.TagSubscriptionWhere.TriggerID.EQ(trigger.ID),
	).DeleteAll(ctx, tx); err != nil {
		return richerrors.Error{
			ExternalMsg: "Error deleting trigger",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}

	if err := tx.Commit(); err != nil {
		return richerrors.Error{
			ExternalMsg: "Error deleting trigger",
			Err:         err,
			Code:        http.StatusInternalServerError,
		}
	}
	return nil
}
