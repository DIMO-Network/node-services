package triggersrepo

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/tests"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	nightShift = "at://did:web:org.example/network.dimo.org.tag/night-shift"
	dayShift   = "at://did:web:org.example/network.dimo.org.tag/day-shift"
	nightGrant = "at://did:web:org.example/network.dimo.delegation/3night"
	newGrant   = "at://did:web:org.example/network.dimo.delegation/3again"
)

func tagTestRepo(t *testing.T) (*Repository, func(owner, status string) *models.Trigger) {
	t.Helper()
	tc := tests.SetupTestContainer(t)
	repo := NewRepository(tc.DB)
	return repo, func(owner, status string) *models.Trigger {
		t.Helper()
		trigger, err := repo.CreateTrigger(context.Background(), CreateTriggerRequest{
			Service: ServiceSignal, MetricName: "vss.speed", Condition: "valueNumber > 20", TargetURI: "https://example.com/webhook",
			Status: status, OwnerDID: owner,
		})
		require.NoError(t, err)
		return trigger
	}
}

func tagsOf(t *testing.T, repo *Repository, triggerID string) map[string]string {
	t.Helper()
	subs, err := repo.GetTagSubscriptionsByTriggerID(context.Background(), triggerID)
	require.NoError(t, err)
	out := map[string]string{}
	for _, s := range subs {
		out[s.Tag] = s.Delegation
		assert.False(t, s.CreatedAt.IsZero())
	}
	return out
}

func TestSubscribeTag(t *testing.T) {
	t.Parallel()
	repo, hook := tagTestRepo(t)
	ctx := context.Background()
	owner := tests.RandomDID(t)
	trigger := hook(owner, StatusEnabled)

	created, err := repo.SubscribeTag(ctx, owner, trigger.ID, nightShift, nightGrant, 2)
	require.NoError(t, err)
	assert.True(t, created)
	assert.Equal(t, map[string]string{nightShift: nightGrant}, tagsOf(t, repo, trigger.ID))

	// Again: the one row stays as it is.
	created, err = repo.SubscribeTag(ctx, owner, trigger.ID, nightShift, nightGrant, 2)
	require.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, map[string]string{nightShift: nightGrant}, tagsOf(t, repo, trigger.ID))

	// With the grant the org gave in its place: the row takes it.
	created, err = repo.SubscribeTag(ctx, owner, trigger.ID, nightShift, newGrant, 2)
	require.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, map[string]string{nightShift: newGrant}, tagsOf(t, repo, trigger.ID))

	created, err = repo.SubscribeTag(ctx, owner, trigger.ID, dayShift, nightGrant, 2)
	require.NoError(t, err)
	assert.True(t, created)

	// The webhook has as many tags as it may. One it has is still accepted.
	_, err = repo.SubscribeTag(ctx, owner, trigger.ID, "at://did:web:org.example/network.dimo.org.tag/third", nightGrant, 2)
	var over *OverLimitError
	require.ErrorAs(t, err, &over)
	assert.Equal(t, OverLimitError{Have: 2, Max: 2}, *over)
	_, err = repo.SubscribeTag(ctx, owner, trigger.ID, dayShift, nightGrant, 2)
	require.NoError(t, err)
	assert.Len(t, tagsOf(t, repo, trigger.ID), 2)

	notFound := func(err error) {
		t.Helper()
		var rich richerrors.Error
		require.ErrorAs(t, err, &rich)
		assert.Equal(t, http.StatusNotFound, rich.Code)
	}
	// Somebody else's webhook, one that is not there, and a deleted one.
	_, err = repo.SubscribeTag(ctx, tests.RandomDID(t), trigger.ID, dayShift, nightGrant, 0)
	notFound(err)
	_, err = repo.SubscribeTag(ctx, owner, uuid.NewString(), dayShift, nightGrant, 0)
	notFound(err)
	gone := hook(owner, StatusEnabled)
	require.NoError(t, repo.DeleteTrigger(ctx, gone.ID, owner))
	_, err = repo.SubscribeTag(ctx, owner, gone.ID, dayShift, nightGrant, 0)
	notFound(err)

	for name, args := range map[string][3]string{
		"no webhook": {"", nightShift, nightGrant},
		"no tag":     {trigger.ID, "", nightGrant},
		"no grant":   {trigger.ID, nightShift, ""},
	} {
		_, err := repo.SubscribeTag(ctx, owner, args[0], args[1], args[2], 0)
		require.ErrorIs(t, err, ValidationError, name)
	}
}

func TestDeleteTagSubscriptions(t *testing.T) {
	t.Parallel()
	repo, hook := tagTestRepo(t)
	ctx := context.Background()
	owner := tests.RandomDID(t)
	trigger, other := hook(owner, StatusEnabled), hook(owner, StatusEnabled)
	for _, id := range []string{trigger.ID, other.ID} {
		for _, tag := range []string{nightShift, dayShift} {
			_, err := repo.SubscribeTag(ctx, owner, id, tag, nightGrant, 0)
			require.NoError(t, err)
		}
	}
	_, err := repo.CreateVehicleSubscription(ctx, "did:dimo:car", trigger.ID)
	require.NoError(t, err)

	n, err := repo.DeleteTagSubscription(ctx, trigger.ID, nightShift)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.Equal(t, map[string]string{dayShift: nightGrant}, tagsOf(t, repo, trigger.ID))
	n, err = repo.DeleteTagSubscription(ctx, trigger.ID, nightShift)
	require.NoError(t, err)
	assert.Zero(t, n, "one that is not there is none deleted")

	n, err = repo.DeleteAllTagSubscriptionsForTrigger(ctx, other.ID)
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	assert.Empty(t, tagsOf(t, repo, other.ID))
	assert.Len(t, tagsOf(t, repo, trigger.ID), 1, "the other webhook's stay")

	// The vehicles subscribed one by one are not the tags'.
	vehicles, err := repo.GetVehicleSubscriptionsByTriggerID(ctx, trigger.ID)
	require.NoError(t, err)
	assert.Len(t, vehicles, 1)

	// Deleting the webhook keeps its row, and so has to remove its tags itself.
	require.NoError(t, repo.DeleteTrigger(ctx, trigger.ID, owner))
	assert.Empty(t, tagsOf(t, repo, trigger.ID))
}

func TestInternalGetAllTagSubscriptions(t *testing.T) {
	t.Parallel()
	repo, hook := tagTestRepo(t)
	ctx := context.Background()
	owner := tests.RandomDID(t)
	enabled, disabled, deleted := hook(owner, StatusEnabled), hook(owner, StatusDisabled), hook(owner, StatusEnabled)
	for _, trigger := range []*models.Trigger{enabled, disabled, deleted} {
		_, err := repo.SubscribeTag(ctx, owner, trigger.ID, nightShift, nightGrant, 0)
		require.NoError(t, err)
	}
	// A webhook from before owners were DIDs: nobody can sign in as its owner.
	legacy := uuid.NewString()
	_, err := repo.db.ExecContext(ctx, `INSERT INTO vt.triggers (id, service, metric_name, condition, target_uri, status, owner_did)
		VALUES ($1, 'signals', 'vss.speed', 'true', 'https://a.example', 'enabled', $2)`, legacy, "legacy:0x"+legacy[:8])
	require.NoError(t, err)
	_, err = repo.db.ExecContext(ctx, `INSERT INTO vt.tag_subscriptions (trigger_id, tag, delegation) VALUES ($1, $2, $3)`, legacy, nightShift, nightGrant)
	require.NoError(t, err)
	// Deleted behind the repository's back, so that its tag is still there.
	_, err = repo.db.ExecContext(ctx, `UPDATE vt.triggers SET status = 'deleted' WHERE id = $1`, deleted.ID)
	require.NoError(t, err)

	mine := func() []*models.TagSubscription {
		t.Helper()
		all, err := repo.InternalGetAllTagSubscriptions(ctx)
		require.NoError(t, err)
		return slices.DeleteFunc(all, func(s *models.TagSubscription) bool {
			return !slices.Contains([]string{enabled.ID, disabled.ID, deleted.ID, legacy}, s.TriggerID)
		})
	}
	subs := mine()
	require.Len(t, subs, 1, "only the enabled webhook of a DID is worth asking the org host about")
	assert.Equal(t, enabled.ID, subs[0].TriggerID)
	assert.Equal(t, nightShift, subs[0].Tag)
	assert.Equal(t, nightGrant, subs[0].Delegation)
	require.NotNil(t, subs[0].R.Trigger, "with the webhook, for its owner and what it needs")
	assert.Equal(t, owner, subs[0].R.Trigger.OwnerDid)
	assert.Equal(t, "vss.speed", subs[0].R.Trigger.MetricName)

	// The cache gets the webhook of a tag subscription though it has no vehicle.
	triggers, err := repo.InternalGetSubscribedTriggers(ctx)
	require.NoError(t, err)
	var got []string
	for _, trigger := range triggers {
		if slices.Contains([]string{enabled.ID, disabled.ID, deleted.ID, legacy}, trigger.ID) {
			got = append(got, trigger.ID)
		}
	}
	assert.ElementsMatch(t, []string{enabled.ID, disabled.ID}, got)
}

// Requests that start together end with the webhook at its limit of tags.
func TestSubscribeTagLimitHoldsForRequestsAtOnce(t *testing.T) {
	t.Parallel()
	repo, hook := tagTestRepo(t)
	owner := tests.RandomDID(t)
	trigger := hook(owner, StatusEnabled)
	const max, at = 3, 10
	errs := make(chan error, at)
	start := make(chan struct{})
	for i := range at {
		go func() {
			<-start
			_, err := repo.SubscribeTag(context.Background(), owner, trigger.ID, fmt.Sprintf("at://did:web:org.example/network.dimo.org.tag/t%d", i), nightGrant, max)
			errs <- err
		}()
	}
	close(start)
	done := 0
	for range at {
		err := <-errs
		var over *OverLimitError
		if err == nil {
			done++
		} else if !errors.As(err, &over) {
			t.Errorf("unexpected error: %v", err)
		}
	}
	assert.Equal(t, max, done)
	assert.Len(t, tagsOf(t, repo, trigger.ID), max)
}
