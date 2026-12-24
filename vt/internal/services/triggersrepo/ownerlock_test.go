package triggersrepo

import (
	"database/sql"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/tests"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/stretchr/testify/require"
)

// A request that its owner's others keep waiting too long is told to come again,
// whatever it is.
func TestAnOwnerThatIsBusy(t *testing.T) {
	t.Parallel()
	tc := tests.SetupTestContainer(t)
	repo := NewRepository(tc.DB)
	repo.lockWait = 100 * time.Millisecond
	ctx := t.Context()
	hook := createTestTriggerWithFailures(t, repo, ctx, 0, StatusEnabled)
	require.NoError(t, repo.underOwnerLock(ctx, hook.OwnerDid, func(*sql.Tx) error {
		_, create := repo.CreateTrigger(ctx, CreateTriggerRequest{Service: ServiceSignal, MetricName: "vss.speed", Condition: "true", TargetURI: "https://a.example",
			Status: StatusEnabled, OwnerDID: hook.OwnerDid, MaxPerOwner: 10})
		_, subscribe := repo.SubscribeVehicles(ctx, hook.OwnerDid, hook.ID, []string{"did:dimo:a"}, 0)
		update := repo.UpdateTrigger(ctx, hook.ID, hook.OwnerDid, func(*models.Trigger) {})
		for name, err := range map[string]error{"create": create, "subscribe": subscribe, "update": update} {
			var rich richerrors.Error
			require.ErrorAs(t, err, &rich, name)
			require.Equal(t, http.StatusTooManyRequests, rich.Code, name)
		}
		// What became of a delivery is written all the same.
		return repo.IncrementTriggerFailureCount(ctx, hook, time.Now(), errors.New("down"), 5)
	}))
}
