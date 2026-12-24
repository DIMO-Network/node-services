package metriclistener

import (
	"context"
	"errors"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/stretchr/testify/require"
)

// What a call that had to wait is sent with, or that it isn't sent.
func TestRecheck(t *testing.T) {
	t.Parallel()
	was := &models.Trigger{ID: "t", OwnerDid: "o", Status: triggersrepo.StatusEnabled, TargetURI: "https://old"}
	now := &models.Trigger{ID: "t", OwnerDid: "o", Status: triggersrepo.StatusEnabled, TargetURI: "https://new"}
	cache := &staticCache{webhooks: []*webhookcache.Webhook{{Trigger: now}}}
	m := &MetricListener{webhookCache: cache}
	says := func(ok bool, err error) func(context.Context) (bool, error) {
		return func(context.Context) (bool, error) { return ok, err }
	}

	got, err := m.recheck(t.Context(), was, "did:dimo:car", says(true, nil))
	require.NoError(t, err)
	require.Same(t, now, got, "it goes to the webhook's URL of now")
	got, err = m.recheck(t.Context(), was, "did:dimo:car", says(false, nil))
	require.NoError(t, err)
	require.Nil(t, got, "the grant is gone")
	got, err = m.recheck(t.Context(), was, "did:dimo:car", says(false, errors.New("away")))
	require.Error(t, err)
	require.Nil(t, got)

	cache.webhooks = nil
	got, err = m.recheck(t.Context(), was, "did:dimo:car", says(true, nil))
	require.NoError(t, err)
	require.Nil(t, got, "switched off, deleted or unsubscribed")
}
