package webhookcache

import (
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/tagindex"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const (
	nightShift = "at://did:web:org.example/network.dimo.org.tag/night-shift"
	nightGrant = "at://did:web:org.example/network.dimo.delegation/3night"
)

// tagMembers is a TagIndex with fixed members, which counts the refreshes
// asked of it.
type tagMembers struct {
	byVehicle map[string][]tagindex.Match
	refreshes int
}

func (m *tagMembers) Lookup(vehicleDID string) []tagindex.Match { return m.byVehicle[vehicleDID] }
func (m *tagMembers) ScheduleRefresh()                          { m.refreshes++ }

func viaTag(triggerID string) tagindex.Match {
	return tagindex.Match{TriggerID: triggerID, Tag: nightShift, Delegation: nightGrant}
}

// ids are the webhooks' trigger IDs, with the tag of those that come through one.
func ids(webhooks []*Webhook) []string {
	out := make([]string, len(webhooks))
	for i, w := range webhooks {
		out[i] = w.Trigger.ID
		if w.Tag != "" {
			out[i] += " via " + w.Tag
		}
	}
	return out
}

func TestGetWebhooks_ThroughATag(t *testing.T) {
	t.Parallel()
	const speed, braking = "vss.speed", "behavior.harshBraking"
	repo := NewMockRepository(gomock.NewController(t))
	// "direct" has the car itself, "tagged" only the tag, "both" has both.
	repo.EXPECT().InternalGetAllVehicleSubscriptions(gomock.Any()).Return([]*models.VehicleSubscription{
		{AssetDid: "did:dimo:car", TriggerID: "direct"},
		{AssetDid: "did:dimo:car", TriggerID: "both"},
	}, nil)
	repo.EXPECT().InternalGetSubscribedTriggers(gomock.Any()).Return([]*models.Trigger{
		{ID: "direct", Service: triggersrepo.ServiceSignal, MetricName: speed, Condition: "true", Status: triggersrepo.StatusEnabled},
		{ID: "both", Service: triggersrepo.ServiceSignal, MetricName: speed, Condition: "true", Status: triggersrepo.StatusEnabled},
		{ID: "tagged", Service: triggersrepo.ServiceSignal, MetricName: speed, Condition: "true", Status: triggersrepo.StatusEnabled},
		{ID: "tagged-event", Service: triggersrepo.ServiceEvent, MetricName: braking, Condition: "true", Status: triggersrepo.StatusEnabled},
		{ID: "tagged-off", Service: triggersrepo.ServiceSignal, MetricName: speed, Condition: "true", Status: triggersrepo.StatusDisabled},
	}, nil)
	members := &tagMembers{byVehicle: map[string][]tagindex.Match{
		"did:dimo:car":    {viaTag("both"), viaTag("tagged"), viaTag("tagged-event"), viaTag("tagged-off"), viaTag("deleted-meanwhile")},
		"did:dimo:joined": {viaTag("tagged"), viaTag("tagged-event")},
	}}
	cache := NewWebhookCache(repo, &config.Settings{})
	cache.SetTagIndex(members)
	require.NoError(t, cache.PopulateCache(t.Context()))
	assert.Equal(t, 1, members.refreshes, "a rebuild has the tag subscriptions read again")

	// The car's own subscription wins over the tag's: "both" comes once, and
	// without the tag. A webhook that is switched off, or for another metric,
	// does not come at all.
	got := cache.GetWebhooks("did:dimo:car", triggersrepo.ServiceSignal, speed)
	assert.ElementsMatch(t, []string{"direct", "both", "tagged via " + nightShift}, ids(got))
	for _, w := range got {
		if w.Trigger.ID == "tagged" {
			assert.Equal(t, nightGrant, w.Delegation)
			assert.NotNil(t, w.Program)
		} else {
			assert.Empty(t, w.Delegation)
		}
	}
	assert.Equal(t, []string{"tagged-event via " + nightShift}, ids(cache.GetWebhooks("did:dimo:car", triggersrepo.ServiceEvent, braking)))

	// A vehicle that only joined the tag has no subscription of its own.
	assert.Equal(t, []string{"tagged via " + nightShift}, ids(cache.GetWebhooks("did:dimo:joined", triggersrepo.ServiceSignal, speed)))
	assert.Empty(t, cache.GetWebhooks("did:dimo:joined", triggersrepo.ServiceSignal, "vss.powertrainFuelSystemRelativeLevel"))

	// A vehicle in no tag gets nothing, and one that left gets nothing more.
	assert.Empty(t, cache.GetWebhooks("did:dimo:stranger", triggersrepo.ServiceSignal, speed))
	delete(members.byVehicle, "did:dimo:joined")
	assert.Empty(t, cache.GetWebhooks("did:dimo:joined", triggersrepo.ServiceSignal, speed))

	// The shared slice of the car's own subscriptions is not written to.
	members.byVehicle["did:dimo:car"] = nil
	assert.ElementsMatch(t, []string{"direct", "both"}, ids(cache.GetWebhooks("did:dimo:car", triggersrepo.ServiceSignal, speed)))
}

// Webhooks that have only tags are found though no vehicle is subscribed to
// anything.
func TestGetWebhooks_ThroughATagWithNoVehicleSubscribedAnywhere(t *testing.T) {
	t.Parallel()
	repo := NewMockRepository(gomock.NewController(t))
	repo.EXPECT().InternalGetAllVehicleSubscriptions(gomock.Any()).Return(nil, nil)
	repo.EXPECT().InternalGetSubscribedTriggers(gomock.Any()).Return([]*models.Trigger{
		{ID: "tagged", Service: triggersrepo.ServiceSignal, MetricName: "vss.speed", Condition: "true", Status: triggersrepo.StatusEnabled},
	}, nil)
	cache := NewWebhookCache(repo, &config.Settings{})
	cache.SetTagIndex(&tagMembers{byVehicle: map[string][]tagindex.Match{"did:dimo:car": {viaTag("tagged")}}})
	require.NoError(t, cache.PopulateCache(t.Context()))
	assert.Equal(t, []string{"tagged via " + nightShift}, ids(cache.GetWebhooks("did:dimo:car", triggersrepo.ServiceSignal, "vss.speed")))
}
