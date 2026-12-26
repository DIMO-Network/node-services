package metriclistener

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/tagindex"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerevaluator"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	nightShift = "at://did:web:org.example/network.dimo.org.tag/night-shift"
	nightGrant = "at://did:web:org.example/network.dimo.delegation/3night"
)

// tagRepo is the database behind a real webhook cache: the webhooks, and the
// vehicles subscribed to them one by one. It counts everything else asked of
// it, which is nothing a reading may cause.
type tagRepo struct {
	triggers []*models.Trigger
	subs     []*models.VehicleSubscription
	writes   int
}

func (r *tagRepo) InternalGetAllVehicleSubscriptions(context.Context) ([]*models.VehicleSubscription, error) {
	return r.subs, nil
}

func (r *tagRepo) InternalGetSubscribedTriggers(context.Context) ([]*models.Trigger, error) {
	out := make([]*models.Trigger, len(r.triggers))
	for i, t := range r.triggers {
		row := *t
		out[i] = &row
	}
	return out, nil
}
func (r *tagRepo) DecryptSigningSecret(s string) (string, error) { return s, nil }
func (r *tagRepo) InternalFailCondition(context.Context, *models.Trigger) error {
	r.writes++
	return nil
}

// tagMembers is the tag index: which webhooks cover a vehicle through a tag.
type tagMembers map[string][]tagindex.Match

func (m tagMembers) Lookup(vehicleDID string) []tagindex.Match { return m[vehicleDID] }
func (tagMembers) ScheduleRefresh()                            {}

// grants answers as the org host would. anyGrant has the vehicles the owner
// holds some grant over, and under those each delegation covers, with the
// time it covers them until (zero is for good).
type grants struct {
	mu       sync.Mutex
	anyGrant map[string]bool
	under    map[string]map[string]time.Time
	asked    []string
}

func (g *grants) Check(_ context.Context, _, vehicle string, _ []string, _ time.Time) (access.Decision, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked = append(g.asked, "any:"+vehicle)
	if g.anyGrant[vehicle] {
		return access.Allowed, nil
	}
	return access.Denied, nil
}

func (g *grants) CheckUnder(_ context.Context, uri, _, vehicle string, _ []string, at time.Time) (access.Decision, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked = append(g.asked, "under:"+vehicle)
	until, covered := g.under[uri][vehicle]
	switch {
	case !covered:
		return access.Denied, nil
	case !until.IsZero() && !at.Before(until):
		return access.Outside, nil
	}
	return access.Allowed, nil
}

// tagListener is a listener over a real webhook cache and evaluator: the
// webhook "tagged" is subscribed to the night shift, "direct" to the car
// itself, and "both" to both.
func tagListener(t *testing.T, g *grants, members tagMembers) (*MetricListener, *recordingDispatcher, *tagRepo) {
	t.Helper()
	hook := func(id, service, metric string) *models.Trigger {
		return &models.Trigger{ID: id, OwnerDid: "did:dimo:owner", Service: service, MetricName: metric, Condition: "true",
			Status: triggersrepo.StatusEnabled, DisplayName: id}
	}
	repo := &tagRepo{
		triggers: []*models.Trigger{
			hook("tagged", triggersrepo.ServiceSignal, "vss.speed"),
			hook("direct", triggersrepo.ServiceSignal, "vss.speed"),
			hook("both", triggersrepo.ServiceSignal, "vss.speed"),
			hook("tagged-event", triggersrepo.ServiceEvent, "behavior.harshBraking"),
		},
		subs: []*models.VehicleSubscription{
			{AssetDid: "did:dimo:car", TriggerID: "direct"},
			{AssetDid: "did:dimo:car", TriggerID: "both"},
		},
	}
	cache := webhookcache.NewWebhookCache(repo, &config.Settings{})
	cache.SetTagIndex(members)
	require.NoError(t, cache.PopulateCache(t.Context()))
	disp := newRecordingDispatcher(16)
	m := NewMetricsListener(cache, triggerevaluator.NewTriggerEvaluator(g), disp, nil, &config.Settings{MaxWebhookFailureCount: 5})
	return m, disp, repo
}

func speedOf(vehicle string, at time.Time) []byte {
	return fmt.Appendf(nil, `{"id":"ce1","subject":%q,"source":"s","data":{"signals":[{"name":"speed","timestamp":%q,"valueNumber":88}]}}`, vehicle, at.Format(time.RFC3339))
}

func nightShiftOf(vehicles ...string) tagMembers {
	m := tagMembers{}
	for _, v := range vehicles {
		m[v] = []tagindex.Match{
			{TriggerID: "tagged", Tag: nightShift, Delegation: nightGrant},
			{TriggerID: "both", Tag: nightShift, Delegation: nightGrant},
			{TriggerID: "tagged-event", Tag: nightShift, Delegation: nightGrant},
		}
	}
	return m
}

var reading = time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)

// A vehicle that joined the tag fires the tag's webhooks with no subscription
// of its own, checked under the tag's grant alone, and the call says which tag.
func TestAVehicleInTheTagFiresTheTagsWebhook(t *testing.T) {
	t.Parallel()
	g := &grants{under: map[string]map[string]time.Time{nightGrant: {"did:dimo:joined": {}}}}
	members := nightShiftOf("did:dimo:joined")
	m, disp, _ := tagListener(t, g, members)

	require.NoError(t, m.HandleSignalPayload(t.Context(), speedOf("did:dimo:joined", reading)))
	jobs := disp.drain()
	require.Len(t, jobs, 2)
	fired := map[string]string{}
	for _, j := range jobs {
		fired[j.Trigger.ID] = j.Payload.Data.Tag
		assert.Equal(t, "did:dimo:joined", j.VehicleDID)
		body, err := json.Marshal(j.Payload)
		require.NoError(t, err)
		assert.Contains(t, string(body), `"tag":"`+nightShift+`"`)
	}
	assert.Equal(t, map[string]string{"tagged": nightShift, "both": nightShift}, fired)
	assert.ElementsMatch(t, []string{"under:did:dimo:joined", "under:did:dimo:joined"}, g.asked, "never the question that lets any grant count")

	// The call that waited is asked about again under the same grant, and
	// stopped once the vehicle has left the tag's members.
	g.asked = nil
	still, err := jobs[0].Recheck(t.Context())
	require.NoError(t, err)
	require.NotNil(t, still)
	assert.Equal(t, []string{"under:did:dimo:joined"}, g.asked)
	delete(members, "did:dimo:joined")
	still, err = jobs[0].Recheck(t.Context())
	require.NoError(t, err)
	assert.Nil(t, still)
}

func TestAnEventOfAVehicleInTheTagFiresToo(t *testing.T) {
	t.Parallel()
	g := &grants{under: map[string]map[string]time.Time{nightGrant: {"did:dimo:joined": {}}}}
	m, disp, _ := tagListener(t, g, nightShiftOf("did:dimo:joined"))

	require.NoError(t, m.HandleEventPayload(t.Context(), fmt.Appendf(nil,
		`{"id":"ce2","subject":"did:dimo:joined","source":"s","data":{"events":[{"name":"behavior.harshBraking","timestamp":%q}]}}`, reading.Format(time.RFC3339))))
	jobs := disp.drain()
	require.Len(t, jobs, 1)
	assert.Equal(t, "tagged-event", jobs[0].Trigger.ID)
	assert.Equal(t, nightShift, jobs[0].Payload.Data.Tag)
	assert.Equal(t, []string{"under:did:dimo:joined"}, g.asked)
}

// A vehicle outside the tag fires nothing of the tag's, also when the owner
// holds another grant over it: nothing is even asked.
func TestAVehicleOutsideTheTagDoesNotFire(t *testing.T) {
	t.Parallel()
	g := &grants{anyGrant: map[string]bool{"did:dimo:stranger": true}, under: map[string]map[string]time.Time{nightGrant: {"did:dimo:joined": {}}}}
	m, disp, _ := tagListener(t, g, nightShiftOf("did:dimo:joined"))

	require.NoError(t, m.HandleSignalPayload(t.Context(), speedOf("did:dimo:stranger", reading)))
	assert.Empty(t, disp.drain())
	assert.Empty(t, g.asked)
}

// The index may still hold a vehicle that the delegation does not cover: it
// left the tag a moment ago, or the index is behind. The owner's other grant
// over it must not count for the tag's webhook.
func TestAnotherGrantOfTheOwnersDoesNotCountForTheTag(t *testing.T) {
	t.Parallel()
	g := &grants{anyGrant: map[string]bool{"did:dimo:left": true}, under: map[string]map[string]time.Time{nightGrant: {}}}
	m, disp, repo := tagListener(t, g, nightShiftOf("did:dimo:left"))

	require.NoError(t, m.HandleSignalPayload(t.Context(), speedOf("did:dimo:left", reading)))
	assert.Empty(t, disp.drain())
	assert.ElementsMatch(t, []string{"under:did:dimo:left", "under:did:dimo:left"}, g.asked)

	// The denial changes nothing that is stored: the webhooks and the tag's
	// members are as they were, and the next reading is asked about again.
	assert.Zero(t, repo.writes)
	require.NoError(t, m.HandleSignalPayload(t.Context(), speedOf("did:dimo:left", reading.Add(time.Minute))))
	assert.Len(t, g.asked, 4)
}

// A vehicle that left the tag is covered until it left: its readings from
// before still fire, and those from after do not.
func TestAVehicleThatLeftFiresOnlyForReadingsFromBefore(t *testing.T) {
	t.Parallel()
	leftAt := reading
	g := &grants{under: map[string]map[string]time.Time{nightGrant: {"did:dimo:left": leftAt}}}
	m, disp, _ := tagListener(t, g, nightShiftOf("did:dimo:left"))

	require.NoError(t, m.HandleSignalPayload(t.Context(), speedOf("did:dimo:left", leftAt.Add(time.Second))))
	assert.Empty(t, disp.drain())
	require.NoError(t, m.HandleSignalPayload(t.Context(), speedOf("did:dimo:left", leftAt.Add(-time.Second))))
	assert.Len(t, disp.drain(), 2)
}

// A vehicle with its own subscription that is also in the webhook's tag gets
// one call, as its own subscription: any grant counts, and no tag is named.
func TestAVehicleSubscribedAndInTheTagFiresOnce(t *testing.T) {
	t.Parallel()
	g := &grants{anyGrant: map[string]bool{"did:dimo:car": true}, under: map[string]map[string]time.Time{nightGrant: {"did:dimo:car": {}}}}
	m, disp, _ := tagListener(t, g, nightShiftOf("did:dimo:car"))

	require.NoError(t, m.HandleSignalPayload(t.Context(), speedOf("did:dimo:car", reading)))
	tagOf := map[string]string{}
	jobs := disp.drain()
	for _, j := range jobs {
		tagOf[j.Trigger.ID] = j.Payload.Data.Tag
		if j.Payload.Data.Tag == "" {
			body, err := json.Marshal(j.Payload)
			require.NoError(t, err)
			assert.NotContains(t, string(body), `"tag"`)
		}
	}
	require.Len(t, jobs, 3, "each webhook once")
	assert.Equal(t, map[string]string{"direct": "", "both": "", "tagged": nightShift}, tagOf)
	assert.ElementsMatch(t, []string{"any:did:dimo:car", "any:did:dimo:car", "under:did:dimo:car"}, g.asked)
}

// An evaluator that can only let any grant count gives a tag's webhook no
// answer, and never that one.
func TestATagsWebhookIsNeverCheckedUnderAnyGrant(t *testing.T) {
	t.Parallel()
	m, disp, _ := tagListener(t, &grants{}, nightShiftOf("did:dimo:joined"))
	m.triggerEvaluator = triggerevaluator.NewTriggerEvaluator(&oneOwnerDown{})
	// No answer is backpressure only when the checker says so; here it is a
	// webhook that could not be processed, and nothing is sent.
	require.NoError(t, m.HandleSignalPayload(t.Context(), speedOf("did:dimo:joined", reading)))
	assert.Empty(t, disp.drain())
}
