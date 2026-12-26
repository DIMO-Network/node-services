package triggerevaluator

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/celcondition"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerstate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const tagGrant = "at://did:web:org.example/network.dimo.delegation/3mb2tag"

// bothCheckers is an access checker that answers under any grant and under
// one, as access.Checker does.
type bothCheckers struct {
	*MockAccessChecker
	*MockUnderChecker
}

// A webhook that covers the vehicle through a tag is checked under the tag's
// grant, for the reading's own timestamp, and so is the check of a call that
// waited. The question that lets any grant count is never put: no expectation
// is set for it.
func TestEvaluateSignalTriggerUnder_ChecksUnderTheGrant(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		decision access.Decision
		want     TriggerEvaluationResult
	}{
		"covered":                       {access.Allowed, TriggerEvaluationResult{ShouldFire: true}},
		"the vehicle is not in the tag": {access.Denied, TriggerEvaluationResult{PermissionDenied: true}},
		"stamped after it left":         {access.Outside, TriggerEvaluationResult{NotCovered: true}},
	} {
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			checks := bothCheckers{NewMockAccessChecker(ctrl), NewMockUnderChecker(ctrl)}
			state := NewMockStateStore(ctrl)
			evaluator := NewTriggerEvaluator(checks).WithStateStore(state)

			ctx := context.Background()
			trigger := createTestTrigger()
			trigger.Condition = "valueNumber > 55"
			signalData := createTestSignalData()
			signalData.Signal.Data.Timestamp = time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
			compiled, err := celcondition.Prepare(trigger.Service, trigger.Condition, signalData.Def.ValueType)
			require.NoError(t, err)

			asks := 1
			if tc.decision == access.Allowed {
				asks = 2 // and once more for the call that waited
				state.EXPECT().LastFire(ctx, trigger.ID, signalData.VehicleDID).Return(triggerstate.Record{}, false, nil)
			}
			checks.MockUnderChecker.EXPECT().
				CheckUnder(ctx, tagGrant, trigger.OwnerDid, signalData.VehicleDID, signalData.Def.Permissions, signalData.Signal.Data.Timestamp).
				Return(tc.decision, nil).Times(asks)

			result, err := evaluator.EvaluateSignalTriggerUnder(ctx, tagGrant, trigger, compiled.Program, compiled.ReferencesPrevious, signalData)
			require.NoError(t, err)
			assert.Equal(t, tc.want.ShouldFire, result.ShouldFire)
			assert.Equal(t, tc.want.PermissionDenied, result.PermissionDenied)
			assert.Equal(t, tc.want.NotCovered, result.NotCovered)
			if result.ShouldFire {
				still, err := result.StillAllowed(ctx)
				require.NoError(t, err)
				assert.True(t, still)
			}
		})
	}
}

func TestEvaluateEventTriggerUnder_ChecksUnderTheGrant(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	checks := bothCheckers{NewMockAccessChecker(ctrl), NewMockUnderChecker(ctrl)}
	evaluator := NewTriggerEvaluator(checks)

	ctx := context.Background()
	trigger := createTestTrigger()
	eventData := createTestEventData()
	program, err := celcondition.PrepareEventCondition("true")
	require.NoError(t, err)
	checks.MockUnderChecker.EXPECT().
		CheckUnder(ctx, tagGrant, trigger.OwnerDid, eventData.VehicleDID, gomock.Any(), eventData.Event.Data.Timestamp).
		Return(access.Allowed, nil)

	result, err := evaluator.EvaluateEventTriggerUnder(ctx, tagGrant, trigger, program, false, eventData)
	require.NoError(t, err)
	assert.True(t, result.ShouldFire)
}

// Without a checker that can ask under one grant there is no answer for a
// tag's webhook. Any grant counting would answer for more.
func TestEvaluateSignalTriggerUnder_NoAnswerWithoutAnUnderChecker(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	evaluator := NewTriggerEvaluator(NewMockAccessChecker(ctrl))
	trigger := createTestTrigger()
	trigger.Condition = "valueNumber > 55"
	signalData := createTestSignalData()
	compiled, err := celcondition.Prepare(trigger.Service, trigger.Condition, signalData.Def.ValueType)
	require.NoError(t, err)

	_, err = evaluator.EvaluateSignalTriggerUnder(context.Background(), tagGrant, trigger, compiled.Program, compiled.ReferencesPrevious, signalData)
	require.ErrorIs(t, err, access.ErrUnavailable)
}
