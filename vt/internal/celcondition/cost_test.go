package celcondition

import (
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/signals"
	"github.com/stretchr/testify/require"
)

// nested is a condition that does 10^depth steps.
func nested(depth int) string {
	s := "true"
	for i := range depth {
		s = "[1,2,3,4,5,6,7,8,9,10].all(" + string(rune('a'+i)) + ", " + s + ")"
	}
	return s
}

// A condition that would take too long is refused when it is made, and stopped
// when it only becomes long with real data.
func TestCostLimit(t *testing.T) {
	t.Parallel()
	for _, service := range []string{triggersrepo.ServiceSignal, triggersrepo.ServiceEvent} {
		_, err := PrepareCondition(service, nested(2), signals.NumberType)
		require.NoError(t, err)
		start := time.Now()
		_, err = PrepareCondition(service, nested(6), signals.NumberType)
		require.ErrorContains(t, err, "cost limit", service)
		require.Less(t, time.Since(start), 50*time.Millisecond, service)
	}

	prg, err := PrepareEventCondition(`metadata != "" && ` + nested(6))
	require.NoError(t, err, "short without data")
	_, err = EvaluateEventCondition(prg, &vss.Event{Data: vss.EventData{Metadata: "x"}}, nil)
	require.ErrorContains(t, err, "cost limit")

	// The usual conditions stay far below it, with a few KB of metadata too.
	prg, err = PrepareEventCondition(`metadata.contains("emergency") && durationNs > 500 && metadata != previousMetadata`)
	require.NoError(t, err)
	fired, err := EvaluateEventCondition(prg, &vss.Event{Data: vss.EventData{Metadata: strings.Repeat("x", 4<<10) + "emergency", DurationNs: 1000}}, nil)
	require.NoError(t, err)
	require.True(t, fired)
}
