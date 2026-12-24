package celcondition

import (
	"strings"
	"testing"

	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
)

// Not parallel: it reads the counters.
func TestOverCostIsCounted(t *testing.T) {
	counted := func(service string) float64 { return testutil.ToFloat64(overCostTotal.WithLabelValues(service)) }
	events, signals := counted(triggersrepo.ServiceEvent), counted(triggersrepo.ServiceSignal)

	p, err := PrepareEventCondition(`metadata.contains("HARSH")`)
	require.NoError(t, err)
	for size, over := range map[int]bool{100: false, 60_000: true} {
		_, err = EvaluateEventCondition(p, &vss.Event{Data: vss.EventData{Metadata: strings.Repeat("x", size)}}, nil)
		require.Equal(t, over, err != nil, size)
	}
	p, err = PrepareSignalCondition(`valueString.contains("HARSH")`, "string")
	require.NoError(t, err)
	_, err = EvaluateSignalCondition(p, &vss.Signal{Data: vss.SignalData{ValueString: strings.Repeat("x", 60_000)}}, nil, "string")
	require.Error(t, err)
	require.Equal(t, [2]float64{events + 1, signals + 1}, [2]float64{counted(triggersrepo.ServiceEvent), counted(triggersrepo.ServiceSignal)})

	// Any other error isn't.
	p, err = PrepareSignalCondition(`value == 0.0 || 1 / int(value) > 5`, "float64")
	require.NoError(t, err)
	_, _ = EvaluateSignalCondition(p, &vss.Signal{Data: vss.SignalData{ValueNumber: 0.5}}, nil, "float64")
	require.Equal(t, signals+1, counted(triggersrepo.ServiceSignal))
}
