package celcondition

import (
	"errors"

	"github.com/google/cel-go/interpreter"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// overCostTotal is for the operator only. The owner of the webhook can't be shown it
// as it is: that a condition stopped says something about the reading, and it is known
// before anybody asked whether the owner may have that.
var overCostTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: "vt",
	Subsystem: "condition",
	Name:      "over_cost_total",
	Help:      "Evaluations of a condition that stopped at the cost limit and count as not met. The log names the webhook.",
}, []string{"service"})

// noteOverCost counts err if it is that an evaluation stopped at CostLimit.
func noteOverCost(service string, err error) {
	var stopped interpreter.EvalCancelledError
	if errors.As(err, &stopped) && stopped.Cause == interpreter.CostLimitExceeded {
		overCostTotal.WithLabelValues(service).Inc()
	}
}
