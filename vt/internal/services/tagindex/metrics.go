package tagindex

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	refreshTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "vt",
		Subsystem: "tagindex",
		Name:      "refresh_total",
		Help:      "Answers to asking the org host for a subscribed tag's vehicles, one for each distinct (owner, tag, grant, abilities). ok = the members were replaced, refused = the host refuses the grant and the subscription has no members, unavailable = no answer and the subscription keeps the members it had.",
	}, []string{"outcome"})

	membersGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "vt",
		Subsystem: "tagindex",
		Name:      "members",
		Help:      "Vehicles that at least one webhook covers through a tag, as of the last refresh on this replica.",
	})

	subscriptionsGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "vt",
		Subsystem: "tagindex",
		Name:      "subscriptions",
		Help:      "Distinct (owner, tag, grant, abilities) of enabled webhooks that this replica keeps members for.",
	})
)

func countRefresh(outcome string) {
	refreshTotal.WithLabelValues(outcome).Inc()
}
