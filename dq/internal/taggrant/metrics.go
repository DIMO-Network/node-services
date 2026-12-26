package taggrant

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Outcomes of a question about a tag grant.
const (
	// outcomeHit is an answer still in its time, served without asking.
	outcomeHit = "hit"
	// outcomeMiss is a question the host answered with coverage.
	outcomeMiss = "miss"
	// outcomeRefused is a question the host answered with a refusal.
	outcomeRefused = "refused"
	// outcomeUnavailable is a question the host did not answer.
	outcomeUnavailable = "unavailable"
)

// asksTotal counts the times a tag grant was resolved for one vehicle. hit
// against the rest is how much the cache saves the org host; unavailable is
// requests refused as retryable.
var asksTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "dq_tag_grant_asks_total",
	Help: "Tag grants resolved for a vehicle, by outcome: hit (answer reused within its TTL), miss (org host asked, coverage), refused (org host asked, refusal) or unavailable (org host gave no answer; the request is refused as retryable).",
}, []string{"outcome"})

// listsTotal counts the pages of a tag's vehicles asked of the org host.
var listsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "dq_tag_grant_lists_total",
	Help: "Pages of a tag's vehicles asked of the org host for tagVehicles, by outcome: miss (answered), refused or unavailable.",
}, []string{"outcome"})
