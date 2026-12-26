package exchange

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// exchangeTokens counts access tokens minted, by lifetime: "tag" for a token over a tag, "live" for a token
// carrying any live ability, "history" otherwise. rate() of it is exchanges
// per minute. It is served by the ops server's /metrics.
var exchangeTokens = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "dauth_exchange_tokens_total",
	Help: "Access tokens minted by the exchange, by lifetime (live, history or tag).",
}, []string{"lifetime"})
