package app

import (
	"net/http"

	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var rateLimitedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "dq_requests_rate_limited_total",
	Help: "HTTP requests refused (429) by the per-caller rate limit, by endpoint and by how the caller was keyed.",
}, []string{"endpoint", "keyed_by"})

// newRateLimit is the per-caller limit for one endpoint: perSecond requests a
// second with bursts of burst, keyed by the verified token subject when
// there is one and the client address otherwise. perSecond <= 0 is off.
func newRateLimit(endpoint string, perSecond float64, burst int, subject func(*http.Request) string) func(http.Handler) http.Handler {
	return httpmw.RateLimit{
		PerSecond: perSecond,
		Burst:     burst,
		Key:       subject,
		Reject: func(w http.ResponseWriter, r *http.Request) {
			keyedBy := "address"
			if subject(r) != "" {
				keyedBy = "subject"
			}
			rateLimitedTotal.WithLabelValues(endpoint, keyedBy).Inc()
			http.Error(w, "too many requests, retry shortly", http.StatusTooManyRequests)
		},
	}.Middleware()
}
