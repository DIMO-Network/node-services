package server

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Admission outcomes of a connection-port request, the values of the outcome
// label on AdmitTotal.
const (
	// OutcomeOK is a batch published and acknowledged.
	OutcomeOK = "ok"
	// OutcomeForbidden is a relay or an event the node refuses.
	OutcomeForbidden = "forbidden"
	// OutcomeInvalid is a request the sender must change: malformed, too
	// large, too many events, a body it did not finish sending (408) or a
	// method other than POST (405).
	OutcomeInvalid = "invalid"
	// OutcomeUnavailable is a request din could not take or store now: an
	// upstream (directory, org host, dauth), the blob store or the NATS publish
	// failed, the request deadline ran out, or din itself failed (500). The
	// sender retries.
	OutcomeUnavailable = "unavailable"
	// OutcomeLimited is a 429: the request-rate limit, the relay's
	// events-per-second limit or the in-flight body budget. The sender slows
	// down and retries.
	OutcomeLimited = "limited"
	// OutcomeNotRelay is a client certificate or source that names no relay DID.
	OutcomeNotRelay = "not_relay"
)

// AdmitTotal counts connection-port requests by how they ended. dimo-node
// alerts read it (DinIngestStopped watches outcome="ok").
var AdmitTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "din_admit_total",
	Help: "Connection-port requests by admission outcome: ok, forbidden, invalid, limited, unavailable, not_relay.",
}, []string{"outcome"})

var httpRequests = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "din_http_requests_total",
	Help: "Ingest requests by listener and status bucket: 2xx, 4xx, 429, 5xx, 503.",
}, []string{"listener", "code"})

var httpSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
	Name:    "din_http_request_seconds",
	Help:    "Ingest request duration by listener.",
	Buckets: []float64{0.005, 0.025, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20},
}, []string{"listener"})

// CountAdmit counts one connection-port request that ended in outcome.
func CountAdmit(outcome string) { AdmitTotal.WithLabelValues(outcome).Inc() }

// codeBucket is the code label for an HTTP status. 429 and 503 stand apart
// from their classes.
func codeBucket(status int) string {
	switch {
	case status == http.StatusTooManyRequests:
		return "429"
	case status == http.StatusServiceUnavailable:
		return "503"
	case status >= 500:
		return "5xx"
	case status >= 400:
		return "4xx"
	default:
		return "2xx"
	}
}

// statusWriter records the status a handler wrote. Unwrap keeps
// http.ResponseController (flush, deadlines) working through it.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusWriter) Flush() {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	_ = http.NewResponseController(s.ResponseWriter).Flush()
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// observeMiddleware counts each request's status bucket and times it, for
// listener. Put it inside recoverMiddleware and outside everything that can
// answer, so refusals count; a panic that unwinds through it counts as 5xx and
// calls onPanic (when non-nil), so a listener can count it in its own terms.
func observeMiddleware(listener string, onPanic func()) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w}
			done := false
			defer func() {
				status := sw.status
				if !done {
					status = http.StatusInternalServerError
					if onPanic != nil {
						onPanic()
					}
				} else if status == 0 {
					status = http.StatusOK
				}
				httpRequests.WithLabelValues(listener, codeBucket(status)).Inc()
				httpSeconds.WithLabelValues(listener).Observe(time.Since(start).Seconds())
			}()
			next.ServeHTTP(sw, r)
			done = true
		})
	}
}
