package main

import (
	"context"
	"time"

	"github.com/DIMO-Network/node-services/din/internal/admit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog"
)

// Probe timing: every admitProbeInterval while ready; after a failure the
// retry starts at admitProbeMinBackoff and doubles up to admitProbeInterval,
// so a recovery is seen quickly.
const (
	admitProbeInterval   = 5 * time.Minute
	admitProbeMinBackoff = 5 * time.Second
)

// admitReady is din's readiness to admit events, one series per reason:
// 1 when that dependency is fine, 0 when it is the reason din cannot admit.
// All are 1 when ready and exactly one is 0 when not, so nothing stays
// stale after a recovery and the alert is just din_admit_ready == 0. It is a
// gauge only: it never gates /ready and never ends the process.
var admitReady = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Name: "din_admit_ready",
	Help: "0 for the reason din cannot admit events (dauth, orghost_not_issuer, orghost_busy, orghost_down), 1 otherwise; all 1 when ready.",
}, []string{"reason"})

var admitReasons = []string{admit.ReasonDauth, admit.ReasonOrgHostNotIssuer, admit.ReasonOrgHostBusy, admit.ReasonOrgHostDown}

func recordAdmitReady(ok bool, reason string) {
	for _, r := range admitReasons {
		v := 1.0
		if !ok && r == reason {
			v = 0
		}
		admitReady.WithLabelValues(r).Set(v)
	}
}

type probeState struct {
	ok     bool
	reason string
}

// recordProbe sets the gauge and logs a state change from prev (the first
// probe always logs).
func recordProbe(ok bool, reason string, prev *probeState, log zerolog.Logger) probeState {
	recordAdmitReady(ok, reason)
	cur := probeState{ok: ok, reason: reason}
	if prev == nil || *prev != cur {
		switch {
		case ok:
			log.Info().Msg("admission dependencies ready")
		default:
			log.Error().Str("reason", reason).Msg("din cannot admit events: admission probe failed")
		}
	}
	return cur
}

// runAdmitProbe probes at boot, then every interval, retrying failures with a
// doubling backoff from minBackoff capped at interval. It returns when ctx
// ends and never exits the process or touches /ready.
func runAdmitProbe(ctx context.Context, probe func(context.Context) (bool, string), interval, minBackoff, maxBackoff time.Duration, log zerolog.Logger) {
	var prev *probeState
	backoff := minBackoff
	for {
		ok, reason := probe(ctx)
		if ctx.Err() != nil {
			return
		}
		cur := recordProbe(ok, reason, prev, log)
		prev = &cur
		wait := interval
		if ok {
			backoff = minBackoff
		} else {
			wait = backoff
			backoff = min(backoff*2, maxBackoff)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
