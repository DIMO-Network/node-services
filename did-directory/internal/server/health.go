package server

import (
	"context"
	"errors"
	"runtime/debug"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
	"golang.org/x/sync/singleflight"
)

const (
	// probeTimeout is how long a probe waits for the store.
	probeTimeout = 2 * time.Second
	// busyTimeout is how long it waits for a connection of a saturated pool. It
	// is less than the second that kubelet waits by default: load alone must not
	// take a process out of service.
	busyTimeout = 500 * time.Millisecond
	// sunsetUnknown is the pqSunset of a process that cannot say what the sunset
	// is. It is not null, which means that there is none.
	sunsetUnknown = "unknown"
)

// Why /health answers 503, next to the reasons of handlers.CannotWrite.
var (
	errStoreUnavailable = errors.New("store unavailable")
	errNotRead          = errors.New("the registry's entries have not been read yet")
	errPanicked         = errors.New("the health check failed")
)

// health answers GET /health, whether the process works and what is in force, and
// GET /ready. It reads only the end of the log and takes no lock, since
// kubelet, dauth and mirrors ask all the time, and a writer that is stuck must not
// take the reads out of service with it.
type health struct {
	st      store.Store
	network string
	mirror  *mirror.Mirror // nil on a registry
	log     zerolog.Logger

	// probes lets requests that overlap share one probe. So only one runs at a
	// time, and the fields below are its own.
	probes singleflight.Group
	// gate is what the last read said against writing in this process, nil if it
	// said nothing. A probe that reads nothing goes by it. That the store did not
	// answer is no part of it.
	gate error
	// couldWrite is whether a read has ever said nothing against it.
	couldWrite bool
	// logged is what the log last said of this process: the reason that /health is a
	// 503, sunsetUnknown, or "" if neither.
	logged string
}

func newHealth(st store.Store, network string, m *mirror.Mirror, log zerolog.Logger) *health {
	return &health{st: st, network: network, mirror: m, log: log, gate: errNotRead}
}

// report is an answer to a probe, on /health and, but for a mirror, on /ready. Several
// requests may send it, so nobody changes it.
type report struct {
	health, ready int
	body          fiber.Map
}

// handle answers with the report of the probe under way, or of a new one. No
// report is kept: a request that comes after a probe ended reads again. The probe
// has a time limit of its own and nothing of the request that began it, whose
// caller may hang up while others wait.
//
// pqSunset is a time, null for none, or "unknown". A mirror says "unknown" unless
// it holds all that the registry holds (mirror.Mirror.Sunset). A registry's report
// without entryN or classicalFrozen means that they are not known either, and not
// that there is no entry or no freeze.
func (h *health) handle(c *fiber.Ctx) error {
	r := h.report()
	return c.Status(r.health).JSON(r.body)
}

// handleReady answers GET /ready: whether the process should be sent requests. The body
// is that of /health, unless a mirror refuses reads and says why.
//
// A registry is not ready until it has been able to write once, so that a rollout with
// wrong settings goes no further, and the pods before it stay. After that it is ready
// whenever the store answers. One that can no longer write still serves reads and the
// export. Were it out of service, every mirror would be stale within its MaxLag, and an
// entry that is applied too early, or by a thief, would stop all reads and not only the
// writes. /health is where that shows.
//
// A mirror is healthy while it catches up, is stale or has halted, and /health says how
// far it has come, but it is ready only while it answers reads.
func (h *health) handleReady(c *fiber.Ctx) error {
	r := h.report()
	if r.ready == fiber.StatusOK && h.mirror != nil {
		if reason := h.mirror.Ready(); reason != nil {
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": reason.Error()})
		}
	}
	return c.Status(r.ready).JSON(r.body)
}

func (h *health) report() *report {
	v, _, _ := h.probes.Do("", func() (any, error) { return h.guarded(), nil })
	return v.(*report)
}

// guarded is probe, but for a panic. singleflight would hand that to every waiting
// request, and the server would answer with the stack.
func (h *health) guarded() (r *report) {
	defer func() {
		if p := recover(); p != nil {
			if h.changed(errPanicked.Error()) {
				h.log.Error().Interface("panic", p).Bytes("stack", debug.Stack()).Msg("health check: panicked")
			}
			r = h.failed(errPanicked)
		}
	}()
	return h.probe()
}

func (h *health) probe() *report {
	// A saturated pool proves the database is reachable; pinging would
	// queue behind the load and fail readiness for the wrong reason.
	busy, timeout := false, probeTimeout
	if b, ok := h.st.(interface{ Busy() bool }); ok && b.Busy() {
		busy, timeout = true, busyTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if !busy {
		if err := h.st.Ping(ctx); err != nil {
			return h.unavailable(errStoreUnavailable, err)
		}
	}

	// A client that builds a genesis for this registry reads the network
	// here.
	out := fiber.Map{"status": "ok", "network": h.network}
	if h.mirror != nil {
		out["mode"] = "mirror"
		out["mirror"] = h.mirror.Status()
		out["pqSunset"] = sunsetUnknown
		if sunset, ok := h.mirror.Sunset(); ok {
			out["pqSunset"] = sunset
		}
		h.available("", nil)
	} else {
		err := h.addInForce(ctx, out)
		against := handlers.CannotWrite(err)
		switch {
		case err == nil:
			h.available("", nil)
		case against != nil:
			h.gate = against
			return h.unavailable(against, err)
		case !busy || ctx.Err() == nil:
			return h.unavailable(errStoreUnavailable, err)
		case h.gate != nil:
			return h.unavailable(h.gate, err)
		default:
			// It got no connection in time. That is load, and nothing is wrong.
			out["pqSunset"] = sunsetUnknown
			h.available(sunsetUnknown, err)
		}
	}
	// The head seq is informational: a writer compares it with the seq
	// its submit returned. A saturated pool skips it, as it skips Ping.
	if !busy {
		if seq, err := h.st.HeadSeq(ctx); err == nil {
			out["seq"] = seq
		}
	}
	return &report{fiber.StatusOK, fiber.StatusOK, out}
}

// addInForce adds what is in force on a registry to out: the sunset (null for
// none), the number of the last entry, and whether classical signatures are
// frozen. It fails, and adds nothing, when this process may not write
// (handlers.CannotWrite) or when one of these cannot be read. The gate is known to be
// open once WriteReady says so, whatever becomes of the reads after it.
func (h *health) addInForce(ctx context.Context, out fiber.Map) error {
	if err := h.st.WriteReady(ctx); err != nil {
		return err
	}
	h.gate, h.couldWrite = nil, true
	registry, err := h.st.Registry(ctx)
	if err != nil {
		return err
	}
	freeze, err := h.st.Freeze(ctx)
	if err != nil {
		return err
	}
	out["pqSunset"] = registry.SunsetValue()
	out["entryN"] = registry.N()
	out["classicalFrozen"] = freeze != nil
	return nil
}

// failed is a 503 on /health that gives reason, and the answer that goes with it on
// /ready.
func (h *health) failed(reason error) *report {
	r := &report{fiber.StatusServiceUnavailable, fiber.StatusServiceUnavailable, fiber.Map{"error": reason.Error()}}
	if h.couldWrite && !errors.Is(reason, errStoreUnavailable) {
		r.ready = fiber.StatusOK
	}
	return r
}

// unavailable is failed, and logs it. err is where reason came from.
func (h *health) unavailable(reason, err error) *report {
	r := h.failed(reason)
	switch {
	case !h.changed(reason.Error()):
	case r.ready == fiber.StatusOK:
		// Nothing takes the pod out of service, where somebody would see it.
		h.log.Error().Err(err).Str("reason", reason.Error()).Msg("health check: the registry takes no writes, and goes on serving reads")
	default:
		h.log.Warn().Err(err).Str("reason", reason.Error()).Msg("health check: not ready")
	}
	return r
}

// available logs that nothing is wrong any more, or, with sunsetUnknown, that the
// process cannot say what is in force, because of err.
func (h *health) available(state string, err error) {
	switch {
	case !h.changed(state):
	case state == sunsetUnknown:
		h.log.Warn().Err(err).Msg("health check: ready, but the pool is saturated and the sunset is not known")
	default:
		h.log.Info().Msg("health check: ready")
	}
}

// changed reports whether the log does not say state yet. Probes come all the
// time, so each state is logged once.
func (h *health) changed(state string) bool {
	was := h.logged
	h.logged = state
	return was != state
}
