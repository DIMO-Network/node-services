package server

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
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

// health answers GET /health: whether the process should be sent requests and,
// on a registry, what is in force. It reads only the end of the log and takes no
// lock, since kubelet, dauth and mirrors ask all the time, and a writer that is
// stuck must not take the reads out of service with it.
type health struct {
	st      store.Store
	network string
	mirror  *mirror.Mirror // nil on a registry
	log     zerolog.Logger
	// busyTimeout is the constant, but in this package's tests.
	busyTimeout time.Duration
	// failing is the reason in the last answer, "" if that was 200. Only a
	// change is logged.
	failing atomic.Value
}

func newHealth(st store.Store, network string, m *mirror.Mirror, log zerolog.Logger) *health {
	h := &health{st: st, network: network, mirror: m, log: log, busyTimeout: busyTimeout}
	h.failing.Store("")
	return h
}

func (h *health) handle(c *fiber.Ctx) error {
	// A saturated pool proves the database is reachable; pinging would
	// queue behind the load and fail readiness for the wrong reason.
	busy, timeout := false, probeTimeout
	if b, ok := h.st.(interface{ Busy() bool }); ok && b.Busy() {
		busy, timeout = true, h.busyTimeout
	}
	ctx, cancel := context.WithTimeout(c.UserContext(), timeout)
	defer cancel()
	if !busy {
		if err := h.st.Ping(ctx); err != nil {
			return h.unavailable(c, "store unavailable", err)
		}
	}

	// A client that builds a genesis for this registry reads the network
	// here.
	out := fiber.Map{"status": "ok", "network": h.network}
	if h.mirror != nil {
		out["mode"] = "mirror"
		out["mirror"] = h.mirror.Status()
	} else if err := h.addInForce(ctx, out); err != nil {
		failing := "store unavailable"
		if reason := handlers.CannotWrite(err); reason != nil {
			failing = reason.Error()
		} else if busy && ctx.Err() != nil {
			// It got no connection in time, so it learned nothing: the last
			// answer stands.
			failing = h.failing.Load().(string)
		}
		if failing != "" {
			return h.unavailable(c, failing, err)
		}
		out["pqSunset"] = sunsetUnknown
	}
	if h.failing.Swap("") != "" {
		h.log.Info().Bool("poolBusy", busy).Msg("health check: ready")
	}
	// The head seq is informational: a writer compares it with the seq
	// its submit returned. A saturated pool skips it, as it skips Ping.
	if !busy {
		if seq, err := h.st.HeadSeq(ctx); err == nil {
			out["seq"] = seq
		}
	}
	return c.JSON(out)
}

// addInForce adds what is in force on a registry to out: the sunset (null for
// none), the number of the last entry, and whether classical signatures are
// frozen. It fails, and adds nothing, when this process may not write
// (handlers.CannotWrite) or when one of these cannot be read.
func (h *health) addInForce(ctx context.Context, out fiber.Map) error {
	if err := h.st.WriteReady(ctx); err != nil {
		return err
	}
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

func (h *health) unavailable(c *fiber.Ctx, reason string, err error) error {
	if h.failing.Swap(reason) != reason {
		h.log.Warn().Err(err).Str("reason", reason).Msg("health check: not ready")
	}
	return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": reason})
}
