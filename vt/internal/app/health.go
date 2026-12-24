package app

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// registerHealth adds the two probes. /ping is for liveness: it answers while
// the process serves, because a restart mends neither Postgres nor NATS, and vt
// can't start without them. /health is for readiness.
//
// Both are public, so /health says only whether vt works. What doesn't is in the
// log, once for each change of what is failing: the callers set the pace.
func registerHealth(app *fiber.App, logger zerolog.Logger, check func(context.Context) map[string]string) {
	app.Get("/ping", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok"})
	})

	var mu sync.Mutex
	var last string
	app.Get("/health", func(c *fiber.Ctx) error {
		problems := check(c.UserContext())
		failing := strings.Join(slices.Sorted(maps.Keys(problems)), ", ")

		mu.Lock()
		changed := failing != last
		last = failing
		mu.Unlock()

		if len(problems) > 0 {
			if changed {
				logger.Warn().Interface("problems", problems).Msg("health check: not ready")
			}
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": "unavailable"})
		}
		if changed {
			logger.Info().Msg("health check: healthy again")
		}
		return c.JSON(fiber.Map{"status": "ok"})
	})
}

// healthProblems is what vt can't work without and doesn't have now, by name:
// Postgres, and with NATS enabled its connection and streams.
func healthProblems(ctx context.Context, repo *triggersrepo.Repository, natsClient *vtnats.Client) map[string]string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	problems := map[string]string{}
	if err := repo.Ping(ctx); err != nil {
		problems["db"] = err.Error()
	}
	if natsClient == nil {
		return problems
	}
	if !natsClient.Healthy() {
		problems["nats"] = "not connected"
	}
	for stream, status := range natsClient.StreamHealth(ctx) {
		if status != "ok" {
			problems["stream "+stream] = status
		}
	}
	return problems
}
