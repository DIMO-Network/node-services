package server

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/requestid"
	"github.com/rs/zerolog"
)

// maxBodyBytes bounds a request body. It is derived from the operation cap:
// the validator caps the re-marshalled operation at did.MaxOperationBytes,
// and the body may carry whitespace or non-canonical escapes on top, so it
// gets 4x that. Fiber's 4 MiB default let one anonymous POST cost seconds of
// CPU. A larger body is answered 413 before any handler reads it. It counts
// the bytes received, so refuseEncodedBody turns away a body that would be
// larger once decoded.
const maxBodyBytes = 4 * did.MaxOperationBytes

// Option configures New.
type Option func(*options)

type options struct {
	mirror *mirror.Mirror
}

// WithMirror serves the directory as a read-only mirror that m keeps in
// sync: reads go through m.Read, writes are refused and /health reports m's
// progress.
func WithMirror(m *mirror.Mirror) Option {
	return func(o *options) { o.mirror = m }
}

// New creates and configures the Fiber HTTP server.
func New(cfg *config.Settings, st store.Store, log zerolog.Logger, opts ...Option) *fiber.App {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	app := fiber.New(fiber.Config{
		AppName:               "did-directory",
		DisableStartupMessage: true,
		BodyLimit:             maxBodyBytes,
		// fasthttp treats a zero timeout as none: without these a client
		// that trickles its request holds a connection open forever.
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	})

	// Middleware.
	app.Use(recover.New())
	app.Use(requestid.New())
	app.Use(cors.New())

	// Liveness: process only, never touches the store.
	app.Get("/ping", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok"})
	})

	// Readiness: includes the store. Logs only on a state change.
	var ready atomic.Bool
	ready.Store(true)
	app.Get("/health", func(c *fiber.Ctx) error {
		ctx, cancel := context.WithTimeout(c.UserContext(), 2*time.Second)
		defer cancel()
		// A saturated pool proves the database is reachable; pinging would
		// queue behind the load and fail readiness for the wrong reason.
		busy := false
		if b, ok := st.(interface{ Busy() bool }); ok {
			busy = b.Busy()
		}
		if !busy {
			if err := st.Ping(ctx); err != nil {
				if ready.Swap(false) {
					log.Warn().Err(err).Msg("health check: store unreachable, not ready")
				}
				return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
					"error": "store unavailable",
				})
			}
		}
		if !ready.Swap(true) {
			if busy {
				log.Info().Msg("health check: pool busy, ready")
			} else {
				log.Info().Msg("health check: store reachable, ready")
			}
		}
		out := fiber.Map{"status": "ok"}
		if o.mirror != nil {
			out["mode"] = "mirror"
			out["mirror"] = o.mirror.Status()
		}
		// The head seq is informational: a writer compares it with the seq
		// its submit returned. A saturated pool skips it, as it skips Ping.
		if !busy {
			if seq, err := st.HeadSeq(ctx); err == nil {
				out["seq"] = seq
			}
		}
		return c.JSON(out)
	})

	app.Use(refuseEncodedBody)

	// Initialize handlers.
	submitHandler := handlers.NewSubmitHandler(st, cfg.MaxOperationsPerDID, log)
	resolveHandler := handlers.NewResolveHandler(st, log)
	auditHandler := handlers.NewAuditHandler(st, log)
	exportHandler := handlers.NewExportHandler(st, cfg.ExportPageSize, log)

	// A mirror's reads go through it; the central registry's are served as is.
	read := func(h fiber.Handler) fiber.Handler { return h }
	submit := submitHandler.Handle
	if o.mirror != nil {
		read = o.mirror.Read
		submit = o.mirror.RefuseWrite
	}

	// Per-client limits on the public routes, reads and writes on separate
	// buckets; /ping and /health stay unlimited for the probes.
	readLimit := rateLimit(cfg.ReadLimit, cfg.TrustedProxyPrefixes)
	writeLimit := rateLimit(cfg.WriteLimit, cfg.TrustedProxyPrefixes)

	// Export endpoint (must be before /:did to avoid capture). A mirror
	// exports what it holds, so mirrors can chain.
	app.Get("/export", readLimit, exportHandler.Handle)

	// DID operations.
	app.Post("/:did", writeLimit, submit)
	app.Get("/:did", readLimit, read(resolveHandler.HandleResolve))
	app.Get("/:did/data", readLimit, read(resolveHandler.HandleData))
	app.Get("/:did/control", readLimit, read(resolveHandler.HandleControl))
	app.Get("/:did/log/audit", readLimit, read(auditHandler.Handle))

	return app
}

// refuseEncodedBody answers 415 to a request whose body is compressed
// (httpmw.EncodedBody). Nothing that calls the directory compresses what it
// sends, and an operation is small.
func refuseEncodedBody(c *fiber.Ctx) error {
	if httpmw.EncodedBody(c.Request().Header.PeekAll(fiber.HeaderContentEncoding)) {
		return c.Status(fiber.StatusUnsupportedMediaType).JSON(fiber.Map{
			"error": "send the body uncompressed: Content-Encoding is not accepted",
		})
	}
	return c.Next()
}
