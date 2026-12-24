package server

import (
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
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
// CPU. A larger body is answered 413 before any handler reads it.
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

	// Readiness: includes the store and, on a registry, whether it may write.
	app.Get("/health", newHealth(st, cfg.RegistryNetwork, o.mirror, log).handle)

	// Initialize handlers.
	submitHandler := handlers.NewSubmitHandler(st, cfg.RegistryNetwork, cfg.MaxOperationsPerDID, log)
	resolveHandler := handlers.NewResolveHandler(log)
	auditHandler := handlers.NewAuditHandler(log)
	entriesHandler := handlers.NewEntriesHandler(log)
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
	app.Get("/registry/entries", readLimit, read(entriesHandler.Handle(st)))

	// DID operations.
	app.Post("/:did", writeLimit, submit)
	app.Get("/:did", readLimit, read(resolveHandler.HandleResolve(st)))
	app.Get("/:did/data", readLimit, read(resolveHandler.HandleData(st)))
	app.Get("/:did/control", readLimit, read(resolveHandler.HandleControl(st)))
	app.Get("/:did/log/audit", readLimit, read(auditHandler.Handle(st)))

	return app
}
