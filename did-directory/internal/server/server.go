package server

import (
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
// sync: m decides what reads are answered from, writes are refused, /health
// reports m's progress and /ready says whether m answers reads.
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

	// Health includes the store and, on a registry, whether it may write. Readiness
	// is whether to send it requests: a registry that cannot write any more still
	// answers reads, and a mirror may refuse every read while it is healthy.
	health := newHealth(st, cfg.RegistryNetwork, o.mirror, log)
	app.Get("/health", health.handle)
	app.Get("/ready", health.handleReady)

	app.Use(refuseEncodedBody)

	// Initialize handlers.
	submitHandler := handlers.NewSubmitHandler(st, cfg.RegistryNetwork, cfg.MaxOperationsPerDID, log)
	resolveHandler := handlers.NewResolveHandler(log)
	auditHandler := handlers.NewAuditHandler(log)
	entriesHandler := handlers.NewEntriesHandler(log)
	exportHandler := handlers.NewExportHandler(st, cfg.ExportPageSize, log)

	// The central registry answers every read from its store. A mirror answers
	// only from what it has verified, and that may be a copy made for one read.
	read := func(route func(st store.Store) fiber.Handler) fiber.Handler { return route(st) }
	export, submit := exportHandler.Handle, submitHandler.Handle
	if o.mirror != nil {
		client := func(c *fiber.Ctx) string { return clientKey(c, cfg.TrustedProxyPrefixes) }
		read = func(route func(st store.Store) fiber.Handler) fiber.Handler { return o.mirror.Read(client, route) }
		export = o.mirror.Own(export)
		submit = o.mirror.RefuseWrite
	}

	// Per-client limits on the public routes, reads and writes on separate
	// buckets; /ping, /health and /ready stay unlimited for the probes. The export
	// has buckets of its own too: a mirror polls it from the address that its
	// verified reads come from, and goes stale if it gets no answer.
	readLimit := rateLimit(cfg.ReadLimit, cfg.TrustedProxyPrefixes)
	exportLimit := rateLimit(cfg.ReadLimit, cfg.TrustedProxyPrefixes)
	writeLimit := rateLimit(cfg.WriteLimit, cfg.TrustedProxyPrefixes)

	// Export endpoint (must be before /:did to avoid capture). A mirror
	// exports what it holds, so mirrors can chain.
	app.Get("/export", exportLimit, export)
	app.Get("/registry/entries", readLimit, read(entriesHandler.Handle))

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
