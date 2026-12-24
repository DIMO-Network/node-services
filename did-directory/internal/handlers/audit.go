package handlers

import (
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// AuditHandler handles GET /:did/log/audit for operation history.
type AuditHandler struct {
	log zerolog.Logger
}

// NewAuditHandler creates a new AuditHandler.
func NewAuditHandler(log zerolog.Logger) *AuditHandler {
	return &AuditHandler{log: log.With().Str("handler", "audit").Logger()}
}

// Handle returns the full operation log for a DID in st, as a JSON array of
// did.OpLine: the DID's lines of GET /export.
func (h *AuditHandler) Handle(st store.Store) fiber.Handler {
	return func(c *fiber.Ctx) error { return h.audit(c, st) }
}

func (h *AuditHandler) audit(c *fiber.Ctx, st store.Store) error {
	didParam := c.Params("did")

	// Check existence first.
	exists, err := st.Exists(c.Context(), didParam)
	if err != nil {
		h.log.Error().Err(err).Str("did", didParam).Msg("Failed to check DID existence")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "internal error",
		})
	}

	if !exists {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
			"error": "DID not found",
		})
	}

	records, err := st.GetLog(c.Context(), didParam)
	if err != nil {
		h.log.Error().Err(err).Str("did", didParam).Msg("Failed to get audit log")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "internal error",
		})
	}

	lines := make([]did.OpLine, len(records))
	for i := range records {
		lines[i] = records[i].Line()
	}
	return sendLines(c, h.log, lines)
}
