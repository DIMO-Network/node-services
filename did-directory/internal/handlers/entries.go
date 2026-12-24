package handlers

import (
	"encoding/json"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// EntriesHandler handles GET /registry/entries. No route takes an entry: a root
// signature alone puts nothing in the log.
type EntriesHandler struct {
	log zerolog.Logger
}

// NewEntriesHandler creates a new EntriesHandler.
func NewEntriesHandler(log zerolog.Logger) *EntriesHandler {
	return &EntriesHandler{log: log.With().Str("handler", "entries").Logger()}
}

// Handle returns every registry entry of st with its receipt, in order, as a
// JSON array of did.EntryLine: the entries' lines of GET /export.
func (h *EntriesHandler) Handle(st store.Store) fiber.Handler {
	return func(c *fiber.Ctx) error {
		entries, err := st.Entries(c.Context())
		if err != nil {
			h.log.Error().Err(err).Msg("Failed to read the registry's entries")
			return internalError(c)
		}
		lines := make([]did.EntryLine, len(entries))
		for i := range entries {
			lines[i] = entries[i].Line()
		}
		return sendLines(c, h.log, lines)
	}
}

// sendLines answers with records of the log as a JSON array. It does not leave
// the encoding to c.JSON: a verifier takes a line only as the exact text that
// encoding/json gives for it (did.DecodeLine), and which encoder fiber uses is a
// setting. lines is not nil, so that none is [] and not null.
func sendLines[T did.OpLine | did.EntryLine](c *fiber.Ctx, log zerolog.Logger, lines []T) error {
	body, err := json.Marshal(lines)
	if err != nil {
		log.Error().Err(err).Str("path", c.Path()).Msg("Failed to marshal the records")
		return internalError(c)
	}
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	return c.Send(body)
}
