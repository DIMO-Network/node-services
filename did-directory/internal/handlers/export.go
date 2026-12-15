package handlers

import (
	"encoding/json"
	"strconv"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// ExportHandler handles GET /export for bulk export.
type ExportHandler struct {
	store    store.Store
	log      zerolog.Logger
	pageSize int
}

// NewExportHandler creates a new ExportHandler.
func NewExportHandler(s store.Store, pageSize int, log zerolog.Logger) *ExportHandler {
	return &ExportHandler{
		store:    s,
		log:      log.With().Str("handler", "export").Logger(),
		pageSize: pageSize,
	}
}

// SeqHeader carries a directory's head sequence number: the highest seq it
// holds. GET /export sets it, read before the page, so a reader whose cursor
// reaches it after applying the page has everything the directory held when
// the request arrived.
const SeqHeader = "X-Registry-Seq"

// Handle returns operations as JSON Lines with cursor-based pagination. Each
// line carries its seq; pass the last one back as ?after= for the next page.
func (h *ExportHandler) Handle(c *fiber.Ctx) error {
	afterStr := c.Query("after", "0")
	after, err := strconv.ParseInt(afterStr, 10, 64)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid 'after' parameter",
		})
	}

	limitStr := c.Query("limit", strconv.Itoa(h.pageSize))
	limit, err := strconv.Atoi(limitStr)
	if err != nil || limit <= 0 || limit > h.pageSize {
		limit = h.pageSize
	}

	// Read the head before the page. Commit order is seq order, so every seq
	// up to head is already visible to the page query that follows.
	head, err := h.store.HeadSeq(c.Context())
	if err != nil {
		h.log.Error().Err(err).Msg("Failed to read the head seq")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "internal error",
		})
	}

	records, err := h.store.Export(c.Context(), after, limit)
	if err != nil {
		h.log.Error().Err(err).Int64("after", after).Msg("Failed to export operations")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "internal error",
		})
	}

	// Return as JSON Lines (application/jsonl).
	c.Set("Content-Type", "application/jsonl")
	c.Set(SeqHeader, strconv.FormatInt(head, 10))

	for _, rec := range records {
		entry := store.ExportRecord{
			Seq:       rec.Seq,
			DID:       rec.DID,
			CID:       rec.CID,
			Operation: rec.Operation,
			CreatedAt: rec.CreatedAt.UTC().Format(time.RFC3339Nano),
		}

		line, err := json.Marshal(entry)
		if err != nil {
			h.log.Error().Err(err).Int64("seq", rec.Seq).Msg("Failed to marshal export record")
			continue
		}

		_, _ = c.Write(line)
		_, _ = c.Write([]byte("\n"))
	}

	return nil
}
