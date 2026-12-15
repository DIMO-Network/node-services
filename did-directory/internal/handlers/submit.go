package handlers

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// SubmitHandler handles POST /:did for submitting new operations.
type SubmitHandler struct {
	store     store.Store
	validator *Validator
	log       zerolog.Logger
}

// NewSubmitHandler creates a new SubmitHandler. maxOps is the most operations
// one DID's log may hold (MAX_OPERATIONS_PER_DID); zero or less means
// config.DefaultMaxOperationsPerDID.
func NewSubmitHandler(s store.Store, maxOps int, log zerolog.Logger) *SubmitHandler {
	return &SubmitHandler{
		store:     s,
		validator: NewValidator(s, maxOps),
		log:       log.With().Str("handler", "submit").Logger(),
	}
}

// Handle processes a submitted DID operation (create or update).
func (h *SubmitHandler) Handle(c *fiber.Ctx) error {
	didParam := c.Params("did")

	var op did.Operation
	if err := json.Unmarshal(c.Body(), &op); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": fmt.Sprintf("invalid operation JSON: %v", err),
		})
	}

	ctx := c.Context()

	acc, err := h.validator.CheckSubmission(ctx, didParam, &op, time.Now().UTC())
	if rej, ok := IsRejection(err); ok {
		return c.Status(rej.Status).JSON(rej.Body)
	}
	if err != nil {
		h.log.Error().Err(err).Str("did", didParam).Msg("Failed to check operation")
		return internalError(c)
	}

	// Store the operation, but only if the head is still the one validated
	// against. Every check — the prev, the signature against its rotation
	// keys, the count, the transition — was decided from that head, and a
	// concurrent writer may have moved on since. The store enforces that, so
	// it does not rest on the checks alone. A genesis lands only while the log
	// is still empty.
	seq, err := h.store.AppendAfter(ctx, didParam, acc.ExpectedHead, acc.CID, &op)
	if err != nil {
		if store.IsHeadChanged(err) {
			if acc.Genesis {
				return c.Status(fiber.StatusConflict).JSON(fiber.Map{
					"error": "DID already exists",
				})
			}
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":    "prev CID does not match current head",
				"expected": acc.ExpectedHead,
			})
		}
		h.log.Error().Err(err).Str("did", didParam).Msg("Failed to store operation")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "failed to store operation",
		})
	}

	if acc.Genesis {
		h.log.Info().Str("did", didParam).Str("cid", acc.CID).Int64("seq", seq).Msg("DID created")
	} else {
		h.log.Info().
			Str("did", didParam).
			Str("cid", acc.CID).
			Int64("seq", seq).
			Str("type", op.Type).
			Msg("DID updated")
	}

	return c.Status(fiber.StatusOK).JSON(fiber.Map{
		"did": didParam,
		"cid": acc.CID,
		"seq": seq,
	})
}
