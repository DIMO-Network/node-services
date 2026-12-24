package handlers

import (
	"errors"
	"fmt"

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

// NewSubmitHandler creates a new SubmitHandler. network and maxOps are
// NewValidator's.
func NewSubmitHandler(s store.Store, network string, maxOps int, log zerolog.Logger) *SubmitHandler {
	return &SubmitHandler{
		store:     s,
		validator: NewValidator(s, network, maxOps),
		log:       log.With().Str("handler", "submit").Logger(),
	}
}

// Handle processes a submitted DID operation (create or update).
func (h *SubmitHandler) Handle(c *fiber.Ctx) error {
	didParam := c.Params("did")

	op, err := did.DecodeOperation(c.Body())
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": fmt.Sprintf("invalid operation JSON: %v", err),
		})
	}

	ctx := c.Context()

	// The time and the sunset are provisional. The store runs what depends on
	// them again when it stamps the operation, which costs little; the checks
	// here cost more, and nothing is locked while they run.
	now, err := h.store.Now(ctx)
	if err != nil {
		h.log.Error().Err(err).Str("did", didParam).Msg("Failed to read the store's clock")
		return internalError(c)
	}
	registry, err := h.store.Registry(ctx)
	if err != nil {
		h.log.Error().Err(err).Str("did", didParam).Msg("Failed to read the registry's entries")
		return internalError(c)
	}
	acc, err := h.validator.CheckSubmission(ctx, didParam, op, now, registry.Sunset())
	if rej, ok := IsRejection(err); ok {
		return c.Status(rej.Status).JSON(rej.Body)
	}
	if err != nil {
		h.log.Error().Err(err).Str("did", didParam).Msg("Failed to check operation")
		return internalError(c)
	}

	// Store the operation, but only if the head is still the one validated
	// against. Every check (the prev, the signature against its rotation keys
	// or commitments, the count, the transition) was decided from that head,
	// and a concurrent writer may have moved on since. The store enforces that,
	// so it does not rest on the checks alone. A genesis lands only while the
	// log is still empty.
	rec, err := h.store.AppendAfter(ctx, acc.Request(didParam, op))
	if err != nil {
		var refused *store.Refused
		if errors.As(err, &refused) {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": refused.Error()})
		}
		if reason := cannotWrite(err); reason != nil {
			h.log.Error().Err(err).Str("did", didParam).Msg("The registry cannot write: operation answered 503")
			c.Set(fiber.HeaderRetryAfter, retryAfterSeconds)
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": reason.Error()})
		}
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
		h.log.Info().Str("did", didParam).Str("cid", acc.CID).Int64("seq", rec.Seq).Msg("DID created")
	} else {
		h.log.Info().
			Str("did", didParam).
			Str("cid", acc.CID).
			Int64("seq", rec.Seq).
			Str("type", op.Type).
			Msg("DID updated")
	}

	return c.Status(fiber.StatusOK).JSON(fiber.Map{
		"did":       didParam,
		"cid":       acc.CID,
		"seq":       rec.Seq,
		"createdAt": did.FormatCreatedAt(rec.CreatedAt),
	})
}

// retryAfterSeconds is what a client is told when the registry cannot write.
// Each reason for that waits for an operator or a rollout.
const retryAfterSeconds = "5"

// cannotWrite returns the reason in err for which the registry takes no write
// now, or this kind of write, and nil if err is something else. The answer shows
// the reason alone: what err adds to it is for the log.
func cannotWrite(err error) error {
	for _, reason := range []error{store.ErrWriteGate, store.ErrClassicalFrozen, store.ErrClockSkew, store.ErrReceiptKeyNotInForce} {
		if errors.Is(err, reason) {
			return reason
		}
	}
	return nil
}
