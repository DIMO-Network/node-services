package handlers

import (
	"errors"
	"fmt"
	"slices"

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
	if reason := CannotWrite(err); reason != nil {
		// That answer says that nothing was stored. The operation may have been sent twice
		// on the way here, though, and another process may have stored it. So the head comes
		// first, as it does in AppendAfter.
		_, head, exists, herr := h.store.Head(ctx, didParam)
		if herr != nil {
			h.log.Error().Err(herr).Str("did", didParam).Msg("Failed to read the DID's head")
			return internalError(c)
		}
		if exists && (op.Prev == nil || *op.Prev != head) {
			return conflict(c, op.Prev == nil, head)
		}
		return h.cannotWrite(c, didParam, reason, err)
	}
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
		if reason := CannotWrite(err); reason != nil {
			return h.cannotWrite(c, didParam, reason, err)
		}
		if store.IsHeadChanged(err) {
			return h.lostRace(c, didParam, acc.Genesis)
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

// noWrites are the reasons for which the registry takes no write now, or none of one
// kind. Nothing is stored then.
var noWrites = []error{store.ErrWriteGate, store.ErrClassicalFrozen, store.ErrClockSkew, store.ErrReceiptKeyNotInForce, store.ErrEntriesUnfit}

// CannotWrite returns the reason in err for which the registry takes no write
// now, or this kind of write, and nil if err is something else. An answer shows
// the reason alone: what err adds to it is for the log.
func CannotWrite(err error) error {
	for _, reason := range noWrites {
		if errors.Is(err, reason) {
			return reason
		}
	}
	return nil
}

// SaysCannotWrite reports whether text, the error in the body of a 503, is one of
// CannotWrite's reasons. Then the registry has answered, and stored nothing. A 503 with
// another text can come from something in between.
func SaysCannotWrite(text string) bool {
	return slices.ContainsFunc(noWrites, func(reason error) bool { return reason.Error() == text })
}

// cannotWrite is the 503 for an operation that is not stored for reason, which came
// from err.
func (h *SubmitHandler) cannotWrite(c *fiber.Ctx, didStr string, reason, err error) error {
	h.log.Error().Err(err).Str("did", didStr).Msg("The registry cannot write: operation answered 503")
	c.Set(fiber.HeaderRetryAfter, retryAfterSeconds)
	return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": reason.Error()})
}

// lostRace is the 409 for an operation that another one overtook between the checks and
// the append. It names the head as it is now: the one that this operation was checked
// against is its own prev, and a client that built on that would lose again.
func (h *SubmitHandler) lostRace(c *fiber.Ctx, didStr string, genesis bool) error {
	_, head, _, err := h.store.Head(c.Context(), didStr)
	if err != nil {
		h.log.Error().Err(err).Str("did", didStr).Msg("Failed to read the head that another operation set")
	}
	return conflict(c, genesis, head)
}

// conflict is the 409 for an operation that does not follow head, the DID's latest one. A
// head that could not be read is "" and is left out: the refusal holds without it.
func conflict(c *fiber.Ctx, genesis bool, head string) error {
	body := fiber.Map{"error": "prev CID does not match current head"}
	if genesis {
		body["error"] = "DID already exists"
	}
	if head != "" {
		body["expected"] = head
	}
	return c.Status(fiber.StatusConflict).JSON(body)
}
