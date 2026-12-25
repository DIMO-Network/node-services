package orghost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// The issuer registry's admin routes. node-control registers each customer
// node's dauth here when it provisions the node and removes it when it retires
// it, and reads the list to put right whatever drifted, as after a restore of
// this host's database. Every change is one audit line.

// issuerBody is the body of PUT /admin/issuers/{nodeId}. The path names the
// node.
type issuerBody struct {
	DauthIssuer string   `json:"dauthIssuer"`
	JWKSURL     string   `json:"jwksURL"`
	IssuerDIDs  []string `json:"issuerDIDs"`
}

const errNotIssuerAdmin = "only a configured issuer admin may change the issuer registry"

// audit adds an issuer registry audit line's fields to e.
func audit(e *zerolog.Event, c *fiber.Ctx, action, nodeID string) *zerolog.Event {
	return e.Str("audit", "issuer_registry").Str("action", action).Str("node", logName(nodeID)).Str("by", logName(caller(c)))
}

// listIssuers returns every stored registration, from the database: what the
// registry is, not what this replica last loaded.
func (s *Server) listIssuers(c *fiber.Ctx) error {
	if !s.issuerAdmins[caller(c)] {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": errNotIssuerAdmin})
	}
	regs, err := s.registry.List(c.Context())
	if err != nil {
		return s.fail(c, err)
	}
	return c.JSON(regs)
}

// putIssuer registers a node, or replaces its registration. A refusal is
// logged too: it may be a node claiming another's DID.
func (s *Server) putIssuer(c *fiber.Ctx) error {
	nodeID := strings.Clone(c.Params("nodeId"))
	refused := func(code string, err error) {
		line := audit(s.log.Warn(), c, "put_refused", nodeID).Str("code", code)
		if err != nil {
			line = line.Str("error", logErr(err))
		}
		line.Msg("issuer registration refused")
	}
	if !s.issuerAdmins[caller(c)] {
		refused("forbidden", nil)
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": errNotIssuerAdmin})
	}
	var body issuerBody
	if err := json.Unmarshal(c.Body(), &body); err != nil {
		refused("invalid", err)
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": fmt.Sprintf("invalid JSON: %v", err)})
	}
	reg := store.IssuerRegistration{
		NodeID: nodeID, DauthIssuer: body.DauthIssuer, JWKSURL: body.JWKSURL, IssuerDIDs: body.IssuerDIDs,
		UpdatedBy: caller(c),
		// To the microsecond, as the database keeps it, so the answer is what
		// is stored.
		UpdatedAt: s.repo.now().UTC().Truncate(time.Microsecond),
	}
	prev, err := s.registerIssuer(c, reg)
	switch {
	case err == nil:
	case errors.Is(err, errDIDUnnamed):
		refused(codeDIDUnnamed, err)
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error(), "code": codeDIDUnnamed})
	case errors.Is(err, errNoDocuments):
		// Without Retry-After: the next node's registration may well go through.
		s.log.Warn().Str("error", logErr(err)).Str("node", logName(nodeID)).Msg("issuer registration: could not read a DID's document")
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error": "could not read the documents of the issuer DIDs, retry shortly", "code": "temporarily_unavailable",
		})
	case errors.Is(err, ErrInvalid):
		refused("invalid", err)
		return s.fail(c, err)
	case errors.Is(err, store.ErrIssuerTaken):
		refused(codeIssuerTaken, err)
		return s.fail(c, err)
	case errors.Is(err, store.ErrDIDTaken):
		refused(codeDIDTaken, err)
		return s.fail(c, err)
	default:
		return s.fail(c, err)
	}
	if prev != nil && prev.Same(reg) {
		reg = *prev
	}
	line := audit(s.log.Info(), c, "put", nodeID).
		Str("dauth_issuer", logName(reg.DauthIssuer)).Str("jwks_url", logName(reg.JWKSURL)).Strs("issuer_dids", logNames(reg.IssuerDIDs))
	if prev != nil {
		line = line.Str("prev_dauth_issuer", logName(prev.DauthIssuer)).Str("prev_jwks_url", logName(prev.JWKSURL)).Strs("prev_issuer_dids", logNames(prev.IssuerDIDs))
	}
	line.Msg("issuer registered")
	return c.JSON(reg)
}

// registerIssuer checks reg and stores it. A node may assert neither an
// operator's DID nor one that already speaks for somebody else: another node
// (the store's check) or a service configured in ISSUER_DIDS. Nor one that
// doesn't say itself that it is the node's (namesNode).
func (s *Server) registerIssuer(c *fiber.Ctx, reg store.IssuerRegistration) (*store.IssuerRegistration, error) {
	if err := ValidateRegistration(reg, s.staticIssuer, s.reserved); err != nil {
		return nil, err
	}
	for _, d := range reg.IssuerDIDs {
		if d != store.SharedIssuerDID && s.issuers[d] {
			return nil, configuredDIDError{did: d}
		}
	}
	if err := s.namesNode(c.Context(), reg); err != nil {
		return nil, err
	}
	return s.registry.Put(c.Context(), reg)
}

var (
	// errDIDUnnamed refuses a DID whose document doesn't name the node.
	errDIDUnnamed = errors.New("issuer DID does not name the node")
	// errNoDocuments means that the directory could not be asked.
	errNoDocuments = errors.New("no DID document")
)

// documentsTimeout bounds the reads of one registration's documents, so that the
// answer is there before the caller gives up.
const documentsTimeout = 8 * time.Second

// namesNode checks that each of reg's DIDs, but the one all nodes share, has an
// alias beside the node's dauth in its document: din.H for https://dauth.H/signin.
// A node makes its services' DIDs so, and only the DID's key can write it: the DID
// itself says whose it is, not whoever reports it first.
//
// What is registered for the same issuer was checked then, and is not read again: a
// registration sent again needs no directory. Nothing else is remembered, so a
// document that is put right counts at the next try.
func (s *Server) namesNode(ctx context.Context, reg store.IssuerRegistration) error {
	issuer, err := url.Parse(reg.DauthIssuer)
	if err != nil {
		return fmt.Errorf("%w: dauthIssuer: %w", ErrInvalid, err)
	}
	_, host, _ := strings.Cut(issuer.Hostname(), ".")
	have, _ := s.registry.Lookup(reg.DauthIssuer)
	ctx, cancel := context.WithTimeout(ctx, documentsTimeout)
	defer cancel()
	for _, d := range reg.IssuerDIDs {
		if d == store.SharedIssuerDID || slices.Contains(have.IssuerDIDs, d) {
			continue
		}
		aliases, err := s.aliases(ctx, d)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(aliases, func(a string) bool {
			label, parent, _ := strings.Cut(a, ".")
			return host != "" && parent == host && nodeIDRE.MatchString(label)
		}) {
			return fmt.Errorf("%w: the document of %s has no alias <service>.%s", errDIDUnnamed, d, host)
		}
	}
	return nil
}

// aliases returns what d's document says it is also known as: nothing for a DID
// that the directory doesn't have, or has deactivated.
func (s *Server) aliases(ctx context.Context, d string) ([]string, error) {
	if s.documents == nil {
		return nil, fmt.Errorf("%w: no document source is configured", errNoDocuments)
	}
	doc, err := s.documents.ResolveLatest(ctx, d)
	var status *client.StatusError
	switch {
	case errors.Is(err, client.ErrNotFound), errors.Is(err, client.ErrGone),
		errors.As(err, &status) && status.Status == http.StatusBadRequest: // no DID that a directory could have
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("%w: %s: %w", errNoDocuments, d, err)
	}
	return doc.AlsoKnownAs, nil
}

// configuredDIDError is store.ErrDIDTaken for a DID in ISSUER_DIDS.
type configuredDIDError struct{ did string }

func (e configuredDIDError) Error() string {
	return fmt.Sprintf("issuer DID %s belongs to a configured issuer", e.did)
}

func (e configuredDIDError) Is(target error) bool { return target == store.ErrDIDTaken }

// deleteIssuer removes a node's registration. It answers 204 whether or not
// there was one, so a retire step can be retried.
func (s *Server) deleteIssuer(c *fiber.Ctx) error {
	if !s.issuerAdmins[caller(c)] {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": errNotIssuerAdmin})
	}
	nodeID := strings.Clone(c.Params("nodeId"))
	if err := validNodeID(nodeID); err != nil {
		return s.fail(c, err)
	}
	old, err := s.registry.Delete(c.Context(), nodeID)
	if err != nil {
		return s.fail(c, err)
	}
	if old != nil {
		audit(s.log.Info(), c, "delete", nodeID).
			Str("dauth_issuer", logName(old.DauthIssuer)).Str("jwks_url", logName(old.JWKSURL)).Strs("issuer_dids", logNames(old.IssuerDIDs)).
			Msg("issuer removed")
	}
	return c.SendStatus(fiber.StatusNoContent)
}
