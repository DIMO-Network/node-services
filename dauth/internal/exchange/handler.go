// Package exchange is dauth's /exchange surface (design spec §11.1, plan §5):
// a caller holding an identity token and a DPoP key names a delegation, a
// vehicle and the abilities it wants; dauth asks the org host whether that
// caller may exercise that delegation (plan §1 decision A: dauth
// authenticates, the org host authorizes) and mints a DPoP-bound access token
// carrying the coverage the host computed.
package exchange

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/dauth/internal/keyset"
	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

// Request is the body of POST /exchange.
type Request struct {
	// Grant is the at:// URI of the delegation the caller is exercising. Empty
	// asks for the vehicle as its controller, or as a member of an org that
	// controls it: a controller's root is implicit (spec §7), so there is no
	// record to name.
	Grant string `json:"grant,omitempty"`
	// Vehicle is the vehicle DID the token is for.
	Vehicle string `json:"vehicle,omitempty"`
	// Tag, in place of Vehicle, asks for one token for every vehicle in the
	// tag the delegation at Grant is over: the at:// URI of that tag. The token
	// names the tag and the delegation and no vehicle; the data service works
	// out which vehicles are in the tag, and over what times, when it is used.
	// Only abilities that read data are carried.
	Tag string `json:"tag,omitempty"`
	// Abilities are the abilities asked for; the token carries the subset the
	// host covers.
	Abilities []string `json:"abilities"`
	// Audience optionally narrows aud; every value must be in the configured
	// audience list.
	Audience []string `json:"audience,omitempty"`
	// ClientAssertion identifies the app the caller is using: a short JWT the
	// app signs with its own DID's key, addressed to this exchange and bound to
	// the caller's DPoP key (see AssertionVerifier). Its iss is what the host
	// checks a delegation's clientAllowlist against. Without one no client is
	// claimed, and a delegation with an allowlist refuses.
	ClientAssertion string `json:"client_assertion,omitempty"`
}

// Response is the body of a successful exchange.
type Response struct {
	Token     string    `json:"token"`
	TokenType string    `json:"token_type"`
	ExpiresIn int       `json:"expires_in"`
	ExpiresAt time.Time `json:"expires_at"`
}

type errorResponse struct {
	Error            string   `json:"error"`
	ErrorDescription string   `json:"error_description"`
	Suspended        []string `json:"suspended,omitempty"`
}

// ProofVerifier checks a DPoP proof and returns the thumbprint of the key that
// made it. did-directory's *dpop.Verifier is one.
type ProofVerifier interface {
	Verify(proof, method, requestURL, accessToken string) (string, error)
}

// Handler serves the exchange.
type Handler struct {
	Config Config
	Keys   *keyset.KeySet
	// Host answers /authorize.
	Host Authorizer
	// Assertions verifies client assertions; the caller's own identity token
	// was verified by the middleware.
	Assertions *AssertionVerifier
	// DPoP verifies proofs; ExchangeURL is the htu a proof must name.
	DPoP        ProofVerifier
	ExchangeURL string
	Log         zerolog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// ServeHTTP handles POST /exchange. The identity middleware has already put
// the caller's DID in the context.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	who, ok := CallerFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_token", "no authenticated caller")
		return
	}

	// The DPoP proof binds the token to a key only the caller holds (spec
	// §11.1: tokens are always DPoP-bound). It is checked before the body so
	// a proof-less request costs nothing downstream.
	proof := r.Header.Get(dpop.HeaderName)
	if proof == "" {
		writeError(w, http.StatusBadRequest, "invalid_dpop_proof", "a DPoP proof header is required")
		return
	}
	jkt, err := h.DPoP.Verify(proof, http.MethodPost, h.ExchangeURL, who.Token)
	if err != nil {
		h.proofFailed(w, err)
		return
	}
	// One key from sign-in to data: the proof must come from the key the
	// identity token is bound to, so the access token is bound to it too and
	// a copied identity token mints nothing.
	if jkt != who.JKT {
		writeError(w, http.StatusUnauthorized, "invalid_token", "the DPoP proof is not from the key the identity token is bound to")
		return
	}
	caller := who.DID

	var req Request
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "could not parse request body")
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	for _, aud := range req.Audience {
		if !slices.Contains(h.Config.Audience, aud) {
			writeError(w, http.StatusBadRequest, "invalid_request", "requested audience is not allowed")
			return
		}
	}

	// dauth vouches for nothing more than that the app holds its key and
	// signed for this request; whether the delegation admits that app is the
	// host's call.
	var clientID string
	if req.ClientAssertion != "" {
		did, err := h.Assertions.Verify(r.Context(), req.ClientAssertion, jkt)
		switch {
		case errors.Is(err, ErrAssertionKeys):
			h.Log.Warn().Err(err).Msg("resolving the app's keys")
			writeError(w, http.StatusServiceUnavailable, "server_error", "could not resolve the app's DID, retry shortly")
			return
		case err != nil:
			writeError(w, http.StatusUnauthorized, "invalid_client", err.Error())
			return
		}
		if did == caller {
			writeError(w, http.StatusBadRequest, "invalid_client", "client_assertion must identify an app, not the caller")
			return
		}
		clientID = did
	}

	cov, err := h.Host.Authorize(r.Context(), AuthorizeRequest{
		URI: req.Grant, Caller: caller, ClientID: clientID, Vehicle: req.Vehicle, Abilities: req.Abilities, Tag: req.Tag,
	})
	if err != nil {
		var refusal *Refusal
		var busy *BusyError
		switch {
		case errors.As(err, &refusal):
			h.Log.Info().Str("caller", caller).Str("grant", req.Grant).Str("vehicle", req.Vehicle).Str("code", refusal.Code).Msg("exchange refused")
			status := http.StatusForbidden
			if refusal.Status == http.StatusNotFound || refusal.Status == http.StatusBadRequest {
				status = refusal.Status
			}
			writeJSON(w, status, errorResponse{Error: refusal.Code, ErrorDescription: refusal.Message, Suspended: refusal.Suspended})
		case errors.As(err, &busy):
			h.Log.Warn().Err(err).Msg("org host is limiting this dauth")
			w.Header().Set("Retry-After", strconv.Itoa(busy.RetryAfter))
			writeError(w, http.StatusServiceUnavailable, "server_error", "the org host is busy, retry shortly")
		case errors.Is(err, ErrNotAccepted):
			h.Log.Error().Err(err).Str("grant", req.Grant).Msg("org host does not accept this dauth's tokens")
			writeError(w, http.StatusBadGateway, "server_error", "the org host does not accept this node: it may not be registered there yet, or no longer be")
		case errors.Is(err, ErrOrgHost):
			h.Log.Error().Err(err).Str("grant", req.Grant).Msg("org host unavailable")
			writeError(w, http.StatusBadGateway, "server_error", "the org host could not be reached, retry shortly")
		default:
			h.Log.Error().Err(err).Str("grant", req.Grant).Msg("authorize failed")
			writeError(w, http.StatusInternalServerError, "server_error", "could not authorize")
		}
		return
	}

	if req.Tag != "" {
		h.issueTag(w, req, cov, caller, clientID, jkt)
		return
	}

	// The token carries what was asked for, of what the host covers, and never
	// more: a host answering for another vehicle or with abilities nobody
	// requested is not believed.
	if cov.Vehicle != req.Vehicle {
		h.Log.Error().Str("grant", req.Grant).Str("asked", req.Vehicle).Str("answered", cov.Vehicle).Msg("org host answered for another vehicle")
		writeError(w, http.StatusBadGateway, "server_error", "the org host answered for another vehicle")
		return
	}
	cov = cov.restrictTo(req.Abilities)
	if err := cov.checkEvents(); err != nil {
		// A scope the token could not carry faithfully is not dropped to mint a
		// wider token, nor passed on for the data service to guess at.
		h.Log.Error().Err(err).Str("grant", req.Grant).Msg("org host answered with an event scope the token cannot carry")
		writeError(w, http.StatusBadGateway, "server_error", "the org host answered with an event scope that cannot be honoured")
		return
	}
	grants := grantsFor(cov)
	if len(grants) == 0 {
		// The host answers 403 for empty coverage; this is belt and braces.
		writeError(w, http.StatusForbidden, "not_covered", "the delegation covers none of the requested abilities")
		return
	}
	ttl, lifetime := h.Config.HistoricalTTL, "history"
	if len(cov.Live) > 0 {
		ttl, lifetime = h.Config.LiveTTL, "live"
	}
	now := h.now().UTC()
	exp := now.Add(ttl)
	aud := h.Config.Audience
	if len(req.Audience) > 0 {
		aud = req.Audience
	}
	claims := tokenclaims.Token{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    h.Config.Issuer,
			Subject:   caller,
			Audience:  jwt.ClaimStrings(aud),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
			ID:        uuid.NewString(),
		},
		Confirmation: &tokenclaims.Confirmation{JKT: jkt},
		Grants:       grants,
	}
	signed, err := h.Keys.Sign(claims)
	if err != nil {
		h.Log.Error().Err(err).Msg("signing access token")
		writeError(w, http.StatusInternalServerError, "server_error", "could not issue token")
		return
	}

	log := h.Log.Info().Str("caller", caller).Str("grant", req.Grant).Str("vehicle", req.Vehicle).
		Strs("abilities", req.Abilities).Str("jkt", jkt).Time("exp", exp)
	if clientID != "" {
		log = log.Str("client", clientID)
	}
	if cov.RecoveryUsed {
		// The one operation that overrides somebody's custody (spec §12.2).
		log = log.Bool("recoveryUsed", true)
	}
	log.Msg("access token issued")
	exchangeTokens.WithLabelValues(lifetime).Inc()
	writeJSON(w, http.StatusOK, Response{Token: signed, TokenType: dpop.TokenType, ExpiresIn: int(ttl.Seconds()), ExpiresAt: exp})
}

// issueTag mints the token for a request that named a tag. It carries one tag
// grant: the delegation, the tag, the app the caller proved it was using, and
// the abilities that read data, of those asked for, which the host says the
// delegation gives. A host answering for another tag, or with an ability
// nobody asked for, is not believed.
//
// The token names no vehicle and so carries no window or era: the data service
// asks the host about each vehicle when it is read. It lasts as long as a
// history token, since nothing in it goes stale: a vehicle that leaves the tag,
// and a delegation that is revoked, are refused at the next read.
func (h *Handler) issueTag(w http.ResponseWriter, req Request, cov *Coverage, caller, clientID, jkt string) {
	if cov.Tag != req.Tag {
		h.Log.Error().Str("grant", req.Grant).Str("asked", req.Tag).Str("answered", cov.Tag).Msg("org host answered for another tag")
		writeError(w, http.StatusBadGateway, "server_error", "the org host answered for another tag")
		return
	}
	var abilities []string
	for _, a := range cov.Abilities {
		if slices.Contains(req.Abilities, a) && tokenclaims.IsHistorical(a) && !slices.Contains(abilities, a) {
			abilities = append(abilities, a)
		}
	}
	if len(abilities) == 0 {
		writeError(w, http.StatusForbidden, "not_covered", "the delegation gives none of the requested abilities over the tag")
		return
	}
	sort.Strings(abilities)
	ttl := h.Config.HistoricalTTL
	now := h.now().UTC()
	exp := now.Add(ttl)
	aud := h.Config.Audience
	if len(req.Audience) > 0 {
		aud = req.Audience
	}
	claims := tokenclaims.Token{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    h.Config.Issuer,
			Subject:   caller,
			Audience:  jwt.ClaimStrings(aud),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
			ID:        uuid.NewString(),
		},
		Confirmation: &tokenclaims.Confirmation{JKT: jkt},
		Grants:       []tokenclaims.Grant{{Tag: req.Tag, Delegation: req.Grant, Client: clientID, Abilities: abilities}},
	}
	signed, err := h.Keys.Sign(claims)
	if err != nil {
		h.Log.Error().Err(err).Msg("signing access token")
		writeError(w, http.StatusInternalServerError, "server_error", "could not issue token")
		return
	}
	log := h.Log.Info().Str("caller", caller).Str("grant", req.Grant).Str("tag", req.Tag).
		Strs("abilities", abilities).Str("jkt", jkt).Time("exp", exp)
	if clientID != "" {
		log = log.Str("client", clientID)
	}
	log.Msg("tag access token issued")
	exchangeTokens.WithLabelValues("tag").Inc()
	writeJSON(w, http.StatusOK, Response{Token: signed, TokenType: dpop.TokenType, ExpiresIn: int(ttl.Seconds()), ExpiresAt: exp})
}

func (r *Request) validate() error {
	if r.Grant != "" && !strings.HasPrefix(r.Grant, "at://") {
		return errors.New("grant must be an at:// record URI")
	}
	switch {
	case r.Tag != "" && r.Vehicle != "":
		return errors.New("a request names a vehicle or a tag, not both")
	case r.Tag != "" && (!strings.HasPrefix(r.Tag, "at://") || len(r.Tag) == len("at://")):
		return errors.New("tag must be an at:// record URI")
	case r.Tag != "" && r.Grant == "":
		return errors.New("a tag is asked for under a delegation: grant is required")
	case r.Tag == "" && !isDID(r.Vehicle):
		return errors.New("vehicle must be a DID")
	}
	if len(r.Abilities) == 0 {
		return errors.New("abilities must not be empty")
	}
	if slices.Contains(r.Abilities, "") {
		return errors.New("abilities must not contain an empty string")
	}
	return nil
}

// restrictTo returns the coverage narrowed to the requested abilities.
func (c *Coverage) restrictTo(abilities []string) *Coverage {
	out := *c
	out.Historical = map[string]tokenclaims.Windows{}
	for a, ws := range c.Historical {
		if slices.Contains(abilities, a) {
			out.Historical[a] = ws
		}
	}
	out.Live = nil
	for _, a := range c.Live {
		if slices.Contains(abilities, a) {
			out.Live = append(out.Live, a)
		}
	}
	return &out
}

// checkEvents refuses coverage whose event scope the token cannot carry: one
// that is malformed, or one beside an ability no event scope narrows. The host
// writes neither (a scoped delegation holds only abilities that read cloud
// events), so either is a host this issuer should not sign for.
func (c *Coverage) checkEvents() error {
	if c.Events == nil {
		return nil
	}
	if err := c.Events.Validate(); err != nil {
		return fmt.Errorf("event scope: %w", err)
	}
	for a := range c.Historical {
		if !tokenclaims.ReadsCloudEvents(a) {
			return fmt.Errorf("event scope beside %s, which it cannot narrow", a)
		}
	}
	if len(c.Live) > 0 {
		return fmt.Errorf("event scope beside live abilities %v, which it cannot narrow", c.Live)
	}
	return nil
}

// grantsFor turns coverage into token grants: one for the live abilities,
// with no windows, and one per distinct window set for the historical ones,
// so the token stays a flat list of what may be read when. Suspended
// abilities are held but not usable now and are left out. The coverage's
// event scope, when it has one, goes on every grant: checkEvents has made
// sure each ability is one it narrows.
func grantsFor(cov *Coverage) []tokenclaims.Grant {
	var grants []tokenclaims.Grant
	byWindows := map[string][]string{}
	for ability, ws := range cov.Historical {
		if len(ws) == 0 {
			continue
		}
		key, _ := json.Marshal(ws)
		byWindows[string(key)] = append(byWindows[string(key)], ability)
	}
	for _, abilities := range byWindows {
		sort.Strings(abilities)
		grants = append(grants, tokenclaims.Grant{
			Subject: cov.Vehicle, Abilities: abilities, Windows: cov.Historical[abilities[0]], Chain: cov.Chain, Era: cov.Era,
			Events: cov.Events,
		})
	}
	// Earliest window first, a bounded window before an unbounded one that
	// starts at the same time, then by ability, so the same coverage always
	// mints the same token.
	sort.Slice(grants, func(i, j int) bool {
		a, b := grants[i].Windows[0], grants[j].Windows[0]
		if c := compareTimes(a.Start, b.Start, true); c != 0 {
			return c < 0
		}
		if c := compareTimes(a.End, b.End, false); c != 0 {
			return c < 0
		}
		return grants[i].Abilities[0] < grants[j].Abilities[0]
	})
	if len(cov.Live) > 0 {
		live := slices.Clone(cov.Live)
		sort.Strings(live)
		grants = append(grants, tokenclaims.Grant{Subject: cov.Vehicle, Abilities: live, Chain: cov.Chain, Era: cov.Era})
	}
	return grants
}

// compareTimes orders two optional times; nil is the earliest when nilFirst
// (an unbounded start) and the latest otherwise (an unbounded end).
func compareTimes(a, b *time.Time, nilFirst bool) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		if nilFirst {
			return -1
		}
		return 1
	case b == nil:
		if nilFirst {
			return 1
		}
		return -1
	default:
		return a.Compare(*b)
	}
}

// proofFailed answers a DPoP Verify error. Every proof failure wraps
// dpop.ErrInvalid and is 400 invalid_dpop_proof. Any other error means the
// proof could not be checked, not that it is bad, so it is a retryable 503.
// With the did-directory dauth pins today every Verify error wraps
// ErrInvalid; dpop.ErrReplayCacheFull, which does not, arrives with the
// did-directory bump, and a full replay cache then lands here with no further
// change.
func (h *Handler) proofFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, dpop.ErrInvalid) {
		writeError(w, http.StatusBadRequest, "invalid_dpop_proof", err.Error())
		return
	}
	h.Log.Warn().Err(err).Msg("checking the DPoP proof")
	writeError(w, http.StatusServiceUnavailable, "server_error", "could not check the DPoP proof, retry shortly")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError emits an OAuth-style error body. Every 503 on this surface (the
// directory for the app's DID, a DPoP proof that could not be checked) is
// retryable, so each says when to retry: Retry-After: 1 unless the caller set
// one.
func writeError(w http.ResponseWriter, status int, code, description string) {
	if status == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "1")
	}
	writeJSON(w, status, errorResponse{Error: code, ErrorDescription: description})
}
