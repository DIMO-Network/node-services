package exchange

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/internal/httpmw"
)

// AuthorizeRequest is the body of the org host's POST /authorize (plan §3.3).
type AuthorizeRequest struct {
	URI       string   `json:"uri"`
	Caller    string   `json:"caller"`
	ClientID  string   `json:"clientId,omitempty"`
	Vehicle   string   `json:"vehicle,omitempty"`
	Abilities []string `json:"abilities"`
	// Tag, in place of Vehicle, asks whether the caller may exercise the
	// delegation over the whole tag it covers.
	Tag string `json:"tag,omitempty"`
}

// Coverage is the host's answer: delegation.Coverage plus the time it was
// evaluated at. Historical windows decode straight into token windows, since
// both are [start|null, end|null] pairs.
type Coverage struct {
	Vehicle      string                         `json:"vehicle"`
	Historical   map[string]tokenclaims.Windows `json:"historical"`
	Live         []string                       `json:"live"`
	Suspended    []string                       `json:"suspended"`
	RecoveryUsed bool                           `json:"recoveryUsed"`
	Chain        []string                       `json:"chain"`
	// Era is the vehicle's control era the host evaluated in; nil when the
	// host did not say. Era 0 is the genesis era.
	Era *uint64   `json:"era,omitempty"`
	At  time.Time `json:"at"`
	// Events is the delegation's event scope: the historical abilities read
	// only the cloud events it admits. Nil is every event. It decodes straight
	// into the token's scope, since both are {types, sources, ids}.
	Events *tokenclaims.EventScope `json:"events,omitempty"`
	// Tag and Abilities are the answer to a request that named a tag: the tag
	// the delegation is over and the abilities, of those asked for, it gives
	// there. The fields above are then empty: they are one vehicle's.
	Tag       string   `json:"tag,omitempty"`
	Abilities []string `json:"abilities,omitempty"`
}

// Refusal is the host declining to authorize: a 403 with a code naming the
// evaluator's error, a 404 for a delegation the host does not hold, or a 400
// for a request the host could not read, such as a grant URI it cannot parse.
type Refusal struct {
	Status    int
	Code      string
	Message   string
	Suspended []string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("org host refused: %s (%s)", r.Message, r.Code)
}

// ErrOrgHost wraps any failure to get an answer from the host: unreachable,
// a 5xx, or a body that does not parse. The exchange answers 502 for these.
var ErrOrgHost = errors.New("org host unavailable")

// ErrNotAccepted is an ErrOrgHost that answers, but takes no token of this dauth
// (401): the host has no registration for a customer's node, as it is new or was
// removed. It says nothing about the caller.
var ErrNotAccepted = fmt.Errorf("%w: it does not accept this dauth", ErrOrgHost)

// BusyError is the host asking dauth to come back later (httpmw.Busy): an ErrOrgHost that
// passes on retry. A customer node's dauth shares its node's rate there.
type BusyError struct {
	// RetryAfter is the host's Retry-After, in seconds, as
	// httpmw.ParseRetryAfter reads it.
	RetryAfter int
}

func (e *BusyError) Error() string {
	return fmt.Sprintf("%v: busy, retry after %ds", ErrOrgHost, e.RetryAfter)
}

func (e *BusyError) Is(target error) bool { return target == ErrOrgHost }

// Authorizer asks the org host whether a caller may exercise a delegation.
type Authorizer interface {
	Authorize(ctx context.Context, req AuthorizeRequest) (*Coverage, error)
}

// OrgHost is an Authorizer over HTTP.
type OrgHost struct {
	// BaseURL is the host, without a trailing slash.
	BaseURL string
	// Identity supplies dauth's own identity token for the call; the host
	// admits it because its sub is in the host's ISSUER_DIDS.
	Identity func(ctx context.Context) (string, error)
	// Key is the DPoP key that token is bound to; it signs a proof for every
	// call.
	Key *dpop.Key
	// HTTP is the client to send with; nil means http.DefaultClient.
	HTTP *http.Client
}

// aboutDauth are the codes of a 403 that refuses dauth's own token, and says
// nothing about the caller.
var aboutDauth = map[string]bool{"issuer_scope": true, "insufficient_scope": true}

// Authorize implements Authorizer.
func (h *OrgHost) Authorize(ctx context.Context, req AuthorizeRequest) (*Coverage, error) {
	token, err := h.Identity(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: issuing dauth's own identity: %v", ErrOrgHost, err)
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, h.BaseURL+"/authorize", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	proof, err := h.Key.Proof(http.MethodPost, httpReq.URL.String(), token, time.Now())
	if err != nil {
		return nil, fmt.Errorf("%w: DPoP proof: %v", ErrOrgHost, err)
	}
	httpReq.Header.Set("Authorization", dpop.TokenType+" "+token)
	httpReq.Header.Set(dpop.HeaderName, proof)
	client := h.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrgHost, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: reading response: %v", ErrOrgHost, err)
	}

	if httpmw.Busy(resp.StatusCode, data) {
		return nil, &BusyError{RetryAfter: int(httpmw.ParseRetryAfter(resp.Header.Get("Retry-After")) / time.Second)}
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var cov Coverage
		if err := json.Unmarshal(data, &cov); err != nil {
			return nil, fmt.Errorf("%w: parsing coverage: %v", ErrOrgHost, err)
		}
		return &cov, nil
	case http.StatusForbidden, http.StatusNotFound:
		var body struct {
			Error     string   `json:"error"`
			Code      string   `json:"code"`
			Suspended []string `json:"suspended"`
		}
		if err := json.Unmarshal(data, &body); err != nil || body.Code == "" || aboutDauth[body.Code] {
			return nil, fmt.Errorf("%w: %s: %s", ErrOrgHost, resp.Status, string(data))
		}
		return nil, &Refusal{Status: resp.StatusCode, Code: body.Code, Message: body.Error, Suspended: body.Suspended}
	case http.StatusUnauthorized:
		return nil, fmt.Errorf("%w: %s", ErrNotAccepted, string(data))
	case http.StatusBadRequest:
		// The caller's request, relayed, did not parse on the host: the caller's
		// error, not an outage.
		var body struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &body)
		if body.Error == "" {
			body.Error = string(data)
		}
		return nil, &Refusal{Status: resp.StatusCode, Code: "invalid_request", Message: body.Error}
	default:
		return nil, fmt.Errorf("%w: %s: %s", ErrOrgHost, resp.Status, string(data))
	}
}
