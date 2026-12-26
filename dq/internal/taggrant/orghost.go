package taggrant

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/signin"
	"github.com/DIMO-Network/node-services/internal/httpmw"
)

// ErrUnavailable is wrapped by every error that means the org host gave no
// answer: it is unreachable, it failed, it is busy, or it does not accept dq
// itself. None of them says anything about the caller, so the request is
// refused as retryable and never as "not covered".
var ErrUnavailable = errors.New("tag membership unavailable")

// Refusal is the org host declining the caller: a 403 with a code naming the
// evaluator's error (not_covered, revoked, not_valid, client_not_allowed, ...),
// a 404 for a delegation it does not hold, or a 400 for a question it cannot
// read, such as a subject that is no vehicle DID. The same question gets the
// same answer until a record changes.
type Refusal struct {
	Status  int
	Code    string
	Message string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("org host refused: %s (%s)", r.Message, r.Code)
}

// codeInvalidRequest is the code given to a 400, which carries none.
const codeInvalidRequest = "invalid_request"

// VehicleRequest asks what a caller may read of one vehicle under one
// delegation.
type VehicleRequest struct {
	// Delegation is the at:// URI of the delegation the tag grant exercises.
	Delegation string
	// Caller is the token's sub.
	Caller string
	// Client is the app the tag grant was issued to, or empty.
	Client    string
	Vehicle   string
	Abilities []string
}

// TagRequest asks for one page of the vehicles a delegation over a tag covers
// for a caller.
type TagRequest struct {
	Delegation string
	Caller     string
	Client     string
	Tag        string
	Abilities  []string
	// After is the vehicle DID the page starts after, or empty for the first.
	After string
	// Limit is the most vehicles wanted. The host caps it at its page size.
	Limit int
}

// Coverage is the host's answer about one vehicle: delegation.Coverage, with
// the era it was evaluated in. Historical windows decode straight into token
// windows, since both are [start|null, end|null] pairs, and the event scope
// into the token's.
type Coverage struct {
	Vehicle    string                         `json:"vehicle"`
	Historical map[string]tokenclaims.Windows `json:"historical"`
	Live       []string                       `json:"live"`
	Chain      []string                       `json:"chain"`
	Events     *tokenclaims.EventScope        `json:"events,omitempty"`
	// Era is the vehicle's control era the host evaluated in; nil when no era
	// is in force. Era 0 is the genesis era.
	Era *uint64 `json:"era,omitempty"`
}

// TagPage is the host's answer to a TagRequest.
type TagPage struct {
	Tag        string `json:"tag"`
	Delegation string `json:"delegation"`
	// Abilities are those asked for that the delegation gives over the tag.
	Abilities []string   `json:"abilities"`
	Vehicles  []Coverage `json:"vehicles"`
	// Next is the cursor of the following page, empty on the last.
	Next string `json:"next,omitempty"`
	// Unread names a vehicle the host could not evaluate within what one
	// request may read. The page after Next goes on past it.
	Unread []string `json:"unread,omitempty"`
}

// Asker asks the org host. Its errors are a *Refusal, or wrap ErrUnavailable.
type Asker interface {
	Vehicle(ctx context.Context, req VehicleRequest) (*Coverage, error)
	Tag(ctx context.Context, req TagRequest) (*TagPage, error)
}

// OrgHost is an Asker over HTTP: POST /authorize on a did-directory org host.
// dq calls as its own DID, which the host must list among its issuers.
type OrgHost struct {
	// BaseURL is the host, without a trailing slash.
	BaseURL string
	// Identity supplies dq's identity token (a signin.Client's Token).
	Identity func(ctx context.Context) (string, error)
	// Key is the DPoP key that token is bound to.
	Key *dpop.Key
	// HTTP is the client to send with; nil means orgHostClient.
	HTTP *http.Client
}

// OrgHostConfig is what dq needs to ask an org host.
type OrgHostConfig struct {
	OrgHostURL string
	DauthURL   string
	// DID is dq's own DID, and KeyFile holds the P-256 key of its #signing
	// method. dq signs in to dauth with it, for the org host.
	DID     string
	KeyFile string
}

// NewOrgHost builds the client and the sign-in that keeps its identity token.
// Nothing is sent until the first question.
func NewOrgHost(cfg OrgHostConfig) (*OrgHost, error) {
	if cfg.OrgHostURL == "" || cfg.DauthURL == "" || cfg.DID == "" || cfg.KeyFile == "" {
		return nil, errors.New("tag grants need ORG_HOST_URL, DAUTH_URL, DQ_DID and DQ_KEY_FILE")
	}
	priv, err := loadKey(cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	key, err := dpop.NewKey(priv)
	if err != nil {
		return nil, fmt.Errorf("dq's key: %w", err)
	}
	base := strings.TrimRight(cfg.OrgHostURL, "/")
	identity := &signin.Client{Request: signin.Request{
		Dauth: cfg.DauthURL, DID: cfg.DID, Key: priv,
		Audience: []string{base}, Scope: "read",
	}}
	return &OrgHost{BaseURL: base, Identity: identity.Token, Key: key, HTTP: orgHostClient}, nil
}

// orgHostClient keeps enough idle connections for the questions that run at
// once: DefaultTransport keeps 2 a host, and each call past that would pay for
// a new TLS connection. Its timeout is short because a caller's query waits on
// the answer.
var orgHostClient = &http.Client{Timeout: 5 * time.Second, Transport: orgHostTransport()}

func orgHostTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 50
	return tr
}

// authorizeRequest is the body of POST /authorize, in its vehicle and its tag
// form.
type authorizeRequest struct {
	URI       string   `json:"uri"`
	Caller    string   `json:"caller"`
	ClientID  string   `json:"clientId,omitempty"`
	Vehicle   string   `json:"vehicle,omitempty"`
	Abilities []string `json:"abilities"`
	Tag       string   `json:"tag,omitempty"`
	After     string   `json:"after,omitempty"`
	Limit     int      `json:"limit,omitempty"`
}

// Vehicle implements Asker.
func (h *OrgHost) Vehicle(ctx context.Context, req VehicleRequest) (*Coverage, error) {
	var cov Coverage
	err := h.authorize(ctx, authorizeRequest{
		URI: req.Delegation, Caller: req.Caller, ClientID: req.Client, Vehicle: req.Vehicle, Abilities: req.Abilities,
	}, &cov)
	if err != nil {
		return nil, err
	}
	return &cov, nil
}

// Tag implements Asker.
func (h *OrgHost) Tag(ctx context.Context, req TagRequest) (*TagPage, error) {
	var page TagPage
	err := h.authorize(ctx, authorizeRequest{
		URI: req.Delegation, Caller: req.Caller, ClientID: req.Client, Tag: req.Tag, Abilities: req.Abilities,
		After: req.After, Limit: req.Limit,
	}, &page)
	if err != nil {
		return nil, err
	}
	return &page, nil
}

var _ Asker = (*OrgHost)(nil)

// maxAnswerBytes bounds what is read of one answer. A page of a tag holds the
// windows and chain of each of its vehicles.
const maxAnswerBytes = 8 << 20

// maxErrorBody is how much of an answer that is no answer an error repeats: it
// may be a proxy's page.
const maxErrorBody = 512

// aboutDQ are the codes of a 403 that refuses dq's own token, and says nothing
// about the caller.
var aboutDQ = map[string]bool{"issuer_scope": true, "insufficient_scope": true}

func (h *OrgHost) authorize(ctx context.Context, body authorizeRequest, out any) error {
	token, err := h.Identity(ctx)
	if err != nil {
		return fmt.Errorf("%w: dq's identity token: %w", ErrUnavailable, err)
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	url := strings.TrimRight(h.BaseURL, "/") + "/authorize"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	proof, err := h.Key.Proof(http.MethodPost, url, token, time.Now())
	if err != nil {
		return fmt.Errorf("%w: DPoP proof: %w", ErrUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", dpop.TokenType+" "+token)
	req.Header.Set(dpop.HeaderName, proof)
	client := h.HTTP
	if client == nil {
		client = orgHostClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: org host: %w", ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes+1))
	if err != nil {
		return fmt.Errorf("%w: org host: %w", ErrUnavailable, err)
	}
	if len(data) > maxAnswerBytes {
		return fmt.Errorf("%w: org host: answer is over %d bytes", ErrUnavailable, maxAnswerBytes)
	}

	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%w: org host answer: %w", ErrUnavailable, err)
		}
		return nil
	}
	text := strings.TrimSpace(string(data[:min(len(data), maxErrorBody)]))
	if httpmw.Busy(resp.StatusCode, data) {
		return fmt.Errorf("%w: org host is busy: %s", ErrUnavailable, resp.Status)
	}
	var refusal struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	_ = json.Unmarshal(data, &refusal)
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusNotFound:
		// Without a code it is not the evaluator's answer: the host refusing dq
		// itself, or something in front of the host.
		if refusal.Code != "" && !aboutDQ[refusal.Code] {
			return &Refusal{Status: resp.StatusCode, Code: refusal.Code, Message: refusal.Error}
		}
	case http.StatusBadRequest:
		// The host could not read the question, which is the caller's subject,
		// tag or cursor relayed: the caller's error, not an outage.
		if refusal.Error == "" {
			refusal.Error = text
		}
		return &Refusal{Status: resp.StatusCode, Code: codeInvalidRequest, Message: refusal.Error}
	}
	return fmt.Errorf("%w: org host: %s: %q", ErrUnavailable, resp.Status, text)
}

// loadKey reads a PEM P-256 private key, SEC 1 or PKCS #8.
func loadKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading dq's key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s holds no PEM block", path)
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an ECDSA key", path)
	}
	return ec, nil
}
