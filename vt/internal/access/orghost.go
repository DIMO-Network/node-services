package access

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

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/signin"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
)

// OrgHost asks a did-directory org host what a webhook's owner may do with a
// vehicle, with POST /authorize and anyGrant, so the host finds the grant.
// vt calls as its own DID, which the host must list among its issuers.
type OrgHost struct {
	// BaseURL is the host, without a trailing slash.
	BaseURL string
	// Identity supplies vt's identity token (a signin.Client's Token).
	Identity func(ctx context.Context) (string, error)
	// Key is the DPoP key that token is bound to.
	Key *dpop.Key
	// HTTP is the client to send with; nil means orgHostClient.
	HTTP *http.Client
	// Background is that readings are the reason for its questions
	// (authorizeRequest.Background).
	Background bool
}

// ForReadings is h for the questions that readings are the reason for.
func (h *OrgHost) ForReadings() *OrgHost {
	r := *h
	r.Background = true
	return &r
}

// OrgHostConfig is what vt needs to ask an org host.
type OrgHostConfig struct {
	OrgHostURL string
	DauthURL   string
	// DID is vt's own DID, and KeyFile holds the P-256 key of its #signing
	// method. vt signs in to dauth with it, for the org host.
	DID     string
	KeyFile string
}

// NewOrgHost builds the client and the sign-in that keeps its identity token.
// Nothing is sent until the first Authorize.
func NewOrgHost(cfg OrgHostConfig) (*OrgHost, error) {
	if cfg.OrgHostURL == "" || cfg.DauthURL == "" || cfg.DID == "" || cfg.KeyFile == "" {
		return nil, errors.New("authorization needs ORG_HOST_URL, DAUTH_URL, VT_DID and VT_KEY_FILE")
	}
	priv, err := loadKey(cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	key, err := dpop.NewKey(priv)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(cfg.OrgHostURL, "/")
	identity := &signin.Client{Request: signin.Request{
		Dauth: cfg.DauthURL, DID: cfg.DID, Key: priv,
		Audience: []string{base}, Scope: "read",
	}}
	return &OrgHost{BaseURL: base, Identity: identity.Token, Key: key, HTTP: orgHostClient}, nil
}

// orgHostClient keeps enough idle connections for the checks that run at once:
// DefaultTransport keeps 2 a host, and each call past that would pay for a new
// TLS connection.
var orgHostClient = &http.Client{Timeout: 10 * time.Second, Transport: orgHostTransport()}

func orgHostTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 50
	return tr
}

type authorizeRequest struct {
	AnyGrant  bool     `json:"anyGrant"`
	Caller    string   `json:"caller"`
	Vehicle   string   `json:"vehicle"`
	Abilities []string `json:"abilities"`
	// Background is that a reading is the reason to ask, and no request of the
	// caller's. The host then keeps what it remembers of the answer from everybody
	// else's questions: a quicker answer would tell them of the reading.
	Background bool `json:"background,omitempty"`
}

// Authorize implements Authorizer.
func (h *OrgHost) Authorize(ctx context.Context, caller, vehicle string, abilities []string) (*delegation.Coverage, error) {
	token, err := h.Identity(ctx)
	if err != nil {
		return nil, transient(fmt.Errorf("vt's identity token: %w", err))
	}
	body, err := json.Marshal(authorizeRequest{AnyGrant: true, Caller: caller, Vehicle: vehicle, Abilities: abilities, Background: h.Background})
	if err != nil {
		return nil, err
	}
	url := strings.TrimRight(h.BaseURL, "/") + "/authorize"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	proof, err := h.Key.Proof(http.MethodPost, url, token, time.Now())
	if err != nil {
		return nil, fmt.Errorf("%w: DPoP proof: %w", ErrUnavailable, err)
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
		return nil, transient(fmt.Errorf("org host: %w", err))
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, transient(fmt.Errorf("org host: %w", err))
	}

	if resp.StatusCode == http.StatusOK {
		var cov delegation.Coverage
		if err := json.Unmarshal(data, &cov); err != nil {
			return nil, transient(fmt.Errorf("org host answer: %w", err))
		}
		return &cov, nil
	}
	if httpmw.Busy(resp.StatusCode, data) {
		return nil, &BusyError{RetryAfter: httpmw.ParseRetryAfter(resp.Header.Get("Retry-After"))}
	}
	var refusal struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	_ = json.Unmarshal(data, &refusal)
	if resp.StatusCode == http.StatusForbidden && refusal.Code != "" && !aboutVT[refusal.Code] {
		return nil, &Refusal{Code: refusal.Code, Message: refusal.Error}
	}
	// The start is enough to tell what answered: it may be a proxy's page, and
	// the error is logged for each message and kept with its dead letter.
	text := strings.TrimSpace(string(data[:min(len(data), maxErrorBody)]))
	err = fmt.Errorf("org host: %s: %q", resp.Status, text)
	if finalStatus(resp.StatusCode) {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil, transient(err)
}

var _ Authorizer = (*OrgHost)(nil)

// maxErrorBody is how much of an answer that is no answer an error repeats.
const maxErrorBody = 512

// aboutVT are the codes of a 403 that refuses vt's own token, not the webhook's
// owner. Taken for a refusal of the owner, one would lose the reading.
var aboutVT = map[string]bool{"issuer_scope": true, "insufficient_scope": true}

// BusyError is the org host telling vt to come back later (httpmw.Busy).
type BusyError struct{ RetryAfter time.Duration }

func (e *BusyError) Error() string {
	return fmt.Sprintf("org host: busy, retry after %s", e.RetryAfter)
}

func (e *BusyError) Unwrap() []error { return []error{ErrUnavailable, vtnats.ErrLimited} }

// transient marks err as a failure to get an answer that may pass: the message
// that needed it is delivered again later.
func transient(err error) error {
	return fmt.Errorf("%w: %w: %w", ErrUnavailable, vtnats.ErrUpstream, err)
}

// finalStatus reports whether the same question would get the same answer
// again: the host does not know the record, or cannot read the request.
// Everything else may pass. That includes a 401, and a 403 with no code, which
// is the host refusing vt itself: a host that has just learned of this node, or
// has lost sight of its registry, answers those until it catches up.
func finalStatus(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return false
	}
	return status >= 400 && status < 500
}

// loadKey reads a PEM P-256 private key, SEC 1 or PKCS #8.
func loadKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading vt's key: %w", err)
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
