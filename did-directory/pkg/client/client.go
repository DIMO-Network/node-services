package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/signui"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

// ErrNotFound is returned by Resolve and Control for a DID the directory does
// not hold. Callers that treat an unknown vehicle as "no control history"
// rather than as a failure match on it with errors.Is.
var ErrNotFound = errors.New("DID not found")

// ErrGone is returned when the directory answers 410: the DID was deactivated
// (tombstoned) and will not come back.
var ErrGone = errors.New("DID deactivated")

// ErrSunsetUnknown is returned by Sunset when the directory does not know the
// sunset, or does not say. It is not the same as none being set.
var ErrSunsetUnknown = errors.New("the directory does not know the sunset")

// StatusError is returned for a non-2xx response that has no more specific
// error. Callers use errors.As to branch on 4xx (their request) versus 5xx
// (retry).
type StatusError struct {
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("directory returned status %d: %s", e.Status, e.Body)
}

// submitFailed is a StatusError in the words of Submit.
type submitFailed struct{ *StatusError }

func (e submitFailed) Error() string {
	return fmt.Sprintf("submit failed (status %d): %s", e.Status, e.Body)
}

func (e submitFailed) Unwrap() error { return e.StatusError }

// statusErr maps a non-2xx response to its typed error.
func statusErr(status int, body []byte, didStr string) error {
	switch status {
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrNotFound, didStr)
	case http.StatusGone:
		return fmt.Errorf("%w: %s", ErrGone, didStr)
	}
	return &StatusError{Status: status, Body: truncate(string(body), 512)}
}

// Client is a Go client for the DID Directory service.
type Client struct {
	baseURL    string
	httpClient *http.Client
	verbose    bool
}

// New creates a new DID Directory client.
func New(baseURL string) *Client {
	return &Client{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// SetVerbose enables or disables verbose HTTP request/response logging.
func (c *Client) SetVerbose(v bool) {
	c.verbose = v
}

func (c *Client) logRequest(method, url string, body []byte) {
	if !c.verbose {
		return
	}
	fmt.Fprintf(os.Stderr, "\n\033[0;35m  ──── HTTP Request ────────────────────────────────────────────\033[0m\n")
	fmt.Fprintf(os.Stderr, "  \033[1m%s\033[0m %s\n", method, url)
	if len(body) > 0 {
		var pretty bytes.Buffer
		if json.Indent(&pretty, body, "  ", "  ") == nil {
			fmt.Fprintf(os.Stderr, "  %s\n", signui.PlainLines(pretty.String()))
		} else {
			fmt.Fprintf(os.Stderr, "  %s\n", signui.Plain(truncate(string(body), 500)))
		}
	}
}

func (c *Client) logResponse(status int, body []byte) {
	if !c.verbose {
		return
	}
	color := "\033[0;32m" // green
	if status >= 400 {
		color = "\033[0;31m" // red
	}
	fmt.Fprintf(os.Stderr, "\n\033[0;35m  ──── HTTP Response (%s%d\033[0;35m) ─────────────────────────────────────\033[0m\n", color, status)
	if len(body) > 0 {
		var pretty bytes.Buffer
		if json.Indent(&pretty, body, "  ", "  ") == nil {
			fmt.Fprintf(os.Stderr, "  %s\n", signui.PlainLines(pretty.String()))
		} else {
			fmt.Fprintf(os.Stderr, "  %s\n", signui.Plain(truncate(string(body), 500)))
		}
	}
	fmt.Fprintf(os.Stderr, "\033[0;35m  ─────────────────────────────────────────────────────────────\033[0m\n")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func (c *Client) do(req *http.Request, reqBody []byte) (int, []byte, error) {
	c.logRequest(req.Method, req.URL.String(), reqBody)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}

	c.logResponse(resp.StatusCode, respBody)
	return resp.StatusCode, respBody, nil
}

// SubmitResponse is the response from submitting an operation. Seq is the
// operation's place in the registry's total order (0 from a directory that
// predates it): a reader of a mirror waits for the mirror's seq to reach it.
type SubmitResponse struct {
	DID string `json:"did"`
	CID string `json:"cid"`
	Seq int64  `json:"seq"`
}

// Submit sends a signed operation to the directory. An answer other than 200 is a
// StatusError.
func (c *Client) Submit(ctx context.Context, didStr string, op *did.Operation) (*SubmitResponse, error) {
	body, err := json.Marshal(op)
	if err != nil {
		return nil, fmt.Errorf("marshal operation: %w", err)
	}

	url := c.baseURL + "/" + didStr
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	status, respBody, err := c.do(req, body)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}

	if status != http.StatusOK {
		return nil, submitFailed{&StatusError{Status: status, Body: string(respBody)}}
	}

	var result SubmitResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}

	return &result, nil
}

// Resolve fetches the DID Document for a given DID.
func (c *Client) Resolve(ctx context.Context, didStr string) (*did.DIDDocument, error) {
	return c.resolve(ctx, didStr, false)
}

// ResolveLatest is Resolve past a mirror's copy: it asks with
// Cache-Control: no-cache, which a mirror answers from what the central registry
// has now, once it has verified that (503 when it can't), so it sees an update
// made moments ago. A central registry answers it as it answers Resolve.
func (c *Client) ResolveLatest(ctx context.Context, didStr string) (*did.DIDDocument, error) {
	return c.resolve(ctx, didStr, true)
}

func (c *Client) resolve(ctx context.Context, didStr string, latest bool) (*did.DIDDocument, error) {
	url := c.baseURL + "/" + didStr
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	if latest {
		req.Header.Set("Cache-Control", "no-cache")
	}

	status, respBody, err := c.do(req, nil)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}

	if status != http.StatusOK {
		return nil, statusErr(status, respBody, didStr)
	}

	var doc did.DIDDocument
	if err := json.Unmarshal(respBody, &doc); err != nil {
		return nil, fmt.Errorf("decode document: %w", err)
	}

	return &doc, nil
}

// Control fetches the control era history for a DID.
func (c *Client) Control(ctx context.Context, didStr string) (*control.State, error) {
	url := c.baseURL + "/" + didStr + "/control"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	status, respBody, err := c.do(req, nil)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}

	if status != http.StatusOK {
		return nil, statusErr(status, respBody, didStr)
	}

	var state control.State
	if err := json.Unmarshal(respBody, &state); err != nil {
		return nil, fmt.Errorf("decode control state: %w", err)
	}

	return &state, nil
}

// DIDData is the state of a DID, as its latest operation has it.
type DIDData struct {
	DID                 string                 `json:"did"`
	CID                 string                 `json:"cid"`
	RotationKeys        []string               `json:"rotationKeys"`
	VerificationMethods map[string]string      `json:"verificationMethods"`
	AlsoKnownAs         []string               `json:"alsoKnownAs"`
	Services            map[string]did.Service `json:"services"`
	ControlCommitment   *string                `json:"controlCommitment"`
	PQCommits           []string               `json:"pqCommits"` // empty when there are none
	Alg                 string                 `json:"alg"`       // what the latest operation is signed with
	Eras                []control.Era          `json:"eras"`
	CreatedAt           string                 `json:"createdAt"` // when the registry accepted that operation
}

// Data fetches the state of a DID. It is for reading back what an update set, so
// it asks past a mirror's copy, as ResolveLatest does.
func (c *Client) Data(ctx context.Context, didStr string) (*DIDData, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/"+didStr+"/data", nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Cache-Control", "no-cache")

	status, respBody, err := c.do(req, nil)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}
	if status != http.StatusOK {
		return nil, statusErr(status, respBody, didStr)
	}

	var data DIDData
	if err := json.Unmarshal(respBody, &data); err != nil {
		return nil, fmt.Errorf("decode DID data: %w", err)
	}
	return &data, nil
}

// AuditLog fetches the full operation log for a DID. Each item is the
// operation's line of GET /export: its seq, did, cid, operation, createdAt,
// pqSunset and receipt.
func (c *Client) AuditLog(ctx context.Context, didStr string) ([]json.RawMessage, error) {
	url := c.baseURL + "/" + didStr + "/log/audit"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	status, respBody, err := c.do(req, nil)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}

	if status != http.StatusOK {
		return nil, statusErr(status, respBody, didStr)
	}

	var entries []json.RawMessage
	if err := json.Unmarshal(respBody, &entries); err != nil {
		return nil, fmt.Errorf("decode audit log: %w", err)
	}

	return entries, nil
}

// RawGet performs a GET request and returns the raw response body.
func (c *Client) RawGet(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	status, respBody, err := c.do(req, nil)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}

	if status != http.StatusOK {
		return nil, fmt.Errorf("request failed (status %d): %s", status, string(respBody))
	}

	return respBody, nil
}

// RawPost performs a POST request with a JSON body and returns the raw response.
func (c *Client) RawPost(ctx context.Context, url string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	return c.do(req, body)
}

// Health checks if the directory service is healthy.
func (c *Client) Health(ctx context.Context) error {
	url := c.baseURL + "/health"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}

	// Don't log health checks even in verbose mode — too noisy.
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("do request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		// The body says why, such as a write gate that is closed.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("unhealthy (status %d): %s", resp.StatusCode, body)
	}

	return nil
}

// Network returns the name of the network the directory serves, "prod" or
// another. A genesis for any other than prod carries it.
func (c *Client) Network(ctx context.Context) (string, error) {
	h, err := c.health(ctx)
	if err != nil {
		return "", err
	}
	if h.Network == "" {
		return "", errors.New("the directory does not name its network")
	}
	return h.Network, nil
}

// Sunset returns the time from which on the registry takes no classical
// signature, nil if none is set, and ErrSunsetUnknown if the directory cannot
// tell.
func (c *Client) Sunset(ctx context.Context) (*time.Time, error) {
	h, err := c.health(ctx)
	if err != nil {
		return nil, err
	}
	if h.PQSunset == nil {
		return nil, ErrSunsetUnknown
	}
	var value *string
	if err := json.Unmarshal(h.PQSunset, &value); err != nil {
		return nil, fmt.Errorf("decode the sunset: %w", err)
	}
	if value == nil {
		return nil, nil //nolint:nilnil // no sunset is not an error
	}
	if *value == "unknown" {
		return nil, ErrSunsetUnknown
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", *value)
	if err != nil {
		return nil, fmt.Errorf("decode the sunset: %w", err)
	}
	return &t, nil
}

// healthReport is what a client reads of GET /health.
type healthReport struct {
	Network string `json:"network"`
	// PQSunset is nil when the report has none, and the JSON null when it says
	// that there is none.
	PQSunset json.RawMessage `json:"pqSunset"`
}

func (c *Client) health(ctx context.Context) (*healthReport, error) {
	body, err := c.RawGet(ctx, c.baseURL+"/health")
	if err != nil {
		return nil, err
	}
	var h healthReport
	if err := json.Unmarshal(body, &h); err != nil {
		return nil, fmt.Errorf("decode health: %w", err)
	}
	return &h, nil
}

// BaseURL returns the client's base URL.
func (c *Client) BaseURL() string {
	return strings.TrimSuffix(c.baseURL, "/")
}
