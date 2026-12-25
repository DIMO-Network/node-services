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
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

// ErrNotFound is returned by Resolve and Control for a DID the directory does
// not hold. Callers that treat an unknown vehicle as "no control history"
// rather than as a failure match on it with errors.Is.
var ErrNotFound = errors.New("DID not found")

// ErrGone is returned when the directory answers 410: the DID was deactivated
// (tombstoned) and will not come back.
var ErrGone = errors.New("DID deactivated")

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
	busy       Busy
}

// Busy is asked after the answer to the try-th sending of a request, from 1 on, whether to
// send it again, and has waited then.
type Busy func(ctx context.Context, try, status int, header http.Header) (again bool, err error)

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

// WaitWhenBusy lets the client send a request again when busy says so, such as after a 429
// or a 503: the directory has stored nothing then. Without it, as in a server that has
// somebody waiting for it, such an answer is an error at once.
func (c *Client) WaitWhenBusy(busy Busy) { c.busy = busy }

func (c *Client) logRequest(method, url string, body []byte) {
	if !c.verbose {
		return
	}
	fmt.Fprintf(os.Stderr, "\n\033[0;35m  ──── HTTP Request ────────────────────────────────────────────\033[0m\n")
	fmt.Fprintf(os.Stderr, "  \033[1m%s\033[0m %s\n", method, url)
	if len(body) > 0 {
		var pretty bytes.Buffer
		if json.Indent(&pretty, body, "  ", "  ") == nil {
			fmt.Fprintf(os.Stderr, "  %s\n", pretty.String())
		} else {
			fmt.Fprintf(os.Stderr, "  %s\n", truncate(string(body), 500))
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
			fmt.Fprintf(os.Stderr, "  %s\n", pretty.String())
		} else {
			fmt.Fprintf(os.Stderr, "  %s\n", truncate(string(body), 500))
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
	for try := 1; ; try++ {
		status, header, respBody, err := c.send(req, reqBody)
		if err != nil || c.busy == nil {
			return status, respBody, err
		}
		if again, err := c.busy(req.Context(), try, status, header); err != nil || !again {
			return status, respBody, err
		}
	}
}

func (c *Client) send(req *http.Request, reqBody []byte) (int, http.Header, []byte, error) {
	c.logRequest(req.Method, req.URL.String(), reqBody)
	if reqBody != nil {
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, nil, err
	}

	c.logResponse(resp.StatusCode, respBody)
	return resp.StatusCode, resp.Header, respBody, nil
}

// SubmitResponse is the response from submitting an operation. Seq is the
// operation's place in the registry's total order (0 from a directory that
// predates it): a reader of a mirror waits for the mirror's seq to reach it.
type SubmitResponse struct {
	DID string `json:"did"`
	CID string `json:"cid"`
	Seq int64  `json:"seq"`
}

// Submit sends a signed operation to the directory. The error for one that the directory
// refused is a *StatusError.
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
		return nil, fmt.Errorf("submit failed: %w", &StatusError{Status: status, Body: truncate(string(respBody), 512)})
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
// Cache-Control: no-cache, which a mirror answers from the central registry
// (503 when that does not answer), so it sees an update made moments ago. A
// central registry answers it as it answers Resolve.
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

// AuditLog fetches the full operation log for a DID.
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
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy (status %d)", resp.StatusCode)
	}

	return nil
}

// BaseURL returns the client's base URL.
func (c *Client) BaseURL() string {
	return strings.TrimSuffix(c.baseURL, "/")
}
