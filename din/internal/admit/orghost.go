package admit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/internal/httpmw"
)

var (
	// ErrIdentity is din failing to get its identity token (dauth) or sign
	// its DPoP proof, before any org host call. It also wraps ErrUnavailable.
	ErrIdentity = errors.New("din identity unavailable")
	// ErrNotIssuer is the org host refusing din itself (a 401, or a 403 with no
	// code or about din's token): din's DID is not one of its issuers, or this
	// node is not registered there. It also wraps ErrUnavailable.
	ErrNotIssuer = errors.New("org host does not list din as an issuer")
	// ErrBusy is the org host telling din to come back later (httpmw.Busy). It also wraps ErrUnavailable.
	ErrBusy = errors.New("org host is limiting din")
)

// Refusal is the org host declining: no grant lets the source write about
// the vehicle. Code is the host's refusal code (not_covered, exclusive_hold).
type Refusal struct {
	Code    string
	Message string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("not authorized: %s (%s)", r.Message, r.Code)
}

// OrgHost asks a did-directory org host whether a source may write about a
// vehicle, with POST /authorize and anyGrant, so the host finds the grant.
// din calls as its own DID, which the host must list among its issuers.
type OrgHost struct {
	// BaseURL is the host, without a trailing slash.
	BaseURL string
	// Identity supplies din's identity token (a signin.Client's Token).
	Identity func(ctx context.Context) (string, error)
	// Key is the DPoP key that token is bound to.
	Key *dpop.Key
	// HTTP is the client to send with; nil means orgHostClient.
	HTTP *http.Client
	// Turn, when set, is taken before each retry, for the relay in ctx: the
	// caller took one for the first try only, and retries count toward the same
	// upstream limits.
	Turn func(ctx context.Context) error
}

// orgHostClient is the one client every org host call shares, so concurrent
// admissions reuse connections: DefaultTransport keeps only 2 idle
// connections per host, and every call past that opens a new TLS
// connection through Cloudflare.
var orgHostClient = &http.Client{Timeout: 10 * time.Second, Transport: orgHostTransport()}

func orgHostTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 16
	return tr
}

// maxBusyRetries is how often one check waits when the org host is busy. A
// customer node has a rate of its own there, under din's own pace, and a grant
// is asked for one car at a time: failing the first time would fail the whole
// batch, and a large cold one might never get all its cars' answers in.
const maxBusyRetries = 3

// busyError is ErrBusy with the host's Retry-After: an outage that passes after wait.
type busyError struct {
	wait time.Duration
	msg  string
}

func (e *busyError) Error() string { return fmt.Sprintf("%v: org host: %s", ErrUnavailable, e.msg) }

func (e *busyError) Is(target error) bool { return target == ErrUnavailable || target == ErrBusy }

type authorizeRequest struct {
	AnyGrant  bool     `json:"anyGrant"`
	Caller    string   `json:"caller"`
	Vehicle   string   `json:"vehicle"`
	Abilities []string `json:"abilities"`
	// Background is that something the vehicle sent is the reason to ask. The host
	// then keeps what it remembers of the answer from everybody else's questions: a
	// quicker answer would tell them that the vehicle is sending.
	Background bool `json:"background"`
}

// Authorize returns the URI of the grant that lets source exercise abilities
// on vehicle now, a *Refusal when none does, or an error wrapping
// ErrUnavailable when the host gave no answer. When the host is limiting din it
// waits as long as the host says, within ctx, and asks again.
func (h *OrgHost) Authorize(ctx context.Context, source, vehicle string, abilities []string) (string, error) {
	for try := 0; ; try++ {
		grant, err := h.authorize(ctx, source, vehicle, abilities)
		var busy *busyError
		if !errors.As(err, &busy) || try == maxBusyRetries {
			return grant, err
		}
		// Up to half as long again, so the checks refused together do not all
		// come back together, but within the time there is.
		spread := busy.wait / 2
		if deadline, ok := ctx.Deadline(); ok {
			left := time.Until(deadline) - busy.wait
			if left <= 0 {
				return "", err
			}
			spread = min(spread, left)
		}
		wait := busy.wait + rand.N(spread+1)
		select {
		case <-ctx.Done():
			return "", err
		case <-time.After(wait):
		}
		if h.Turn != nil {
			if turnErr := h.Turn(ctx); turnErr != nil {
				return "", turnErr
			}
		}
	}
}

// aboutDin are the codes of a 403 that refuses din's own token, and says nothing
// about the source.
var aboutDin = map[string]bool{"issuer_scope": true, "insufficient_scope": true}

// authorize asks once.
func (h *OrgHost) authorize(ctx context.Context, source, vehicle string, abilities []string) (string, error) {
	token, err := h.Identity(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: %w: din's identity token: %w", ErrUnavailable, ErrIdentity, err)
	}
	body, err := json.Marshal(authorizeRequest{AnyGrant: true, Caller: source, Vehicle: vehicle, Abilities: abilities, Background: true})
	if err != nil {
		return "", err
	}
	url := strings.TrimRight(h.BaseURL, "/") + "/authorize"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	proof, err := h.Key.Proof(http.MethodPost, url, token, time.Now())
	if err != nil {
		return "", fmt.Errorf("%w: %w: DPoP proof: %w", ErrUnavailable, ErrIdentity, err)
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
		return "", fmt.Errorf("%w: org host: %w", ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("%w: org host: %w", ErrUnavailable, err)
	}

	var answer struct {
		Chain []string `json:"chain"`
		Error string   `json:"error"`
		Code  string   `json:"code"`
	}
	_ = json.Unmarshal(data, &answer)
	switch {
	case resp.StatusCode == http.StatusOK:
		if len(answer.Chain) == 0 {
			return "", fmt.Errorf("%w: org host answered with no chain", ErrUnavailable)
		}
		return answer.Chain[0], nil
	case httpmw.Busy(resp.StatusCode, data):
		return "", &busyError{wait: httpmw.ParseRetryAfter(resp.Header.Get("Retry-After")), msg: resp.Status + ": " + strings.TrimSpace(string(data))}
	case resp.StatusCode == http.StatusForbidden && answer.Code != "" && !aboutDin[answer.Code]:
		return "", &Refusal{Code: answer.Code, Message: answer.Error}
	case resp.StatusCode == http.StatusForbidden, resp.StatusCode == http.StatusUnauthorized:
		// The host refuses din itself, with no code when din is not one of its
		// issuers, and with 401 when it doesn't know the dauth din signed in at, as
		// before this node is registered there: an outage, not the source's fault.
		return "", fmt.Errorf("%w: %w: %s: %s", ErrUnavailable, ErrNotIssuer, resp.Status, strings.TrimSpace(string(data)))
	default:
		return "", fmt.Errorf("%w: org host: %s: %s", ErrUnavailable, resp.Status, strings.TrimSpace(string(data)))
	}
}

var _ Authorizer = (*OrgHost)(nil)

// errorsAsRefusal reports whether err is a *Refusal.
func errorsAsRefusal(err error) bool {
	var r *Refusal
	return errors.As(err, &r)
}
