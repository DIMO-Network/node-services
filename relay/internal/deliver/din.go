package deliver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/internal/ingest"

	"github.com/DIMO-Network/node-services/relay/internal/clean"
)

// Unavailable is an answer about the node or this relay, and not about the
// events: 429, 5xx, TLS, the network, or the node refusing the relay itself
// (Relay). The same events are sent again.
type Unavailable struct {
	// RetryAfter is what the node asked for, from 1 s to 60 s; 0 is nothing.
	RetryAfter time.Duration
	Relay      bool
	Err        error
}

func (u *Unavailable) Error() string { return "din unavailable: " + u.Err.Error() }
func (u *Unavailable) Unwrap() error { return u.Err }

// Unnamed is a refusal that doesn't say which events it is about.
type Unnamed struct {
	Status int
	Body   string
}

func (u *Unnamed) Error() string {
	return fmt.Sprintf("din refused, without saying what: %d %s", u.Status, u.Body)
}

// Din posts to one node.
type Din struct {
	URL    string
	Client *http.Client
	// Unreachable hears that the node could not be reached, or not be trusted, as
	// when its root certificate changed. May be nil.
	Unreachable func()
}

const (
	// maxText is how much of a plain answer is worth reading.
	maxText = 4 << 10
	// maxDrain is how much more is read to keep the connection; a node that sends
	// more loses it.
	maxDrain = 64 << 10
)

// The wait a node may ask for. Tests shorten them.
var minRetryAfter, maxRetryAfter = time.Second, time.Minute

// Post sends events in one request. din takes all of them, and then both results
// are nil, or none. Then it is one of: the events that were refused and why, by
// index; *Unnamed; or *Unavailable. An event that isn't listed was not judged.
func (d *Din) Post(ctx context.Context, events []Event) ([]ingest.Refused, error) {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, e := range events {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(e.JSON)
	}
	b.WriteByte(']')
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, &b)
	if err != nil {
		return nil, &Unavailable{Err: clean.Error(err)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", ingest.RefusalsType)
	resp, err := d.Client.Do(req)
	if err != nil {
		if d.Unreachable != nil && ctx.Err() == nil {
			d.Unreachable()
		}
		return nil, &Unavailable{Err: clean.Error(err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		_, _ = io.CopyN(io.Discard, resp.Body, maxDrain)
		return nil, nil
	}
	listed := ingest.IsRefusals(resp.Header.Get("Content-Type"))
	limit := int64(maxText)
	if listed {
		limit = ingest.MaxAnswerBytes
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	_, _ = io.CopyN(io.Discard, resp.Body, maxDrain)
	var refused []ingest.Refused
	text := strings.TrimSpace(string(msg))
	if listed {
		refused, text = list(msg, events)
	}
	body := clean.Text(text)
	refusal := resp.Header.Get("X-Dimo-Refusal")
	wait := retryAfter(resp.Header.Get("Retry-After"))
	grant := strings.HasPrefix(refusal, "grant:")
	switch s := resp.StatusCode; {
	case s == http.StatusForbidden && !grant:
		// The relay itself, not one vehicle: its DID, key or place on the node's
		// list. Dropping events for that would empty the backlog.
		return nil, &Unavailable{Relay: true, RetryAfter: maxRetryAfter, Err: fmt.Errorf("the node refuses this relay: %s", body)}
	case s == http.StatusForbidden, s == http.StatusBadRequest, s == http.StatusRequestEntityTooLarge:
		if len(refused) == 0 {
			refused = named(text, events, grant)
		}
		if len(refused) == 0 {
			return nil, &Unnamed{Status: s, Body: body}
		}
		return refused, nil
	case s == http.StatusServiceUnavailable && len(refused) > 0:
		return refused, nil
	default:
		// Anything else, a redirect or another 2xx included, is not din taking
		// the events.
		return nil, &Unavailable{RetryAfter: wait, Err: fmt.Errorf("status %d: %s", s, body)}
	}
}

// list reads din's list of refused events. What doesn't fit the request is left
// out: a node can't make the relay give up an event by naming another.
func list(b []byte, events []Event) ([]ingest.Refused, string) {
	var in ingest.Refusals
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, "an unreadable list of refusals"
	}
	var out []ingest.Refused
	seen := map[int]bool{}
	for _, r := range in.Refused {
		if r.Index >= 0 && r.Index < len(events) && ingest.SameID(r.ID, events[r.Index].ID) && !seen[r.Index] && r.Code != "" {
			seen[r.Index] = true
			out = append(out, r)
		}
	}
	return out, in.Message
}

var firstRefused = regexp.MustCompile(`^event (\d{1,6}) \(([^()]*)\): `)

// named reads a din that has no list yet: its text names the first event it
// refused. A missing grant is then every event's of that vehicle.
func named(text string, events []Event, grant bool) []ingest.Refused {
	m := firstRefused.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	at, err := strconv.Atoi(m[1])
	if err != nil || at >= len(events) || events[at].ID != m[2] {
		return nil
	}
	if grant {
		var out []ingest.Refused
		for i, e := range events {
			if e.Subject == events[at].Subject {
				out = append(out, ingest.Refused{Index: i, ID: e.ID, Code: ingest.CodeNoGrant})
			}
		}
		return out
	}
	code := ingest.CodeMalformed
	if strings.HasSuffix(text, "ahead of din's clock") {
		code = ingest.CodeTimeAhead
	} else if strings.Contains(text, ": time ") && strings.HasSuffix(text, " old") {
		code = ingest.CodeTimeOld
	}
	return []ingest.Refused{{Index: at, ID: events[at].ID, Code: code}}
}

// retryAfter is a Retry-After in seconds, held between a second and a minute; 0
// for none.
func retryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return maxRetryAfter
		}
		return 0
	}
	return max(minRetryAfter, min(maxRetryAfter, time.Duration(min(n, 3600))*time.Second))
}
