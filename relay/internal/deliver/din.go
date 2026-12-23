package deliver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/relay/internal/clean"
)

// Refused is din's no to these events: the vehicle has no grant for the relay
// (Grant), or din can't take the event as it is. Resending changes nothing.
type Refused struct {
	Status int
	Grant  bool
	Body   string
}

func (r *Refused) Error() string { return fmt.Sprintf("din refused: %d %s", r.Status, r.Body) }

// Unavailable is anything worth retrying: 429, 5xx, TLS, the network, or the
// node refusing the relay itself (Relay), which must cost no events.
type Unavailable struct {
	RetryAfter time.Duration
	Relay      bool
	Err        error
}

func (u *Unavailable) Error() string { return "din unavailable: " + u.Err.Error() }
func (u *Unavailable) Unwrap() error { return u.Err }

// Din posts to one node.
type Din struct {
	URL    string
	Client *http.Client
}

// maxDrain is how much of an answer is read past its message to keep the
// connection; a node that sends more loses it.
const maxDrain = 64 << 10

func (d *Din) post(ctx context.Context, events []Event) error {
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
		return &Unavailable{Err: clean.Error(err)}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.Client.Do(req)
	if err != nil {
		return &Unavailable{Err: clean.Error(err)}
	}
	defer func() { _ = resp.Body.Close() }()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_, _ = io.CopyN(io.Discard, resp.Body, maxDrain)
	body := clean.Text(strings.TrimSpace(string(msg)))
	switch s := resp.StatusCode; {
	case s == http.StatusOK:
		return nil
	case s == http.StatusForbidden && strings.HasPrefix(resp.Header.Get("X-Dimo-Refusal"), "grant:"):
		return &Refused{Status: s, Grant: true, Body: body}
	case s == http.StatusBadRequest || s == http.StatusRequestEntityTooLarge:
		return &Refused{Status: s, Body: body}
	case s == http.StatusForbidden:
		// The relay itself, not one vehicle: its DID, key or place on the
		// node's list. Dropping events for that would empty the backlog.
		return &Unavailable{Relay: true, RetryAfter: time.Minute, Err: fmt.Errorf("the node refuses this relay: %s", body)}
	default:
		// Anything else, a redirect or another 2xx included, is not din taking
		// the events.
		n, _ := strconv.ParseUint(resp.Header.Get("Retry-After"), 10, 16)
		return &Unavailable{RetryAfter: time.Duration(n) * time.Second, Err: fmt.Errorf("status %d: %s", s, body)}
	}
}

// Send delivers events, halving a refused batch until only the events din
// refuses on their own are left; those are returned, by id, with their refusal.
// Any *Unavailable stops it: the caller retries the whole batch, whose ids din
// has seen.
func (d *Din) Send(ctx context.Context, events []Event) (map[string]*Refused, error) {
	refused := map[string]*Refused{}
	return refused, d.send(ctx, events, refused)
}

func (d *Din) send(ctx context.Context, events []Event, refused map[string]*Refused) error {
	if len(events) == 0 {
		return nil
	}
	err := d.post(ctx, events)
	var ref *Refused
	if !errors.As(err, &ref) {
		return err
	}
	if len(events) == 1 {
		refused[events[0].ID] = ref
		return nil
	}
	mid := len(events) / 2
	if err := d.send(ctx, events[:mid], refused); err != nil {
		return err
	}
	return d.send(ctx, events[mid:], refused)
}

// confirm makes sure of the events of batch that din called malformed while it
// took others. A node that broke or recovered part-way through the batch
// would have good events look bad on their own, and they would be dropped. So
// each is sent once more, and then one that was taken: only a node that still
// takes that one is believed. Its repeat is dropped by its id. Events taken now
// leave refused.
func (d *Din) confirm(ctx context.Context, batch []Event, refused map[string]*Refused) error {
	var good *Event
	doubted := false
	for i, e := range batch {
		r := refused[e.ID]
		if r == nil {
			good = &batch[i]
			continue
		}
		if r.Grant {
			continue
		}
		doubted = true
		again := map[string]*Refused{}
		if err := d.send(ctx, batch[i:i+1], again); err != nil {
			return err
		}
		if again[e.ID] == nil {
			delete(refused, e.ID)
		}
	}
	if !doubted || good == nil {
		return nil
	}
	var ref *Refused
	if err := d.post(ctx, []Event{*good}); errors.As(err, &ref) && !ref.Grant {
		return &Unavailable{RetryAfter: time.Minute, Err: fmt.Errorf("the node refuses what it took before: %w", ref)}
	} else if err != nil && ref == nil {
		return err
	}
	return nil
}
