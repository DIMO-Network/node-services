// Package handler implements the ingest business logic behind the HTTP
// servers: admit → validate → split → publish, with dis-compatible
// response semantics (200 only after JetStream ack).
package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/admit"
	"github.com/DIMO-Network/node-services/din/internal/convert"
	"github.com/DIMO-Network/node-services/din/internal/documents"
	"github.com/DIMO-Network/node-services/din/internal/fpvalidate"
	"github.com/DIMO-Network/node-services/din/internal/objstore"
	"github.com/DIMO-Network/node-services/din/internal/server"
	"github.com/DIMO-Network/node-services/din/internal/stream"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/DIMO-Network/node-services/internal/ingest"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"
)

// Publisher is the durability point; implemented by stream.Publisher.
// PublishBatch pipelines a request's events (one async round-trip window for
// all of them) while preserving Publish's per-event error semantics (load
// review #2).
type Publisher interface {
	Publish(ctx context.Context, event *cloudevent.StoredEvent) error
	PublishBatch(ctx context.Context, events []*cloudevent.StoredEvent) error
}

// Admitter checks events sent by a source (a relay whose certificate names
// its DID) and stamps them; implemented by admit.Admitter.
// AdmitTimeout bounds a source's admission (signature checks against the
// directory, the org host's grant check) on the connection path. It runs
// inside the request's one deadline (Handlers.ConnectionRequestTimeout), which
// budgets it on top of the publish-ack wait, so a slow directory or org host
// still gets its 503 + Retry-After written instead of a reset socket.
const AdmitTimeout = 10 * time.Second

// splitConcurrency caps the blob uploads one request runs at once.
const splitConcurrency = 4

// withRequestTimeout gives a request its one deadline; d <= 0 sets none.
func withRequestTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}

// admit runs the Admitter under AdmitTimeout. A deadline the admitter did not
// already classify is reported as admit.ErrUnavailable: a retryable 503.
func (h *Handlers) admit(ctx context.Context, source string, body []byte) ([]cloudevent.RawEvent, error) {
	if h.EventLimit != nil {
		ctx = admit.WithCharge(ctx, func(n int) error {
			ok, wait := h.EventLimit.AllowNAfter(source, time.Now(), n)
			if ok {
				return nil
			}
			return &admit.RateLimitedError{RetryAfter: wait}
		})
	}
	ctx, cancel := context.WithTimeout(ctx, AdmitTimeout)
	defer cancel()
	events, err := h.Admitter.Admit(ctx, source, body)
	if err != nil && !errors.Is(err, admit.ErrUnavailable) && (ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded)) {
		err = fmt.Errorf("%w: %w", admit.ErrUnavailable, err)
	}
	return events, err
}

type Admitter interface {
	Admit(ctx context.Context, source string, body []byte) ([]cloudevent.RawEvent, error)
}

// Splitter externalizes oversized payloads.
type Splitter interface {
	MaybeSplit(ctx context.Context, event cloudevent.RawEvent) (cloudevent.StoredEvent, error)
}

// Handlers builds the connection and documents http.Handlers.
type Handlers struct {
	// Admitter takes events from relays; nil refuses them.
	Admitter            Admitter
	Splitter            Splitter
	Publisher           Publisher
	ValidateFingerprint bool
	Log                 zerolog.Logger
	// EventLimit is each relay's events-per-second budget on the connection
	// path, keyed on the relay DID and charged by the parsed batch length
	// once the body parses and before admission (see admit.WithCharge). Nil
	// turns it off.
	EventLimit *httpmw.KeyedLimiter
	// OnRateLimited counts a request EventLimit refused. May be nil.
	OnRateLimited func()
	// ConnectionRequestTimeout is the one deadline a connection request runs
	// under, from the handler's start: body read, admission (still capped by
	// AdmitTimeout inside it), blob uploads and the publish-ack wait all share
	// it, so their sum can't outrun the listener's WriteTimeout. main sets it
	// below that WriteTimeout so the 503 + Retry-After a spent deadline
	// produces is written, not cut off. Zero sets no deadline.
	ConnectionRequestTimeout time.Duration
	// DocumentsRequestTimeout is the same for POST /v2/documents (token check,
	// blob upload, publish). Zero sets no deadline.
	DocumentsRequestTimeout time.Duration

	refusalOnce sync.Once
	refusalLog  *rate.Limiter
}

// refusalLogsPerMinute caps the Warn lines a process writes for refused
// requests, so a relay hammering a refusal cannot flood the log.
const refusalLogsPerMinute = 5

// logRefusal writes one sampled Warn for a request the node refused as
// forbidden or not from a relay, or whose body it never received: the source, the reason and the first event's
// id, never the events or their signatures. firstEvent is only called when the
// line is written.
func (h *Handlers) logRefusal(source, reason string, firstEvent func() string) {
	h.refusalOnce.Do(func() {
		h.refusalLog = rate.NewLimiter(rate.Every(time.Minute/refusalLogsPerMinute), refusalLogsPerMinute)
	})
	if !h.refusalLog.Allow() {
		return
	}
	ev := h.Log.Warn().Str("source", source).Str("reason", truncate(reason, 200))
	if firstEvent != nil {
		ev = ev.Str("first_event_id", truncate(firstEvent(), 100))
	}
	ev.Msg("request refused")
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// firstEventID is the id of the first event in a request body, "" when it does
// not parse as a CloudEvent or an array of them.
func firstEventID(body []byte) string {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) == 0 {
		return ""
	}
	var head struct {
		ID string `json:"id"`
	}
	if trimmed[0] == '[' {
		var events []struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(trimmed, &events) != nil || len(events) == 0 {
			return ""
		}
		return events[0].ID
	}
	if json.Unmarshal(trimmed, &head) != nil {
		return ""
	}
	return head.ID
}

// Connection handles mTLS ingest. Source identity is the relay DID the client
// certificate names, injected by the server middleware; the relay's signed
// CloudEvents go to the Admitter unchanged. Connection-license ingest (a
// license address as the source, its payloads rewritten to did:erc721) is
// retired, so a source that is not a DID is refused.
func (h *Handlers) Connection() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := withRequestTimeout(r.Context(), h.ConnectionRequestTimeout)
		defer cancel()
		source, ok := server.SourceFromContext(ctx)
		if !ok {
			server.CountAdmit(server.OutcomeNotRelay)
			http.Error(w, "missing client identity", http.StatusUnauthorized)
			return
		}
		if !strings.HasPrefix(source, "did:") {
			server.CountAdmit(server.OutcomeNotRelay)
			h.logRefusal(source, "source names no relay DID", nil)
			w.Header().Set(server.RefusalHeader, server.RefusalRelay)
			http.Error(w, server.NotARelayMessage, http.StatusForbidden)
			return
		}
		// nodectl e2e matches this text (relay ingest is off on this din).
		if h.Admitter == nil {
			server.CountAdmit(server.OutcomeForbidden)
			h.logRefusal(source, "relay ingest is off on this node", nil)
			w.Header().Set(server.RefusalHeader, server.RefusalRelay)
			http.Error(w, "this node takes no events from sources", http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			h.refuseBodyRead(w, source, err)
			return
		}

		admitCtx := ctx
		if ingest.IsRefusals(r.Header.Get("Accept")) {
			admitCtx = admit.WithEveryRefusal(ctx)
		}
		events, err := h.admit(admitCtx, source, body)
		if err != nil {
			var refused *admit.RefusedError
			if errors.As(err, &refused) { // only when the relay asked
				w = &listing{ResponseWriter: w, refused: refused.Refused}
			}
			h.refuse(w, source, body, err)
			return
		}

		// dis semantics: a fingerprint that fails validation is dropped (bad
		// VIN) or 400s the request (conversion failure), but valid sibling
		// events from the same payload are still persisted first. Split every
		// surviving event up front, then PublishBatch pipelines all their acks
		// in one round-trip window instead of blocking per event (load review #2).
		var validationErr error
		survivors := events
		if h.ValidateFingerprint {
			survivors = make([]cloudevent.RawEvent, 0, len(events))
			for i := range events {
				if err := fpvalidate.Validate(ctx, events[i]); err != nil {
					if errors.Is(err, fpvalidate.ErrInvalidVIN) {
						h.Log.Warn().Str("source", source).Str("id", events[i].ID).Msg("dropping fingerprint with invalid VIN")
					} else {
						validationErr = errors.Join(validationErr, fmt.Errorf("%w: validating fingerprint %s: %w", convert.ErrValidation, events[i].ID, err))
					}
					continue
				}
				survivors = append(survivors, events[i])
			}
		}
		toPublish, splitErr := h.splitAll(ctx, dedupe(survivors))
		// Past the deadline the acks can't be awaited: answer 503 now, while the
		// response still fits the WriteTimeout. Blobs already uploaded are not
		// orphans for long: the retry's identical keys overwrite them.
		if err := ctx.Err(); err != nil {
			h.refuse(w, source, body, fmt.Errorf("request deadline spent before publish: %w", err))
			return
		}
		// Publish errors take precedence over split/validation faults, matching the old
		// serial loop (which returned a publish error before checking anything else).
		if err := h.Publisher.PublishBatch(ctx, toPublish); err != nil {
			h.refuse(w, source, body, err)
			return
		}
		if splitErr != nil {
			h.refuse(w, source, body, splitErr)
			return
		}
		if validationErr != nil {
			h.refuse(w, source, body, validationErr)
			return
		}
		server.CountAdmit(server.OutcomeOK)
		if slices.ContainsFunc(events, func(e cloudevent.RawEvent) bool { return !ingest.StoredTime(e.Time).Equal(e.Time) }) {
			w.Header().Set(server.NoticeHeader, server.NoticeTimeCut)
		}
		w.WriteHeader(http.StatusOK)
	})
}

// listing turns the one plain-text answer http.Error writes to it into
// ingest.Refusals. The status and the other headers stay as they are.
type listing struct {
	http.ResponseWriter
	refused []ingest.Refused
}

func (l *listing) WriteHeader(status int) {
	l.Header().Set("Content-Type", ingest.RefusalsType)
	l.ResponseWriter.WriteHeader(status)
}

func (l *listing) Write(text []byte) (int, error) {
	b, err := ingest.Marshal(strings.TrimSpace(string(text)), l.refused)
	if err != nil {
		return 0, err
	}
	if _, err := l.ResponseWriter.Write(b); err != nil {
		return 0, err
	}
	return len(text), nil
}

// DocumentAuthenticator checks a /v2/documents request's access token and
// DPoP proof; implemented by *documents.Checker.
type DocumentAuthenticator interface {
	Authenticate(r *http.Request) (*documents.Token, error)
}

// documentAccepted is the answer to a stored document.
type documentAccepted struct {
	ID string `json:"id"`
}

// Documents handles POST /v2/documents: a document a person writes about a
// did:dimo car they control, under an access token from dauth's /exchange
// (internal/documents). The event is stored in the lake table dq reads
// documents from, and answered 202 with its id.
func (h *Handlers) Documents(auth DocumentAuthenticator) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := withRequestTimeout(r.Context(), h.DocumentsRequestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "OPTIONS, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		tok, err := auth.Authenticate(r)
		if err != nil {
			h.writeError(w, err)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, documents.MaxBodyBytes))
		if err != nil {
			h.writeError(w, err)
			return
		}
		event, err := documents.Check(tok, body)
		if err != nil {
			h.writeError(w, err)
			return
		}
		if err := h.publishOne(ctx, event); err != nil {
			h.writeError(w, err)
			return
		}
		h.Log.Info().Str("subject", event.Subject).Str("type", event.Type).Str("id", event.ID).
			Str("source", event.Source).Msg("document stored")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(documentAccepted{ID: event.ID})
	})
}

// split externalizes an oversized payload, producing the StoredEvent that will
// be published. A failure the splitter did not class as the sender's
// (convert.ErrValidation) is a storage failure or a spent deadline:
// objstore.ErrUnavailable, a retryable 503.
func (h *Handlers) split(ctx context.Context, event cloudevent.RawEvent) (cloudevent.StoredEvent, error) {
	stored, err := h.Splitter.MaybeSplit(ctx, event)
	if err != nil {
		if !errors.Is(err, convert.ErrValidation) && !errors.Is(err, objstore.ErrUnavailable) {
			err = fmt.Errorf("%w: %w", objstore.ErrUnavailable, err)
		}
		return cloudevent.StoredEvent{}, fmt.Errorf("splitting event %s: %w", event.ID, err)
	}
	return stored, nil
}

// splitAll splits events at most splitConcurrency at a time under ctx and
// returns the ones that split, in request order, with every failure joined.
// One event's failure does not abort its siblings: the old serial loop
// published every sibling before the failing one, so the caller publishes the
// siblings that split and then surfaces the error.
func (h *Handlers) splitAll(ctx context.Context, events []cloudevent.RawEvent) ([]*cloudevent.StoredEvent, error) {
	stored := make([]cloudevent.StoredEvent, len(events))
	errs := make([]error, len(events))
	var g errgroup.Group
	g.SetLimit(splitConcurrency)
	for i := range events {
		g.Go(func() error {
			stored[i], errs[i] = h.split(ctx, events[i])
			return nil
		})
	}
	_ = g.Wait()
	out := make([]*cloudevent.StoredEvent, 0, len(events))
	for i := range stored {
		if errs[i] == nil {
			out = append(out, &stored[i])
		}
	}
	return out, errors.Join(errs...)
}

// publishOne splits and durably publishes a single event — the documents path,
// which never fans out.
func (h *Handlers) publishOne(ctx context.Context, event cloudevent.RawEvent) error {
	stored, err := h.split(ctx, event)
	if err != nil {
		return err
	}
	return h.Publisher.Publish(ctx, &stored)
}

// refuseBodyRead answers a connection request whose body could not be read.
// A body over its cap (413) or shed by the body budget (429) maps as usual;
// anything else is the sender not finishing its body (the listener's
// ReadTimeout, a disconnect, a broken connection): 408, counted invalid and
// logged through the sampled refusal Warn, since a stalled relay is no din
// failure.
func (h *Handlers) refuseBodyRead(w http.ResponseWriter, source string, err error) {
	var maxBytes *http.MaxBytesError
	if errors.As(err, &maxBytes) || errors.Is(err, httpmw.ErrBodyBudget) {
		h.refuse(w, source, nil, err)
		return
	}
	server.CountAdmit(server.OutcomeInvalid)
	h.logRefusal(source, "reading request body: "+err.Error(), nil)
	http.Error(w, "request body not received in time", http.StatusRequestTimeout)
}

// dedupe drops every event identical to an earlier one in the batch, keeping
// the first: the same JetStream Msg-Id (header key) and the same data. Such a
// duplicate splits to the same blob key, so two uploads of one object race
// (GCS refuses a second write to an object within about a second, which would
// 503 the relay into resending the same batch forever), and JetStream's
// Msg-Id dedupe would drop its publish anyway.
func dedupe(events []cloudevent.RawEvent) []cloudevent.RawEvent {
	if len(events) < 2 {
		return events
	}
	type eventKey struct {
		msgID string
		data  [sha256.Size]byte
	}
	seen := make(map[eventKey]struct{}, len(events))
	out := events[:0:0]
	for i := range events {
		k := eventKey{msgID: stream.MsgID(&events[i].CloudEventHeader), data: dataDigest(&events[i])}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, events[i])
	}
	return out
}

// dataDigest is a SHA-256 over an event's data and data_base64, kept apart
// by a length prefix.
func dataDigest(ev *cloudevent.RawEvent) [sha256.Size]byte {
	d := sha256.New()
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(ev.Data)))
	d.Write(n[:])
	d.Write(ev.Data)
	d.Write([]byte(ev.DataBase64))
	var sum [sha256.Size]byte
	d.Sum(sum[:0])
	return sum
}

// refuse answers a failed connection request and counts it in din_admit_total
// under the outcome writeError reports. A forbidden request also gets a
// sampled Warn.
func (h *Handlers) refuse(w http.ResponseWriter, source string, body []byte, err error) {
	outcome := h.writeError(w, err)
	if outcome == "" {
		return
	}
	server.CountAdmit(outcome)
	if outcome == server.OutcomeForbidden {
		h.logRefusal(source, err.Error(), func() string { return firstEventID(body) })
	}
}

// writeError maps error classes to HTTP statuses: validation faults are the
// caller's (400), a body or batch over its cap is 413, a refused source 403,
// a body read shed by the in-flight body budget 429, an unacknowledged
// publish, unfinished admission, failed blob upload or spent request deadline
// is retryable (503), everything else is ours (500). A batch whose events
// failed both ways answers the retryable 503, so the event the store dropped
// is resent; the invalid one is refused on its own next time. A 400 or 403 a
// relay can get also names what was refused in server.RefusalHeader; set here,
// it cannot disagree with the status. It returns the
// din_admit_total outcome of the answer: forbidden for a 403; invalid for a
// 400 or 413; limited for the relay events-per-second 429; unavailable for a
// 503 or a 500 (the sender retries; the 500 is ours); "" for the documents
// answers (401, and
// the documents 403 and 503, which belong to the documents listener) and for
// a body-budget shed, which the budget's own hook already counted.
func (h *Handlers) writeError(w http.ResponseWriter, err error) string {
	var maxBytes *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytes):
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return server.OutcomeInvalid
	case errors.Is(err, httpmw.ErrBodyBudget):
		// Shed part-way through the body; the budget already counted it.
		w.Header().Set("Retry-After", "1")
		http.Error(w, err.Error(), http.StatusTooManyRequests)
		return ""
	case errors.Is(err, admit.ErrRateLimited):
		var limited *admit.RateLimitedError
		wait := time.Second
		if errors.As(err, &limited) && limited.RetryAfter > 0 {
			wait = limited.RetryAfter
		}
		if h.OnRateLimited != nil {
			h.OnRateLimited()
		}
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
		http.Error(w, "too many events a second, retry after the delay", http.StatusTooManyRequests)
		return server.OutcomeLimited
	case errors.Is(err, admit.ErrTooManyEvents):
		// Deterministic like the size cap: the relay must split the batch.
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return server.OutcomeInvalid
	case errors.Is(err, stream.ErrPayloadTooLarge):
		// Deterministic — the event exceeds NATS max_payload. Map to 413, not the
		// retryable 503, so the device doesn't re-send the identical oversized
		// payload forever.
		http.Error(w, "event exceeds maximum payload size", http.StatusRequestEntityTooLarge)
		return server.OutcomeInvalid
	case errors.Is(err, documents.ErrUnauthorized):
		w.Header().Set("WWW-Authenticate", `DPoP algs="ES256 RS256"`)
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return ""
	case errors.Is(err, documents.ErrForbidden):
		http.Error(w, err.Error(), http.StatusForbidden)
		return ""
	case errors.Is(err, documents.ErrUnavailable):
		w.Header().Set("Retry-After", "1")
		http.Error(w, "documents temporarily unavailable", http.StatusServiceUnavailable)
		return ""
	case errors.Is(err, admit.ErrForbidden):
		refusal := server.RefusalSignature
		var grant *admit.Refusal
		if errors.As(err, &grant) {
			refusal = server.RefusalGrant + ":" + grant.Code
		}
		w.Header().Set(server.RefusalHeader, refusal)
		http.Error(w, err.Error(), http.StatusForbidden)
		return server.OutcomeForbidden
	case errors.Is(err, admit.ErrUnavailable):
		h.Log.Warn().Err(err).Msg("source admission unavailable")
		w.Header().Set("Retry-After", "5")
		http.Error(w, "authorization temporarily unavailable", http.StatusServiceUnavailable)
		return server.OutcomeUnavailable
	case errors.Is(err, objstore.ErrUnavailable),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		h.Log.Warn().Err(err).Msg("blob storage unavailable or request deadline spent")
		w.Header().Set("Retry-After", "5")
		http.Error(w, "ingest temporarily unavailable", http.StatusServiceUnavailable)
		return server.OutcomeUnavailable
	case errors.Is(err, convert.ErrValidation):
		w.Header().Set(server.RefusalHeader, server.RefusalEvent)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return server.OutcomeInvalid
	case errors.Is(err, stream.ErrUnavailable):
		w.Header().Set("Retry-After", "5")
		http.Error(w, "ingest temporarily unavailable", http.StatusServiceUnavailable)
		return server.OutcomeUnavailable
	default:
		h.Log.Error().Err(err).Msg("ingest request failed")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return server.OutcomeUnavailable
	}
}
