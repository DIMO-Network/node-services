package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/convert"
	"github.com/DIMO-Network/node-services/din/internal/documents"
	"github.com/DIMO-Network/node-services/din/internal/objstore"
	"github.com/DIMO-Network/node-services/din/internal/server"
	"github.com/DIMO-Network/node-services/din/internal/split"
	"github.com/DIMO-Network/node-services/din/internal/stream"
	"github.com/rs/zerolog"
)

// fakePublisher records how it was called so a test can prove the connection
// handler pipelines via PublishBatch (load review #2) rather than the old
// per-event Publish loop, and can inject the publish outcome.
type fakePublisher struct {
	batchCalls  int
	singleCalls int
	lastBatch   []*cloudevent.StoredEvent
	batchErr    error
}

func (f *fakePublisher) Publish(context.Context, *cloudevent.StoredEvent) error {
	f.singleCalls++
	return nil
}

func (f *fakePublisher) PublishBatch(_ context.Context, events []*cloudevent.StoredEvent) error {
	f.batchCalls++
	f.lastBatch = events
	return f.batchErr
}

// passSplitter is an identity splitter — no externalization.
type passSplitter struct{}

func (passSplitter) MaybeSplit(_ context.Context, e cloudevent.RawEvent) (cloudevent.StoredEvent, error) {
	return cloudevent.StoredEvent{RawEvent: e}, nil
}

// failOnSplitter fails MaybeSplit for one event ID and passes the rest — used to prove a
// single event's split failure doesn't drop the siblings that split cleanly.
type failOnSplitter struct{ failID string }

func (s failOnSplitter) MaybeSplit(_ context.Context, e cloudevent.RawEvent) (cloudevent.StoredEvent, error) {
	if e.ID == s.failID {
		return cloudevent.StoredEvent{}, errors.New("split failed for " + e.ID)
	}
	return cloudevent.StoredEvent{RawEvent: e}, nil
}

func statusEvent(id string) cloudevent.RawEvent {
	return cloudevent.RawEvent{CloudEventHeader: cloudevent.CloudEventHeader{ID: id, Type: cloudevent.TypeStatus}}
}

// A split failure on ONE event of a multi-event payload must NOT drop the siblings that
// split cleanly — the old serial loop published every event before the failing one, so
// aborting the whole request here would silently lose already-good events (load review R3).
func TestConnection_SplitFailurePublishesGoodSiblings(t *testing.T) {
	pub := &fakePublisher{}
	h := &Handlers{
		Admitter:  &fakeAdmitter{events: []cloudevent.RawEvent{statusEvent("a"), statusEvent("b"), statusEvent("c")}},
		Splitter:  failOnSplitter{failID: "b"}, // the middle event fails to split
		Publisher: pub,
		Log:       zerolog.Nop(),
	}
	rec := doConnection(t, h)

	if len(pub.lastBatch) != 2 {
		t.Fatalf("good siblings still published: want 2 (a, c), got %d", len(pub.lastBatch))
	}
	if rec.Code == http.StatusOK {
		t.Fatalf("a split failure must still surface an error, not 200")
	}
}

func doConnection(t *testing.T, h *Handlers) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("body"))
	req = req.WithContext(server.WithSource(req.Context(), "did:dimo:flespi"))
	rec := httptest.NewRecorder()
	h.Connection().ServeHTTP(rec, req)
	return rec
}

// The connection handler must persist a multi-event payload through a single
// PublishBatch (all events in one pipelined round-trip), never the per-event
// Publish path — the load review #2 fix.
func TestConnection_MultiEventUsesPublishBatch(t *testing.T) {
	pub := &fakePublisher{}
	h := &Handlers{
		Admitter:  &fakeAdmitter{events: []cloudevent.RawEvent{statusEvent("a"), statusEvent("b"), statusEvent("c")}},
		Splitter:  passSplitter{},
		Publisher: pub,
		Log:       zerolog.Nop(),
	}
	rec := doConnection(t, h)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d", rec.Code)
	}
	if pub.batchCalls != 1 {
		t.Fatalf("PublishBatch calls: want 1, got %d", pub.batchCalls)
	}
	if pub.singleCalls != 0 {
		t.Fatalf("serial Publish calls: want 0 (must not fall back to per-event), got %d", pub.singleCalls)
	}
	if len(pub.lastBatch) != 3 {
		t.Fatalf("batched events: want 3, got %d", len(pub.lastBatch))
	}
}

// An unacked publish (ErrUnavailable) is retryable → 503; a max-payload
// rejection is deterministic → 413. Both must round-trip through the batch path.
func TestConnection_PublishErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"unavailable is 503", stream.ErrUnavailable, http.StatusServiceUnavailable},
		{"too-large is 413", stream.ErrPayloadTooLarge, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub := &fakePublisher{batchErr: tc.err}
			h := &Handlers{
				Admitter:  &fakeAdmitter{events: []cloudevent.RawEvent{statusEvent("a"), statusEvent("b")}},
				Splitter:  passSplitter{},
				Publisher: pub,
				Log:       zerolog.Nop(),
			}
			rec := doConnection(t, h)
			if rec.Code != tc.want {
				t.Fatalf("status: want %d, got %d", tc.want, rec.Code)
			}
		})
	}
}

// A malformed event is the caller's fault (400) and must never reach the
// publisher.
func TestConnection_ValidationErrorIs400(t *testing.T) {
	pub := &fakePublisher{}
	h := &Handlers{
		// Joined so errors.Is(convert.ErrValidation) holds → writeError maps to 400.
		Admitter:  &fakeAdmitter{err: errors.Join(convert.ErrValidation, errors.New("bad payload"))},
		Splitter:  passSplitter{},
		Publisher: pub,
		Log:       zerolog.Nop(),
	}
	rec := doConnection(t, h)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d", rec.Code)
	}
	if pub.batchCalls != 0 {
		t.Fatalf("publisher must not be called on a validation error, got %d batch calls", pub.batchCalls)
	}
}

// sleepSplitter ignores ctx and sleeps d before passing the event through: the
// worst case, a store client that does not honour the request deadline.
type sleepSplitter struct{ d time.Duration }

func (s sleepSplitter) MaybeSplit(_ context.Context, e cloudevent.RawEvent) (cloudevent.StoredEvent, error) {
	time.Sleep(s.d)
	return cloudevent.StoredEvent{RawEvent: e}, nil
}

// blockSplitter waits for the request deadline and returns its error, like a
// store client that honours ctx.
type blockSplitter struct{}

func (blockSplitter) MaybeSplit(ctx context.Context, _ cloudevent.RawEvent) (cloudevent.StoredEvent, error) {
	<-ctx.Done()
	return cloudevent.StoredEvent{}, ctx.Err()
}

// A request whose splits run past the one request deadline is answered 503 +
// Retry-After 5 before the server's WriteTimeout, and nothing is published:
// the acks could not be awaited anyway.
func TestConnection_SplitPastRequestDeadlineIs503(t *testing.T) {
	for name, sp := range map[string]Splitter{
		"ignores ctx": sleepSplitter{d: 200 * time.Millisecond},
		"honours ctx": blockSplitter{},
	} {
		t.Run(name, func(t *testing.T) {
			pub := &fakePublisher{}
			h := &Handlers{
				Admitter:                 &fakeAdmitter{events: []cloudevent.RawEvent{statusEvent("a")}},
				Splitter:                 sp,
				Publisher:                pub,
				Log:                      zerolog.Nop(),
				ConnectionRequestTimeout: 50 * time.Millisecond,
			}
			before := admitCount(server.OutcomeUnavailable)
			start := time.Now()
			rec := doConnection(t, h)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status: want 503, got %d", rec.Code)
			}
			if got := rec.Header().Get("Retry-After"); got != "5" {
				t.Fatalf("Retry-After: want 5, got %q", got)
			}
			if pub.batchCalls != 0 {
				t.Fatalf("publish after the deadline: %d batch calls", pub.batchCalls)
			}
			if got := admitCount(server.OutcomeUnavailable) - before; got != 1 {
				t.Fatalf("din_admit_total unavailable: want +1, got %v", got)
			}
			if el := time.Since(start); el > 2*time.Second {
				t.Fatalf("answer took %v", el)
			}
		})
	}
}

// A split failure is a storage failure: 503 + Retry-After 5, counted as
// unavailable, never the 500 that tells the relay nothing.
func TestConnection_SplitErrorIs503(t *testing.T) {
	pub := &fakePublisher{}
	h := &Handlers{
		Admitter:  &fakeAdmitter{events: []cloudevent.RawEvent{statusEvent("a"), statusEvent("b")}},
		Splitter:  failOnSplitter{failID: "b"},
		Publisher: pub,
		Log:       zerolog.Nop(),
	}
	before := admitCount(server.OutcomeUnavailable)
	rec := doConnection(t, h)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status: want 503, got %d", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "5" {
		t.Fatalf("Retry-After: want 5, got %q", got)
	}
	if got := admitCount(server.OutcomeUnavailable) - before; got != 1 {
		t.Fatalf("din_admit_total unavailable: want +1, got %v", got)
	}
}

// failingStore fails every PutObject.
type failingStore struct{}

func (failingStore) PutObject(context.Context, string, []byte) error {
	return errors.New("bucket on fire")
}

func bigEvent(id string, data string) cloudevent.RawEvent {
	ev := statusEvent(id)
	ev.Subject = "did:erc721:1:0xV:1"
	ev.Time = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ev.DataContentType = "application/octet-stream"
	ev.DataBase64 = data
	return ev
}

// The real splitter's put failure reaches the relay as 503 + Retry-After 5;
// an undecodable data_base64 is the relay's fault, a 400 it must not retry.
func TestConnection_RealSplitterErrorMapping(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))
	cases := []struct {
		name  string
		store split.ObjectStore
		data  string
		want  int
		retry string
	}{
		{"put failure is 503", failingStore{}, good, http.StatusServiceUnavailable, "5"},
		{"bad base64 is 400", failingStore{}, "!!!not-base64!!!" + strings.Repeat("A", 64), http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handlers{
				Admitter:  &fakeAdmitter{events: []cloudevent.RawEvent{bigEvent("a", tc.data)}},
				Splitter:  split.New(tc.store, "", 16),
				Publisher: &fakePublisher{},
				Log:       zerolog.Nop(),
			}
			rec := doConnection(t, h)
			if rec.Code != tc.want {
				t.Fatalf("status: want %d, got %d", tc.want, rec.Code)
			}
			if got := rec.Header().Get("Retry-After"); got != tc.retry {
				t.Fatalf("Retry-After: want %q, got %q", tc.retry, got)
			}
		})
	}
}

// concurrencySplitter records the most MaybeSplit calls in flight at once.
type concurrencySplitter struct {
	mu       sync.Mutex
	inflight int
	peak     int
}

func (s *concurrencySplitter) MaybeSplit(_ context.Context, e cloudevent.RawEvent) (cloudevent.StoredEvent, error) {
	s.mu.Lock()
	s.inflight++
	s.peak = max(s.peak, s.inflight)
	s.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	s.inflight--
	s.mu.Unlock()
	return cloudevent.StoredEvent{RawEvent: e}, nil
}

// Blobs upload at most four at a time, and the batch keeps the request's
// event order.
func TestConnection_SplitsRunFourAtATime(t *testing.T) {
	var events []cloudevent.RawEvent
	for i := range 12 {
		events = append(events, statusEvent(fmt.Sprintf("e%02d", i)))
	}
	sp := &concurrencySplitter{}
	pub := &fakePublisher{}
	h := &Handlers{Admitter: &fakeAdmitter{events: events}, Splitter: sp, Publisher: pub, Log: zerolog.Nop()}
	rec := doConnection(t, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d", rec.Code)
	}
	if sp.peak != 4 {
		t.Fatalf("peak concurrent splits: want 4, got %d", sp.peak)
	}
	if len(pub.lastBatch) != len(events) {
		t.Fatalf("batch: want %d events, got %d", len(events), len(pub.lastBatch))
	}
	for i, ev := range pub.lastBatch {
		if ev.ID != events[i].ID {
			t.Fatalf("batch[%d] = %s, want %s: order lost", i, ev.ID, events[i].ID)
		}
	}
}

// Admission runs inside the one request deadline: a request budget shorter
// than AdmitTimeout bounds admission too.
func TestConnection_AdmissionRunsInsideRequestDeadline(t *testing.T) {
	a := &deadlineAdmitter{}
	h := &Handlers{Admitter: a, Splitter: passSplitter{}, Publisher: &fakePublisher{}, Log: zerolog.Nop(),
		ConnectionRequestTimeout: time.Second}
	rec := doConnection(t, h)
	if a.deadline <= 0 || a.deadline > time.Second {
		t.Fatalf("admission deadline %v, want within the 1s request budget", a.deadline)
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status: want 503, got %d", rec.Code)
	}
}

// deadlineAuth records the deadline the documents request runs under.
type deadlineAuth struct {
	left time.Duration
	ok   bool
}

func (a *deadlineAuth) Authenticate(r *http.Request) (*documents.Token, error) {
	var dl time.Time
	dl, a.ok = r.Context().Deadline()
	a.left = time.Until(dl)
	return nil, documents.ErrUnauthorized
}

// The documents request runs under its own one deadline from the start, token
// check included.
func TestDocuments_RunsInsideRequestDeadline(t *testing.T) {
	a := &deadlineAuth{}
	h := &Handlers{Splitter: passSplitter{}, Publisher: &fakePublisher{}, Log: zerolog.Nop(),
		DocumentsRequestTimeout: time.Second}
	rec := httptest.NewRecorder()
	h.Documents(a).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v2/documents", strings.NewReader("{}")))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status: want 401, got %d", rec.Code)
	}
	if !a.ok {
		t.Fatal("documents request ran without a deadline")
	}
	if a.left <= 0 || a.left > time.Second {
		t.Fatalf("documents deadline %v away, want within the 1s request budget", a.left)
	}
}

// onceStore takes each key once and refuses a second write to it, the way
// GCS answers 429 to a second write of one object within a second.
type onceStore struct {
	mu   sync.Mutex
	puts map[string]int
}

func (s *onceStore) PutObject(_ context.Context, key string, _ []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.puts == nil {
		s.puts = map[string]int{}
	}
	s.puts[key]++
	if s.puts[key] > 1 {
		return errors.New("429: object mutation rate exceeded")
	}
	return nil
}

// Two identical large events in one batch upload their blob once and the
// batch is admitted: the duplicate would race the same object key and, on
// GCS, 503 the relay into resending the same batch forever. JetStream's
// Msg-Id dedupe drops the duplicate publish anyway.
func TestConnection_DuplicateLargeEventsPutOnce(t *testing.T) {
	data := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 64))
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 64))
	store := &onceStore{}
	pub := &fakePublisher{}
	h := &Handlers{
		Admitter: &fakeAdmitter{events: []cloudevent.RawEvent{
			bigEvent("a", data), bigEvent("b", data), bigEvent("a", data), bigEvent("a", other),
		}},
		Splitter:  split.New(store, "", 16),
		Publisher: pub,
		Log:       zerolog.Nop(),
	}
	rec := doConnection(t, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d", rec.Code)
	}
	total := 0
	for key, n := range store.puts {
		if n != 1 {
			t.Fatalf("key %s written %d times", key, n)
		}
		total += n
	}
	// a, b and a-with-other-data are distinct; the second a is the duplicate.
	if total != 3 {
		t.Fatalf("puts: want 3, got %d", total)
	}
	if len(pub.lastBatch) != 3 {
		t.Fatalf("batch: want 3 events, got %d", len(pub.lastBatch))
	}
	for i, id := range []string{"a", "b", "a"} {
		if pub.lastBatch[i].ID != id {
			t.Fatalf("batch[%d] = %s, want %s: first occurrence order lost", i, pub.lastBatch[i].ID, id)
		}
	}
}

// writeError's precedence: a batch that failed both validation and storage
// answers the retryable 503, a cancelled request is 503, and a documents
// split failure the splitter did not class is a storage 503.
func TestWriteError_Precedence(t *testing.T) {
	docsSplitErr := (&Handlers{Splitter: failOnSplitter{failID: "d"}, Publisher: &fakePublisher{}}).
		publishOne(context.Background(), statusEvent("d"))
	cases := []struct {
		name string
		err  error
	}{
		{"validation joined with storage", errors.Join(
			fmt.Errorf("%w: bad fingerprint", convert.ErrValidation),
			fmt.Errorf("splitting event x: %w", objstore.ErrUnavailable))},
		{"storage joined with validation", errors.Join(
			fmt.Errorf("splitting event x: %w", objstore.ErrUnavailable),
			fmt.Errorf("%w: bad fingerprint", convert.ErrValidation))},
		{"context canceled", fmt.Errorf("request deadline spent before publish: %w", context.Canceled)},
		{"documents split error", docsSplitErr},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("no error to map")
			}
			rec := httptest.NewRecorder()
			outcome := (&Handlers{Log: zerolog.Nop()}).writeError(rec, tc.err)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status: want 503, got %d", rec.Code)
			}
			if got := rec.Header().Get("Retry-After"); got != "5" {
				t.Fatalf("Retry-After: want 5, got %q", got)
			}
			if outcome != server.OutcomeUnavailable {
				t.Fatalf("outcome: want unavailable, got %q", outcome)
			}
		})
	}
}
