package handler

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/admit"
	"github.com/DIMO-Network/node-services/din/internal/convert"
	"github.com/DIMO-Network/node-services/din/internal/objstore"
	"github.com/DIMO-Network/node-services/din/internal/server"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/rs/zerolog"
)

// fakeAdmitter returns fixed events (or an error) and records its source.
type fakeAdmitter struct {
	events []cloudevent.RawEvent
	err    error
	source string
}

func (f *fakeAdmitter) Admit(_ context.Context, source string, _ []byte) ([]cloudevent.RawEvent, error) {
	f.source = source
	return f.events, f.err
}

func doSource(h *Handlers, source string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("body"))
	req = req.WithContext(server.WithSource(req.Context(), source))
	rec := httptest.NewRecorder()
	h.Connection().ServeHTTP(rec, req)
	return rec
}

// A DID source goes to the admitter.
func TestConnection_DIDSourceIsAdmitted(t *testing.T) {
	pub := &fakePublisher{}
	adm := &fakeAdmitter{events: []cloudevent.RawEvent{statusEvent("a")}}
	h := &Handlers{Admitter: adm, Splitter: passSplitter{}, Publisher: pub, Log: zerolog.Nop()}
	rec := doSource(h, "did:dimo:flespi")
	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d %s", rec.Code, rec.Body)
	}
	if adm.source != "did:dimo:flespi" || len(pub.lastBatch) != 1 {
		t.Fatalf("admitter source %q, published %d", adm.source, len(pub.lastBatch))
	}
}

// An event with a finer time than din stores is taken, and its sender hears that
// the signature won't hold over what is stored.
func TestConnection_SaysThatATimeIsCut(t *testing.T) {
	for d, want := range map[time.Duration]string{0: "", time.Millisecond: "", time.Millisecond + time.Microsecond: server.NoticeTimeCut} {
		whole, ev := statusEvent("a"), statusEvent("b")
		whole.Time = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		ev.Time = whole.Time.Add(d)
		pub := &fakePublisher{}
		h := &Handlers{Admitter: &fakeAdmitter{events: []cloudevent.RawEvent{whole, ev}}, Splitter: passSplitter{}, Publisher: pub, Log: zerolog.Nop()}
		rec := doSource(h, "did:dimo:flespi")
		if got := rec.Header().Get(server.NoticeHeader); rec.Code != http.StatusOK || len(pub.lastBatch) != 2 || got != want {
			t.Errorf("%s: status %d, %d published, notice %q, want %q", d, rec.Code, len(pub.lastBatch), got, want)
		}
	}
}

func TestConnection_DIDSourceErrors(t *testing.T) {
	for _, tc := range []struct {
		admitter Admitter
		want     int
	}{
		{nil, http.StatusForbidden},
		{&fakeAdmitter{err: fmt.Errorf("event 0: %w: no grant", admit.ErrForbidden)}, http.StatusForbidden},
		{&fakeAdmitter{err: fmt.Errorf("%w: org host down", admit.ErrUnavailable)}, http.StatusServiceUnavailable},
	} {
		pub := &fakePublisher{}
		h := &Handlers{Admitter: tc.admitter, Splitter: passSplitter{}, Publisher: pub, Log: zerolog.Nop()}
		rec := doSource(h, "did:dimo:flespi")
		if rec.Code != tc.want {
			t.Errorf("want %d, got %d %s", tc.want, rec.Code, rec.Body)
		}
		if pub.batchCalls != 0 {
			t.Errorf("nothing may be published on a refusal")
		}
	}
}

// A source that is not a DID (a connection-license address, the retired
// path) is refused with 403 and never reaches the admitter or the publisher.
func TestConnection_NonDIDSourceIsRefused(t *testing.T) {
	pub := &fakePublisher{}
	adm := &fakeAdmitter{events: []cloudevent.RawEvent{statusEvent("a")}}
	h := &Handlers{Admitter: adm, Splitter: passSplitter{}, Publisher: pub, Log: zerolog.Nop()}
	rec := doSource(h, "0x9c94C395cBcBDe662235E0A9d3bB87Ad708561BA")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "din takes events only from relays") {
		t.Fatalf("the refusal must point at relays, got %q", rec.Body)
	}
	if adm.source != "" || pub.batchCalls != 0 {
		t.Fatalf("a non-DID source must reach neither the admitter (%q) nor the publisher (%d)", adm.source, pub.batchCalls)
	}
}

// deadlineAdmitter reports whether it got a deadline and fails with the bare
// context error once it passes, as an unclassified client error would.
type deadlineAdmitter struct{ deadline time.Duration }

func (d *deadlineAdmitter) Admit(ctx context.Context, _ string, _ []byte) ([]cloudevent.RawEvent, error) {
	dl, ok := ctx.Deadline()
	if !ok {
		return nil, fmt.Errorf("admission must run under a deadline")
	}
	d.deadline = time.Until(dl)
	return nil, context.DeadlineExceeded
}

// Admission is bounded by AdmitTimeout, and a deadline it did not classify is
// a retryable 503, so the connection server's write budget holds.
func TestConnection_DIDSourceAdmissionIsBounded(t *testing.T) {
	pub := &fakePublisher{}
	adm := &deadlineAdmitter{}
	h := &Handlers{Admitter: adm, Splitter: passSplitter{}, Publisher: pub, Log: zerolog.Nop()}
	rec := doSource(h, "did:dimo:flespi")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("want 503, got %d %s", rec.Code, rec.Body)
	}
	if adm.deadline <= 0 || adm.deadline > AdmitTimeout {
		t.Fatalf("admission deadline %s, want within AdmitTimeout %s", adm.deadline, AdmitTimeout)
	}
}

// More events than the admitter's cap is a 413 that names the cap, decided
// before any signature is checked (the admitter here has no keys at all).
func TestConnection_TooManyEventsIs413(t *testing.T) {
	pub := &fakePublisher{}
	h := &Handlers{Admitter: &admit.Admitter{}, Splitter: passSplitter{}, Publisher: pub, Log: zerolog.Nop()}
	events := make([]string, admit.DefaultMaxEvents+1)
	for i := range events {
		events[i] = `{"specversion":"1.0","id":"x","source":"did:dimo:flespi","subject":"did:dimo:car1","type":"dimo.status"}`
	}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("["+strings.Join(events, ",")+"]"))
	req = req.WithContext(server.WithSource(req.Context(), "did:dimo:flespi"))
	rec := httptest.NewRecorder()
	h.Connection().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("want 413, got %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "at most 1000") {
		t.Fatalf("the refusal must name the cap, got %q", rec.Body)
	}
	if pub.batchCalls != 0 {
		t.Fatal("nothing may be published")
	}
}

// budgetBody fails every read the way the in-flight body budget does when a
// chunk cannot get budget.
type budgetBody struct{}

func (budgetBody) Read([]byte) (int, error) { return 0, httpmw.ErrBodyBudget }

// A body read shed by the in-flight budget mid-body is a retryable 429 with
// Retry-After 1, and nothing reaches admission.
func TestConnection_BodyBudgetMidBodyIs429(t *testing.T) {
	adm := &fakeAdmitter{}
	h := &Handlers{Admitter: adm, Splitter: passSplitter{}, Publisher: &fakePublisher{}, Log: zerolog.Nop()}
	req := httptest.NewRequest(http.MethodPost, "/", budgetBody{})
	req = req.WithContext(server.WithSource(req.Context(), "did:dimo:flespi"))
	rec := httptest.NewRecorder()
	// The connection server caps the body outside the handler, as here.
	req.Body = http.MaxBytesReader(rec, req.Body, 1<<20)
	h.Connection().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("want 429 + Retry-After 1, got %d %q %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
	}
	if adm.source != "" {
		t.Fatal("a shed body must not reach admission")
	}
}

// Over the size cap is still 413 with the budget wrapping the body.
func TestConnection_OverCapThroughBudgetIs413(t *testing.T) {
	h := &Handlers{Admitter: &fakeAdmitter{}, Splitter: passSplitter{}, Publisher: &fakePublisher{}, Log: zerolog.Nop()}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16)
		h.Connection().ServeHTTP(w, r)
	})
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", 64)))
	req = req.WithContext(server.WithSource(req.Context(), "did:dimo:flespi"))
	rec := httptest.NewRecorder()
	httpmw.NewBodyBudget(1<<20, nil).Middleware(16)(inner).ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("want 413, got %d %s", rec.Code, rec.Body)
	}
}

// Every 400 and 403 names what was refused, so a relay drops one vehicle's
// events only when that vehicle's grant is what is missing. An answer worth
// retrying carries no such header, even when part of the batch was invalid.
func TestRefusalHeader(t *testing.T) {
	refused := func(err error) Admitter { return &fakeAdmitter{err: fmt.Errorf("event 0 (a): %w", err)} }
	admits := &fakeAdmitter{events: []cloudevent.RawEvent{statusEvent("a")}}
	for name, tc := range map[string]struct {
		source   string
		admitter Admitter
		status   int
		want     string
	}{
		"no grant":       {admitter: refused(fmt.Errorf("%w: %w", admit.ErrForbidden, &admit.Refusal{Code: "not_covered"})), status: 403, want: "grant:not_covered"},
		"signature":      {admitter: refused(fmt.Errorf("%w: missing signature", admit.ErrForbidden)), status: 403, want: "signature"},
		"malformed":      {admitter: refused(fmt.Errorf("%w: no events", convert.ErrValidation)), status: 400, want: "event"},
		"org host down":  {admitter: refused(admit.ErrUnavailable), status: 503},
		"too many":       {admitter: refused(admit.ErrTooManyEvents), status: 413},
		"rate limited":   {admitter: refused(admit.ErrRateLimited), status: 429},
		"unclassified":   {admitter: refused(errors.New("boom")), status: 500},
		"ingest off":     {status: 403, want: "relay"},
		"not a relay":    {source: "0xabc", admitter: admits, status: 403, want: "relay"},
		"invalid + down": {admitter: refused(errors.Join(convert.ErrValidation, objstore.ErrUnavailable)), status: 503},
		"admitted":       {admitter: admits, status: 200},
	} {
		t.Run(name, func(t *testing.T) {
			h := &Handlers{Admitter: tc.admitter, Splitter: passSplitter{}, Publisher: &fakePublisher{}, Log: zerolog.Nop()}
			rec := doSource(h, cmp.Or(tc.source, "did:dimo:flespi"))
			if rec.Code != tc.status {
				t.Fatalf("status: want %d, got %d %s", tc.status, rec.Code, rec.Body)
			}
			if got := rec.Header().Get("X-Dimo-Refusal"); got != tc.want {
				t.Fatalf("X-Dimo-Refusal: want %q, got %q", tc.want, got)
			}
		})
	}
}
