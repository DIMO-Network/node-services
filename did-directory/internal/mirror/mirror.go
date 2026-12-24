// Package mirror runs a did-directory as a verified, read-only copy of the
// central registry.
//
// A mirror pulls the central registry's GET /export in seq order and runs
// every operation through the checks stored history is held to
// (handlers.Validator.CheckReplay: what POST /:did runs, less the rules that
// apply only to a new operation, such as the app profile) before it stores
// it, at the central registry's seq and createdAt. Registry
// operations are self-certifying, so a mirror can fall behind or stop, but
// it cannot be made to serve an operation the central registry could not
// have accepted. On the first operation that fails a check it halts: it
// applies nothing more, since every later operation of that DID chains on the
// one it refused, and keeps serving what it has.
//
// It serves the read routes from its own store while it is fresh: it has
// confirmed within MaxLag that it holds everything the upstream holds. Past
// that every read goes to the upstream, and is refused (503) when the
// upstream does not answer. A read of a DID it does not hold yet also goes to
// the upstream, so a DID created moments ago resolves (read-your-writes). So
// does a read that asks for the latest with Cache-Control: no-cache, which is
// how a reader that must see an update made moments ago (the org host's
// register check) gets past the mirror's copy; it is refused (503) when the
// upstream does not answer. It refuses writes: clients submit to the central
// registry directly.
package mirror

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/replay"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// Response headers a mirror sets on every read.
const (
	// SeqHeader is the last seq the mirror applied.
	SeqHeader = handlers.SeqHeader
	// LagHeader is how long ago, in milliseconds, the mirror last confirmed
	// it held everything the upstream held. Absent before the first time.
	LagHeader = "X-Registry-Lag-Ms"
	// SourceHeader is "upstream" on a read the central registry answered.
	SourceHeader = "X-Registry-Source"
)

const (
	// maxLineBytes bounds one export line: an operation is at most
	// did.MaxOperationBytes, embedded as an object (not re-escaped), and the
	// line wraps it in its receipt and a few short fields. The 4x is generous
	// margin.
	maxLineBytes = 4*did.MaxOperationBytes + 16<<10
	// maxForwardBytes bounds a read forwarded to the upstream. The largest is
	// an audit log at MAX_OPERATIONS_PER_DID full-size operations.
	maxForwardBytes = 128 << 20
	forwardTimeout  = 3 * time.Second
	maxBackoff      = 10 * time.Second
	// pauseAlert is how long a pause lasts before it is logged as an error.
	pauseAlert = 15 * time.Minute
)

// Options configures a Mirror.
type Options struct {
	// Upstream is the central registry's base URL, without a trailing slash.
	Upstream string
	// PageSize is the export page the mirror asks for; the upstream may cap it.
	PageSize int
	// PollInterval is how often a caught-up mirror polls.
	PollInterval time.Duration
	// MaxLag is how stale the mirror may be before reads go to the upstream.
	MaxLag time.Duration
	// Network is REGISTRY_NETWORK, the central registry's, and RootPins are the
	// root keys pinned for it. They are the store's too. A log for another
	// network, or one whose entries another root signed, halts the mirror.
	Network  string
	RootPins []did.RootPin
	// MaxOps is MAX_OPERATIONS_PER_DID. Set it to the central registry's.
	MaxOps int
	// Client fetches from the upstream. Defaults to a 10 s timeout client
	// that does not follow redirects.
	Client *http.Client
	// Now is the clock. Defaults to time.Now.
	Now func() time.Time
}

// Halt is the record a mirror stopped at. Reason has the text of the rule it
// breaks.
type Halt struct {
	Seq    int64     `json:"seq"`
	DID    string    `json:"did"`
	CID    string    `json:"cid"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

func (h *Halt) Error() string {
	return fmt.Sprintf("mirror halted at seq %d (%s): %s", h.Seq, h.DID, h.Reason)
}

// Status is a mirror's progress, as /health reports it.
type Status struct {
	Upstream string `json:"upstream"`
	// Seq is the last seq applied; UpstreamSeq the upstream's head when it
	// was last asked.
	Seq         int64 `json:"seq"`
	UpstreamSeq int64 `json:"upstreamSeq"`
	// LagMs is how long ago the mirror last confirmed it held everything the
	// upstream held; nil before the first time.
	LagMs    *int64 `json:"lagMs"`
	MaxLagMs int64  `json:"maxLagMs"`
	// Stale is true when reads go to the upstream.
	Stale bool `json:"stale"`
	// PausedSince is set while the mirror waits at a record whose createdAt is
	// more than five minutes ahead of its clock. One of the two clocks is wrong.
	PausedSince *time.Time `json:"pausedSince,omitempty"`
	Halted      *Halt      `json:"halted,omitempty"`
}

// exportLine is what names a line of the export in a Halt. It is read without
// checks: did.DecodeLine decodes the line itself. A registry entry has no DID.
type exportLine struct {
	Seq int64  `json:"seq"`
	DID string `json:"did"`
	CID string `json:"cid"`
}

// Mirror replicates the central registry into a store.
type Mirror struct {
	opts     Options
	upstream *url.URL // opts.Upstream, parsed: forwards take only its scheme and host
	st       store.Store
	replay   *replay.Applier
	log      zerolog.Logger

	applied     atomic.Int64
	upstreamSeq atomic.Int64
	confirmed   atomic.Pointer[confirmation] // nil before the first
	pausedSince atomic.Pointer[time.Time]
	halt        atomic.Pointer[Halt]
	wasStale    atomic.Bool
}

// confirmation is a moment at which the mirror held everything the upstream held.
type confirmation struct {
	at       time.Time
	registry *did.RegistryState // what was in force
}

// New creates a mirror of opts.Upstream into st. Call Init before serving.
func New(st store.Store, opts Options, log zerolog.Logger) *Mirror {
	if opts.Client == nil {
		opts.Client = &http.Client{
			Timeout: 10 * time.Second,
			// The upstream answers reads itself; a redirect would send a
			// forwarded read somewhere it did not name.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.PageSize <= 0 {
		opts.PageSize = 100
	}
	upstream, err := url.Parse(opts.Upstream)
	if err != nil || upstream.Host == "" {
		// config.LoadConfig refuses such a URL; forwards then fail closed.
		upstream = &url.URL{}
	}
	m := &Mirror{
		opts:     opts,
		upstream: upstream,
		st:       st,
		replay:   replay.New(st, opts.Network, opts.MaxOps, opts.Now),
		log:      log.With().Str("component", "mirror").Str("upstream", opts.Upstream).Logger(),
	}
	m.wasStale.Store(true)
	return m
}

// Init resumes from the last seq the store holds. It fails on options that no
// log can be checked with.
func (m *Mirror) Init(ctx context.Context) error {
	if _, err := did.NewRegistryState(m.opts.Network, m.opts.RootPins); err != nil {
		return err
	}
	seq, err := m.st.HeadSeq(ctx)
	if err != nil {
		return fmt.Errorf("read the last applied seq: %w", err)
	}
	m.applied.Store(seq)
	m.log.Info().Int64("seq", seq).Msg("Mirror resuming")
	return nil
}

// Run syncs until ctx ends or the mirror halts. A halted mirror keeps serving.
func (m *Mirror) Run(ctx context.Context) {
	backoff := m.opts.PollInterval
	for ctx.Err() == nil {
		caughtUp, err := m.SyncPage(ctx)
		m.noteStale()
		var wait time.Duration
		switch {
		case m.halt.Load() != nil:
			return
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			m.logRetry(err, backoff)
			wait = backoff
			backoff = min(backoff*2, maxBackoff)
		case caughtUp:
			backoff = m.opts.PollInterval
			wait = m.opts.PollInterval
		default:
			backoff = m.opts.PollInterval
			continue // more pages waiting
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// logRetry logs why a page failed. A pause is an error after a while: nothing is
// applied as long as it lasts, and time alone may not end it.
func (m *Mirror) logRetry(err error, backoff time.Duration) {
	ev, msg := m.log.Warn(), "Mirror sync failed"
	if errors.Is(err, did.ErrCreatedAtFuture) {
		msg = "Mirror paused: the next record is dated too far ahead of this clock. Either this clock is behind, or the central registry's log runs ahead"
		if since := m.pausedSince.Load(); since != nil && m.opts.Now().Sub(*since) >= pauseAlert {
			ev = m.log.Error()
		}
	}
	ev.Err(err).Dur("retryIn", backoff).Msg(msg)
}

// errResume means that another replica wrote to the store, and applied is now
// where that one left off: the rest of the page is out of date.
var errResume = errors.New("resume from the store")

// SyncPage pulls one page of the upstream's export after the last applied
// seq and applies it in order. caughtUp is true when the mirror then holds
// everything the upstream held when it answered. A *Halt error means that a
// record failed verification and the mirror has stopped for good. Any other
// error is worth retrying: did.ErrCreatedAtFuture once the clock has moved on.
func (m *Mirror) SyncPage(ctx context.Context) (caughtUp bool, err error) {
	if h := m.halt.Load(); h != nil {
		return false, h
	}
	sent := m.opts.Now()
	after := m.applied.Load()

	u := fmt.Sprintf("%s/export?after=%d&limit=%d", m.opts.Upstream, after, m.opts.PageSize)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, err
	}
	resp, err := m.opts.Client.Do(req)
	if err != nil {
		return false, fmt.Errorf("fetch export: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return false, fmt.Errorf("fetch export: upstream answered %d", resp.StatusCode)
	}
	// A proxy's page is no log, and must not be read as one that breaks a rule.
	if err := checkType(resp, "application/jsonl"); err != nil {
		return false, fmt.Errorf("fetch export: %w", err)
	}

	// The upstream's head, read before the page. An upstream that predates
	// it sends none, and then only an empty page shows the mirror caught up.
	head := int64(-1)
	if v := resp.Header.Get(SeqHeader); v != "" {
		head, err = strconv.ParseInt(v, 10, 64)
		if err != nil {
			return false, fmt.Errorf("fetch export: bad %s %q", SeqHeader, v)
		}
		m.upstreamSeq.Store(head)
		if head < after {
			// The upstream holds less than the mirror applied from it: it was
			// reset or replaced. Nothing it serves now can chain on what the
			// mirror holds.
			return false, m.stop(&exportLine{Seq: head}, fmt.Sprintf(
				"the upstream's head seq %d is below the %d this mirror applied from it: the upstream was reset or is another registry; reset this mirror's store to follow it", head, after))
		}
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	sc.Split(wholeLines)
	n := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := m.apply(ctx, line); errors.Is(err, errResume) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		n++
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("read export: %w", err)
	}

	if head >= 0 {
		caughtUp = m.applied.Load() >= head
	} else {
		caughtUp = n == 0
		m.upstreamSeq.Store(m.applied.Load())
	}
	m.pausedSince.Store(nil)
	if !caughtUp {
		return false, nil
	}
	// Another replica may have stored an entry that this one, with older root
	// keys, cannot verify. It then holds something it must not serve.
	registry, err := m.st.Registry(ctx)
	if err != nil {
		return false, err
	}
	m.confirmed.Store(&confirmation{at: sent, registry: registry})
	return true, nil
}

// wholeLines splits text into lines, and fails on text after the last line break.
// The registry ends every line with one, so that text is a line cut short, and no
// verdict on it is possible.
func wholeLines(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) != 0 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	return 0, nil, nil
}

// checkType fails unless resp says that its body is of the media type want.
func checkType(resp *http.Response, want string) error {
	header := resp.Header.Get(fiber.HeaderContentType)
	if got, _, err := mime.ParseMediaType(header); err != nil || got != want {
		return fmt.Errorf("upstream answered with the content type %q, not %s", header, want)
	}
	return nil
}

// apply verifies one line of the export and stores its record. The line is whole,
// so one that does not decode never will: it holds a field that this mirror does
// not know, or is no line of a registry.
func (m *Mirror) apply(ctx context.Context, raw []byte) error {
	after := m.applied.Load()
	var rec exportLine
	if err := json.Unmarshal(raw, &rec); err != nil {
		return m.stop(&rec, fmt.Sprintf("the line after seq %d does not decode: %v", after, err))
	}
	if rec.Seq == 0 {
		return m.stop(&rec, "the export line carries no seq: the upstream predates mirroring")
	}
	if rec.Seq <= after {
		return m.stop(&rec, fmt.Sprintf("seq %d is not above the last applied seq %d", rec.Seq, after))
	}
	line, err := did.DecodeLine(raw)
	if err != nil {
		return m.stop(&rec, fmt.Sprintf("the line does not decode: %v", err))
	}

	err = m.replay.Apply(ctx, line)
	var refusal *replay.Refusal
	switch {
	case err == nil:
		m.applied.Store(rec.Seq)
		return nil
	case errors.As(err, &refusal):
		return m.stop(&rec, refusal.Err.Error())
	case errors.Is(err, replay.ErrOvertaken):
		seq, herr := m.st.HeadSeq(ctx)
		if herr != nil {
			return fmt.Errorf("read the last applied seq: %w", herr)
		}
		if seq > after {
			m.log.Debug().Err(err).Int64("seq", seq).Msg("Another replica was first: resuming from the store")
			m.applied.Store(seq)
			return errResume
		}
	case errors.Is(err, did.ErrCreatedAtFuture):
		now := m.opts.Now().UTC()
		m.pausedSince.CompareAndSwap(nil, &now)
	}
	return err
}

func (m *Mirror) stop(rec *exportLine, reason string) error {
	h := &Halt{Seq: rec.Seq, DID: rec.DID, CID: rec.CID, Reason: reason, At: m.opts.Now().UTC()}
	if m.halt.CompareAndSwap(nil, h) {
		m.log.Error().
			Int64("seq", h.Seq).Str("did", h.DID).Str("cid", h.CID).Str("reason", reason).
			Int64("applied", m.applied.Load()).
			Msg("MIRROR HALTED: a record from the upstream fails verification. Nothing after it is applied; " +
				"what was applied is still served, and reads go to the upstream once the lag bound passes.")
	}
	return m.halt.Load()
}

// Halted returns where the mirror stopped, or nil.
func (m *Mirror) Halted() *Halt { return m.halt.Load() }

// Applied is the last seq applied.
func (m *Mirror) Applied() int64 { return m.applied.Load() }

// Lag is how long ago the mirror last confirmed it held everything the
// upstream held; ok is false before the first time.
func (m *Mirror) Lag() (lag time.Duration, ok bool) {
	last := m.confirmed.Load()
	if last == nil {
		return 0, false
	}
	return m.opts.Now().Sub(last.at), true
}

// Stale reports whether reads go to the upstream: the mirror has not
// confirmed within MaxLag that it holds everything the upstream holds.
func (m *Mirror) Stale() bool {
	lag, ok := m.Lag()
	return !ok || lag > m.opts.MaxLag
}

func (m *Mirror) noteStale() {
	stale := m.Stale()
	if m.wasStale.Swap(stale) == stale {
		return
	}
	if stale {
		m.log.Warn().Int64("seq", m.applied.Load()).Dur("maxLag", m.opts.MaxLag).Msg("Mirror is stale: reads go to the upstream")
	} else {
		m.log.Info().Int64("seq", m.applied.Load()).Msg("Mirror caught up: serving reads")
	}
}

// Status reports the mirror's progress.
func (m *Mirror) Status() Status {
	s := Status{
		Upstream:    m.opts.Upstream,
		Seq:         m.applied.Load(),
		UpstreamSeq: m.upstreamSeq.Load(),
		MaxLagMs:    m.opts.MaxLag.Milliseconds(),
		Stale:       m.Stale(),
		PausedSince: m.pausedSince.Load(),
		Halted:      m.halt.Load(),
	}
	if lag, ok := m.Lag(); ok {
		ms := lag.Milliseconds()
		s.LagMs = &ms
	}
	return s
}

// Read wraps a read route. A fresh mirror answers from its store and asks the
// upstream only about a DID it does not hold; a stale one sends every read
// to the upstream, and so does any mirror for a read that asks for the latest
// (Cache-Control: no-cache).
func (m *Mirror) Read(local fiber.Handler) fiber.Handler {
	return func(c *fiber.Ctx) error {
		latest := asksForLatest(c)
		if latest || m.Stale() {
			fw, err := m.forward(c, latest)
			if err != nil {
				m.setHeaders(c)
				if latest {
					m.log.Warn().Err(err).Str("path", c.Path()).Msg("A read asked for the latest and the upstream did not answer: read refused")
					return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
						"error": "the read asked for the latest (Cache-Control: no-cache) and the central registry did not answer",
					})
				}
				m.log.Warn().Err(err).Str("path", c.Path()).Msg("Mirror is stale and the upstream did not answer: read refused")
				return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
					"error": "the registry mirror is behind and the central registry did not answer",
				})
			}
			m.log.Debug().Str("path", c.Path()).Int("status", fw.status).Bool("latest", latest).Msg("Read answered by the upstream")
			return m.send(c, fw)
		}

		if err := local(c); err != nil {
			return err
		}
		m.setHeaders(c)
		if c.Response().StatusCode() != fiber.StatusNotFound {
			return nil
		}
		// A DID the central registry accepted after the mirror's last poll.
		// Within the lag bound the local 404 stands if the upstream does not
		// answer.
		fw, err := m.forward(c, false)
		if err != nil || fw.status >= 500 {
			return nil //nolint:nilerr // the local 404 stands when the upstream does not answer
		}
		if fw.status != fiber.StatusNotFound {
			m.log.Debug().Str("path", c.Path()).Int("status", fw.status).Msg("Read of a DID this mirror does not hold yet answered by the upstream")
		}
		return m.send(c, fw)
	}
}

// RefuseWrite answers POST /:did on a mirror: clients submit to the central
// registry, named in the body.
func (m *Mirror) RefuseWrite(c *fiber.Ctx) error {
	c.Set(fiber.HeaderAllow, "GET, HEAD, OPTIONS")
	return c.Status(fiber.StatusMethodNotAllowed).JSON(fiber.Map{
		"error":    "this directory is a read-only mirror: submit operations to the central registry",
		"registry": m.opts.Upstream,
	})
}

func (m *Mirror) setHeaders(c *fiber.Ctx) {
	c.Set(SeqHeader, strconv.FormatInt(m.applied.Load(), 10))
	if lag, ok := m.Lag(); ok {
		c.Set(LagHeader, strconv.FormatInt(lag.Milliseconds(), 10))
	}
}

type forwarded struct {
	status      int
	contentType string
	body        []byte
}

// asksForLatest reports whether the request's Cache-Control carries the
// no-cache directive.
func asksForLatest(c *fiber.Ctx) bool {
	for d := range strings.SplitSeq(c.Get(fiber.HeaderCacheControl), ",") {
		if strings.EqualFold(strings.TrimSpace(d), "no-cache") {
			return true
		}
	}
	return false
}

// forward asks the upstream the same read. The target is the upstream's
// scheme and host with the request's routed path and query: nothing from the
// raw request line can name another host. A read that asks for the latest
// asks the upstream the same way, so it passes through a chain of mirrors to
// the central registry.
func (m *Mirror) forward(c *fiber.Ctx, latest bool) (*forwarded, error) {
	if m.upstream.Host == "" {
		return nil, errors.New("no upstream to forward to")
	}
	path := string(c.Request().URI().Path())
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("refusing to forward path %q", path)
	}
	target := &url.URL{
		Scheme:   m.upstream.Scheme,
		Host:     m.upstream.Host,
		Path:     strings.TrimRight(m.upstream.Path, "/") + path,
		RawQuery: string(c.Request().URI().QueryString()),
	}
	ctx, cancel := context.WithTimeout(c.UserContext(), forwardTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	if latest {
		req.Header.Set(fiber.HeaderCacheControl, "no-cache")
	}
	resp, err := m.opts.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxForwardBytes))
	if err != nil {
		return nil, err
	}
	return &forwarded{status: resp.StatusCode, contentType: resp.Header.Get(fiber.HeaderContentType), body: body}, nil
}

func (m *Mirror) send(c *fiber.Ctx, fw *forwarded) error {
	m.setHeaders(c)
	c.Set(SourceHeader, "upstream")
	if fw.contentType != "" {
		c.Set(fiber.HeaderContentType, fw.contentType)
	}
	return c.Status(fw.status).Send(fw.body)
}
