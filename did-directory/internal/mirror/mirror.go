// Package mirror runs a did-directory as a verified, read-only copy of the
// central registry.
//
// A mirror pulls the central registry's GET /export in seq order and replays it
// (package replay): it checks every record's receipt and place in the log, every
// registry entry's root signatures, and every operation by the rules that stored
// history is held to, and stores it at the central registry's seq and
// createdAt. So whoever answers in the registry's name can hold records back, but
// cannot make the mirror serve one that the registry did not vouch for or could
// not have accepted. At the first record that breaks a rule the mirror halts: it
// applies nothing more, since every later record builds on the one it refused.
//
// It serves reads while it is fresh: it has confirmed within MaxLag that its store
// holds everything the upstream holds, and the log has come to the end of every
// pinned root key's window. Otherwise it refuses every read (503). It never passes
// on what the upstream says, because nobody would have checked it. It is the store
// that counts, not what the process remembers: one that lost its last commits, by a
// failover or a restore, is behind, and the mirror goes on from where it ends. Each
// poll asks for the store's last record again. If the upstream has another one
// there, it lost records and wrote past them, and the mirror halts.
//
// A fresh mirror answers from its own store, but for two kinds of read. One is of
// a DID it does not hold, which may have been made moments ago (read-your-writes).
// The other asks for the latest with Cache-Control: no-cache, which is how a
// reader that must see an update made moments ago (the org host's register check)
// gets past the mirror's copy. For these the mirror fetches the DID's log, the
// logs of the controllers it names and the registry entries, replays them the
// same way into a store of their own, and answers from that (fetch.go). It
// refuses the read if anything is wrong, or if the upstream does not answer.
//
// It refuses writes: clients submit to the central registry directly.
//
// What no mirror can tell yet is that the upstream holds something back, or that
// a stolen receipt key vouched for a record. That takes signed checkpoints.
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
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
	// SourceHeader is "upstream" on a read that the mirror's own store did not
	// answer, but a verified replay of what the upstream has.
	SourceHeader = "X-Registry-Source"
)

const (
	// maxLineBytes bounds one export line: an operation is at most
	// did.MaxOperationBytes, embedded as an object (not re-escaped), and the
	// line wraps it in its receipt and a few short fields. The 4x is generous
	// margin.
	maxLineBytes = 4*did.MaxOperationBytes + 16<<10
	// pollTimeout is how long a poll may take in all. One that brings nothing is
	// dropped much earlier (Mirror.quiet).
	pollTimeout = 10 * time.Second
	// maxBackoff is the longest wait after a poll that failed, or the poll
	// interval if that is longer. While the upstream is away the mirror refuses
	// reads, so it must notice soon that it is back.
	maxBackoff = 2 * time.Second
	// alertAfter is how long what may end by itself lasts before it is logged as an
	// error: a pause, or an upstream that does not show the store's last record.
	alertAfter = 15 * time.Minute
)

// Options configures a Mirror.
type Options struct {
	// Upstream is the central registry's base URL, without a trailing slash.
	Upstream string
	// PageSize is the export page the mirror asks for; the upstream may cap it.
	PageSize int
	// PollInterval is how often a caught-up mirror polls.
	PollInterval time.Duration
	// MaxLag is how stale the mirror may be before it refuses reads. A poll that
	// brings nothing for a third of it is dropped.
	MaxLag time.Duration
	// Network is REGISTRY_NETWORK, the central registry's, and RootPins are the
	// root keys pinned for it, both as the store was opened with. A log for
	// another network, or one whose entries another root signed, halts the mirror.
	Network  string
	RootPins []did.RootPin
	// MaxOps is MAX_OPERATIONS_PER_DID. Set it to the central registry's.
	MaxOps int
	// Client fetches from the upstream. Defaults to one that does not follow
	// redirects.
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
	// upstream held; nil before the first time, and once the store has lost
	// records or the upstream shows less than before.
	LagMs    *int64 `json:"lagMs"`
	MaxLagMs int64  `json:"maxLagMs"`
	// Stale is true when that is longer than MaxLag. Reads are refused then.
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

const noSeq = "the export line carries no seq: the upstream predates mirroring"

// Mirror replicates the central registry into a store.
type Mirror struct {
	opts   Options
	st     store.Store
	replay *replay.Applier
	log    zerolog.Logger

	client    atomic.Pointer[http.Client]
	newClient func() *http.Client // nil if Options.Client is set

	limits    *limits
	lookupsMu sync.Mutex
	lookups   map[string]*lookup // by what is looked up

	applied     atomic.Int64
	upstreamSeq atomic.Int64
	confirmed   atomic.Pointer[confirmation] // nil if there is none
	behind      atomic.Bool                  // the last answer had more than the mirror could take
	pausedSince atomic.Pointer[time.Time]
	halt        atomic.Pointer[Halt]

	// The rest is Run's own.
	noted error // what the log last said of notServing
	// shown is the highest seq at which the upstream was seen to have the record
	// that the store has. What another replica stored beyond that came from an
	// upstream of its own. less is since when the upstream's head is below it,
	// zero if it is not.
	shown int64
	less  time.Time
	// hidden is since when the upstream shows no record where the store ends, zero if
	// it shows one.
	hidden time.Time
}

// confirmation is a moment at which the store held everything the upstream held.
type confirmation struct {
	at       time.Time
	registry *did.RegistryState // what was in force
}

// New creates a mirror of opts.Upstream into st. Call Init before serving.
func New(st store.Store, opts Options, log zerolog.Logger) *Mirror {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.PageSize <= 0 {
		opts.PageSize = 100
	}
	if opts.MaxOps <= 0 {
		opts.MaxOps = config.DefaultMaxOperationsPerDID
	}
	m := &Mirror{
		opts:    opts,
		st:      st,
		replay:  replay.New(st, opts.Network, opts.MaxOps, opts.Now),
		log:     log.With().Str("component", "mirror").Str("upstream", opts.Upstream).Logger(),
		limits:  newLimits(),
		lookups: map[string]*lookup{},
		noted:   errBehind,
	}
	if m.client.Store(opts.Client); opts.Client == nil {
		m.newClient = newClient
		m.client.Store(newClient())
	}
	return m
}

// newClient returns a client with connections of its own.
func newClient() *http.Client {
	transport := http.DefaultTransport
	if t, ok := transport.(*http.Transport); ok {
		transport = t.Clone()
	}
	return &http.Client{
		Transport: transport,
		// The upstream answers itself. Following a redirect would send a
		// request to wherever its answer names.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Init resumes from the last seq the store holds. It fails on options that no
// log can be checked with.
func (m *Mirror) Init(ctx context.Context) error {
	if _, err := did.NewRegistryState(m.opts.Network, m.opts.RootPins); err != nil {
		return err
	}
	seq, err := m.resume(ctx)
	if err != nil {
		return err
	}
	m.shown = seq
	m.log.Info().Int64("seq", seq).Msg("Mirror resuming")
	return nil
}

// resume sets the cursor to where the store ends, and returns it. Usually it is
// there. Another replica may have written to the store, and a store that fails over
// to an asynchronous standby, or is restored, loses its last records. What the
// mirror confirmed is then no longer true.
func (m *Mirror) resume(ctx context.Context) (int64, error) {
	seq, err := m.st.HeadSeq(ctx)
	if err != nil {
		return 0, fmt.Errorf("read the last applied seq: %w", err)
	}
	if was := m.applied.Load(); seq < was {
		// Before applied goes back, so that whoever finds it there finds this too.
		m.confirmed.Store(nil)
		m.log.Error().Int64("seq", seq).Int64("was", was).
			Msg("The mirror's store has lost records. Reads are refused until they are fetched again")
		m.shown = min(m.shown, seq)
	}
	m.applied.Store(seq)
	return seq, nil
}

// Run syncs until ctx ends or the mirror halts. A halted mirror serves until it is
// stale.
func (m *Mirror) Run(ctx context.Context) {
	backoff := m.opts.PollInterval
	for ctx.Err() == nil {
		caughtUp, err := m.SyncPage(ctx)
		m.noteServing()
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
			backoff = min(backoff*2, max(maxBackoff, m.opts.PollInterval))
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

// logRetry logs why a page failed. A pause, and an upstream that does not show the
// store's last record, are errors after a while: nothing is applied as long as they
// last, and time alone may not end them.
func (m *Mirror) logRetry(err error, backoff time.Duration) {
	msg, since := "Mirror sync failed", (*time.Time)(nil)
	switch {
	case errors.Is(err, did.ErrCreatedAtFuture):
		msg = "Mirror paused: the next record is dated too far ahead of this clock. Either this clock is behind, or the central registry's log runs ahead"
		since = m.pausedSince.Load()
	case errors.Is(err, errHidden):
		since = &m.hidden
	}
	ev := m.log.Warn()
	if since != nil && m.opts.Now().Sub(*since) >= alertAfter {
		ev = m.log.Error()
	}
	ev.Err(err).Dur("retryIn", backoff).Msg(msg)
}

// errResume means that another replica wrote to the store, and applied is now
// where that one left off: the rest of the page is out of date.
var errResume = errors.New("resume from the store")

// SyncPage pulls one page of the upstream's export and applies it in order. The page
// begins with the last record of the store, asked for again: an upstream that lost
// its last records and wrote others since has a head that says nothing of it, and
// what the store holds is then no part of its log. What comes after that record is
// applied only if the upstream has the same one there.
//
// caughtUp is true when the store then holds everything the upstream held when it
// answered. A *Halt error means that a record failed verification, or that the
// upstream's log is not the one in the store, and the mirror has stopped for good.
// Any other error is worth retrying after a while: did.ErrCreatedAtFuture once the
// clock has moved on. Without one the next page can follow at once.
func (m *Mirror) SyncPage(ctx context.Context) (caughtUp bool, err error) {
	if h := m.halt.Load(); h != nil {
		return false, h
	}
	sent := m.opts.Now()
	last, err := m.resume(ctx)
	if err != nil {
		return false, err
	}

	// One more than a page: the first line is not new.
	resp, err := m.poll(ctx, fmt.Sprintf("%s/export?after=%d&limit=%d", m.opts.Upstream, max(last-1, 0), m.opts.PageSize+1))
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
	// it sends none, and then only a page without anything new shows the mirror
	// caught up.
	head := int64(-1)
	if v := resp.Header.Get(SeqHeader); v != "" {
		head, err = strconv.ParseInt(v, 10, 64)
		if err != nil {
			return false, fmt.Errorf("fetch export: bad %s %q", SeqHeader, v)
		}
		m.upstreamSeq.Store(head)
		if head < m.shown {
			return false, m.showsLess(head)
		}
		m.less = time.Time{}
		if head < last {
			// It is behind the upstream of another replica.
			return false, fmt.Errorf("the upstream's head seq %d is below the store's %d", head, last)
		}
	}

	// However this page ends. While it is under way the last one counts: a few
	// new records are no news to a mirror that polls.
	defer func() { m.behind.Store(!caughtUp) }()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	sc.Split(wholeLines)
	n, compared := 0, last == 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if !compared {
			if err := m.compare(ctx, last, line); err != nil {
				return false, err
			}
			compared = true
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
	if !compared {
		return false, m.showsNone(last)
	}

	applied := m.applied.Load()
	if head < 0 {
		m.upstreamSeq.Store(applied)
	}
	m.pausedSince.Store(nil)
	switch {
	case applied < head && n == 0:
		// To ask again at once would be to ask as fast as it can answer.
		return false, fmt.Errorf("the upstream holds records up to seq %d and sent nothing after seq %d", head, last)
	case applied < head, head < 0 && n != 0:
		return false, nil
	}
	// Another replica may have stored an entry that this one, with older root
	// keys, cannot verify. It then holds something it must not serve.
	registry, err := m.st.Registry(ctx)
	if err != nil {
		return false, err
	}
	// Last, so that whatever was read above was there: the store may have lost
	// records since the page was asked for.
	end, err := m.resume(ctx)
	if err != nil {
		return false, err
	}
	if end < applied {
		return false, fmt.Errorf("the store ends at seq %d, and seq %d was applied", end, applied)
	}
	m.confirmed.Store(&confirmation{at: sent, registry: registry})
	return true, nil
}

// showsLess is what a poll comes to that shows a head below what the upstream had
// shown. An upstream that was reset or replaced does that, and so do, for a moment,
// two mirrors behind one address whose database failed over. Neither vouches for
// what this mirror holds, so it refuses reads until the upstream shows as much again.
// If that takes longer than a mirror may be stale, the upstream was reset: nothing it
// serves can follow what the mirror holds.
func (m *Mirror) showsLess(head int64) error {
	m.confirmed.Store(nil)
	now := m.opts.Now()
	if m.less.IsZero() {
		m.less = now
	}
	if now.Sub(m.less) < m.opts.MaxLag {
		return fmt.Errorf("the upstream's head seq %d is below the %d that it has shown", head, m.shown)
	}
	return m.stop(&exportLine{Seq: head}, fmt.Sprintf(
		"the upstream's head seq %d has been below the %d this mirror applied from it for %s: the upstream was reset or is another registry; reset this mirror's store to follow it",
		head, m.shown, now.Sub(m.less)))
}

// errHidden is what showsNone comes to.
var errHidden = errors.New("the upstream shows no record")

// showsNone is what a poll comes to that shows no record at last, where the store ends.
// The upstream may only be behind.
func (m *Mirror) showsNone(last int64) error {
	if m.hidden.IsZero() {
		m.hidden = m.opts.Now()
	}
	return fmt.Errorf("%w at seq %d, the last one of this mirror's store", errHidden, last)
}

// compare checks that raw, the first line of a page, is the record at seq last, where
// the store ends. The registry writes a record in one way only, so the texts are
// compared, receipt and all. Only white space between the tokens is no difference, as it
// is none when a line is applied (did.DecodeLine).
func (m *Mirror) compare(ctx context.Context, last int64, raw []byte) error {
	var rec exportLine
	switch err := json.Unmarshal(raw, &rec); {
	case err != nil:
		return m.stop(&rec, fmt.Sprintf("the line after seq %d does not decode: %v", last-1, err))
	case rec.Seq == 0:
		return m.stop(&rec, noSeq)
	case rec.Seq > last:
		return m.showsNone(last)
	case rec.Seq < last:
		return m.stop(&rec, fmt.Sprintf("seq %d is not above %d, after which it was asked for", rec.Seq, last-1))
	}
	stored, err := m.st.Export(ctx, last-1, 1)
	if err != nil {
		return fmt.Errorf("read the last record: %w", err)
	}
	if len(stored) != 1 || stored[0].Seq() != last {
		return fmt.Errorf("the store has no record at seq %d any more", last)
	}
	text, err := json.Marshal(stored[0])
	if err != nil {
		return err
	}
	var got bytes.Buffer
	if err := json.Compact(&got, raw); err != nil {
		return err
	}
	if !bytes.Equal(got.Bytes(), text) {
		// What the store holds there is in no log any more.
		m.confirmed.Store(nil)
		return m.stop(&rec, fmt.Sprintf(
			"the upstream has another record at seq %d than this mirror's store: its log was rewritten after the mirror copied it; reset this mirror's store to follow it", last))
	}
	m.shown, m.hidden = last, time.Time{}
	return nil
}

// quiet is how long the mirror waits for a byte of a poll's answer. A connection
// can die without a word, and a mirror that waited for the end of pollTimeout would
// be stale by then. This leaves time for another poll before it is.
func (m *Mirror) quiet() time.Duration { return m.opts.MaxLag / 3 }

// poll is a GET of url whose answer must keep coming.
func (m *Mirror) poll(ctx context.Context, url string) (*http.Response, error) {
	ctx, stop := context.WithTimeout(ctx, pollTimeout)
	ctx, cancel := context.WithCancelCause(ctx)
	p := &pollBody{quiet: m.quiet(), ctx: ctx, stop: func() { cancel(nil); stop() }}
	p.timer = time.AfterFunc(p.quiet, func() {
		m.reconnect()
		cancel(fmt.Errorf("nothing came for %s", p.quiet))
	})
	defer p.timer.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		p.stop()
		return nil, err
	}
	resp, err := m.client.Load().Do(req)
	if err != nil {
		defer p.stop()
		return nil, p.cause(err)
	}
	p.body, resp.Body = resp.Body, p
	return resp, nil
}

// reconnect leaves every connection to the upstream behind. If one of them is dead
// the others may be too, and HTTP/2 would send the next request over the same one.
func (m *Mirror) reconnect() {
	old := m.client.Load()
	if m.newClient != nil {
		m.client.Store(m.newClient())
	}
	old.CloseIdleConnections()
}

// pollBody is the body of a poll's answer. The time in which nobody reads it does
// not count as quiet: records take a while to check and store.
type pollBody struct {
	body  io.ReadCloser
	quiet time.Duration
	timer *time.Timer // ends the poll
	ctx   context.Context
	stop  func()
}

func (p *pollBody) Read(b []byte) (int, error) {
	p.timer.Reset(p.quiet)
	defer p.timer.Stop()
	n, err := p.body.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		err = p.cause(err)
	}
	return n, err
}

func (p *pollBody) Close() error {
	defer p.stop()
	return p.body.Close()
}

// cause returns why the poll was ended, and err if it was not.
func (p *pollBody) cause(err error) error {
	if cause := context.Cause(p.ctx); cause != nil {
		return cause
	}
	return err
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
		return m.stop(&rec, noSeq)
	}
	if rec.Seq <= after {
		return m.stop(&rec, fmt.Sprintf("seq %d is not above the last applied seq %d", rec.Seq, after))
	}
	line, err := did.DecodeLine(raw)
	if err != nil {
		return m.stop(&rec, fmt.Sprintf("the line does not decode: %v", err))
	}

	err = m.replay.Apply(ctx, after, line)
	var refusal *replay.Refusal
	switch {
	case err == nil:
		m.applied.Store(rec.Seq)
		m.shown = rec.Seq
		return nil
	case errors.As(err, &refusal):
		return m.stop(&rec, refusal.Err.Error())
	case errors.Is(err, replay.ErrOvertaken):
		seq, herr := m.resume(ctx)
		if herr != nil {
			return herr
		}
		if seq > after {
			m.log.Debug().Err(err).Int64("seq", seq).Msg("Another replica was first: resuming from the store")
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
				"what was applied is served until the lag bound passes, and then every read is refused.")
	}
	return m.halt.Load()
}

// Halted returns where the mirror stopped, or nil.
func (m *Mirror) Halted() *Halt { return m.halt.Load() }

// Applied is the last seq applied.
func (m *Mirror) Applied() int64 { return m.applied.Load() }

// Lag is how long ago the mirror last confirmed it held everything the
// upstream held; ok is false before the first time, and while that is no longer
// known to be true: the store has lost records, or the upstream shows less.
func (m *Mirror) Lag() (lag time.Duration, ok bool) {
	last := m.confirmed.Load()
	if last == nil {
		return 0, false
	}
	return m.opts.Now().Sub(last.at), true
}

// Stale reports whether the mirror has not confirmed within MaxLag that it holds
// everything the upstream holds.
func (m *Mirror) Stale() bool {
	lag, ok := m.Lag()
	return !ok || lag > m.opts.MaxLag
}

// Why a mirror refuses every read.
var (
	errBehind = errors.New("this registry mirror is behind the central registry")
	errEmpty  = errors.New("this registry mirror holds no registry entry yet")
	errPins   = errors.New("this registry mirror has not come to the entries that its root keys are pinned to")
)

// notServing returns why the mirror refuses every read now, nil if it does not.
func (m *Mirror) notServing() error {
	_, err := m.serving()
	return err
}

// serving returns what is in force in the log that the mirror serves, or why it
// serves none. Every log begins with an entry. One without has not begun, and says
// neither that there is no sunset nor that a DID does not exist.
func (m *Mirror) serving() (*did.RegistryState, error) {
	last := m.confirmed.Load()
	switch {
	case last == nil || m.opts.Now().Sub(last.at) > m.opts.MaxLag:
		return nil, errBehind
	case last.registry.N() == 0:
		return nil, errEmpty
	case !last.registry.PinsReached():
		return nil, errPins
	}
	return last.registry, nil
}

// Ready returns why the mirror should be sent no reads, nil if it should. A mirror
// that has halted will refuse them all in a moment.
func (m *Mirror) Ready() error {
	if h := m.halt.Load(); h != nil {
		return h
	}
	return m.notServing()
}

// Sunset returns the sunset in force, as its entry writes it, and nil if there is
// none. ok is false when the mirror cannot tell, because there may be an entry
// that it does not hold: while it refuses reads, is catching up or has halted.
func (m *Mirror) Sunset() (value *string, ok bool) {
	registry, err := m.serving()
	if err != nil || m.behind.Load() || m.halt.Load() != nil {
		return nil, false
	}
	return registry.SunsetValue(), true
}

func (m *Mirror) noteServing() {
	reason := m.notServing()
	if errors.Is(reason, m.noted) {
		return
	}
	m.noted = reason
	if reason != nil {
		m.log.Warn().Int64("seq", m.applied.Load()).Dur("maxLag", m.opts.MaxLag).AnErr("reason", reason).Msg("Mirror refuses reads")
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

// Read makes a read route of one that answers from the store it is given, for a
// DID (the parameter did) or for the registry's entries. See the package's
// comment for which store that is, and when there is none. client names the client
// that sent a request, as the rate limits count them.
func (m *Mirror) Read(client func(c *fiber.Ctx) string, route func(st store.Store) fiber.Handler) fiber.Handler {
	local := route(m.st)
	return m.Own(func(c *fiber.Ctx) error {
		m.setHeaders(c)
		// Fiber reuses the request's memory, and other requests may wait for the
		// lookup.
		didStr, latest := strings.Clone(c.Params("did")), asksForLatest(c)
		mayBeNew := did.CanExist(didStr) // or it is a 404 at the central registry too
		if !latest || didStr != "" && !mayBeNew {
			err := local(c)
			if err != nil || !mayBeNew || c.Response().StatusCode() != fiber.StatusNotFound {
				return err
			}
			c.Status(fiber.StatusOK) // A route sets it only if it is another one.
		}

		st, err := m.lookup(strings.Clone(client(c)), didStr, latest)
		switch {
		case err == nil:
			c.Set(SourceHeader, "upstream")
			return route(st)(c)
		case errors.Is(err, errUnknownDID):
			return local(c) // It does not hold the DID either, so this is a 404.
		case errors.Is(err, errTooOften):
			c.Set(fiber.HeaderRetryAfter, "1")
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "too many requests, retry shortly"})
		case errors.Is(err, errBusy), errors.Is(err, errTooLarge):
			if errors.Is(err, errTooLarge) {
				// Nobody can read this DID here until the mirror holds it.
				m.log.Warn().Err(err).Str("path", c.Path()).Bool("latest", latest).Msg("Read refused for its size")
			}
			c.Set(fiber.HeaderRetryAfter, "1")
			return unavailable(c, "this registry mirror is verifying too many reads: try again")
		default:
			m.log.Warn().Err(err).Str("path", c.Path()).Bool("latest", latest).Msg("Read refused: what the upstream has could not be verified")
			return unavailable(c, "this registry mirror could not verify the answer with the central registry")
		}
	})
}

// Own wraps a route that serves only what the mirror's own store holds, such as
// the export that another mirror follows. A mirror that refuses reads refuses
// this too: the other one would take an old log for the latest, and a log that is
// being rebuilt for one that was reset. An answer that says where the store ends
// (SeqHeader) is refused as well if that is before what the mirror applied. The
// store has lost records then, and the next poll will notice.
func (m *Mirror) Own(h fiber.Handler) fiber.Handler {
	return func(c *fiber.Ctx) error {
		applied := m.applied.Load() // before notServing: see resume
		reason := m.notServing()
		if reason == nil {
			if err := h(c); err != nil || !endsBefore(c, applied) {
				return err
			}
			reason = errBehind
		}
		m.setHeaders(c)
		return unavailable(c, reason.Error())
	}
}

// endsBefore reports whether the answer says that the store ends before seq.
func endsBefore(c *fiber.Ctx, seq int64) bool {
	end, err := strconv.ParseInt(c.GetRespHeader(SeqHeader), 10, 64)
	return err == nil && end < seq
}

func unavailable(c *fiber.Ctx, reason string) error {
	return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": reason})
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
