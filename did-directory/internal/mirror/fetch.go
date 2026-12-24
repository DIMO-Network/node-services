package mirror

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/replay"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/gofiber/fiber/v2"
)

// A read that the mirror's own store does not answer: of a DID it does not hold
// yet, or one that asks for the latest. The mirror fetches the lines that the
// answer follows from, replays them into a store of their own and answers from
// that. Not a byte of the upstream's is passed on.

const (
	// replayTimeout is how long such a read may take. Others may wait for its place.
	replayTimeout = 5 * time.Second
	// maxControllers is how many controllers' logs a read may fetch.
	maxControllers = 16
	// lineOverhead is more than a line holds besides its operation, nearly all of
	// it the receipt: 6,170 characters if an ML-DSA-87 key signed it.
	lineOverhead = 8 << 10
)

// errUnknownDID means that neither the mirror nor the upstream has the DID.
var errUnknownDID = errors.New("the upstream does not have the DID")

// lookup is one replay, or the attempt to make one, and what it came to. Reads of
// the same thing that overlap share it, so nobody writes to its store.
type lookup struct {
	client string        // of the read that began it
	made   time.Time     // when that read came
	done   chan struct{} // closed at the end. What follows is set by then.

	began time.Time // when the first request to the upstream could go out
	st    *store.MemoryStore
	err   error
}

// refused reports whether there was no answer because of what else its client reads.
func (l *lookup) refused() bool { return errors.Is(l.err, errBusy) || errors.Is(l.err, errTooOften) }

// lookup returns a verified copy of what the upstream has of a DID, or of the
// registry entries alone if didStr is "". Reads of the same thing that overlap
// share one replay, which counts for the client whose read began it.
//
// A read never gets the answer of a replay that began before it. That one may
// have fetched the log just before the update that this read is here to see. It
// waits for the end of it, and then begins the next or joins it. Nor is it refused
// for what another client reads: it then reads by itself, or with others of its own
// client.
func (m *Mirror) lookup(client, didStr string, latest bool) (*store.MemoryStore, error) {
	asked := time.Now()
	key := fmt.Sprintf("%t %s", latest, didStr)
	for {
		l, first := m.join(client, key)
		if first {
			m.run(l, key, didStr, latest)
			return l.st, l.err
		}
		<-l.done
		switch {
		case l.refused() && l.client != client:
			key = client + " " + key
		case l.refused() && !l.made.Before(asked):
			return nil, l.err
		case !l.refused() && !l.began.Before(asked):
			return l.st, l.err
		}
	}
}

// join returns the lookup of key that is under way or waits for room. If there is
// none it makes one, for the caller to run.
func (m *Mirror) join(client, key string) (l *lookup, first bool) {
	m.lookupsMu.Lock()
	defer m.lookupsMu.Unlock()
	if l, ok := m.lookups[key]; ok {
		return l, false
	}
	l = &lookup{client: client, made: time.Now(), done: make(chan struct{})}
	m.lookups[key] = l
	return l, true
}

// run makes the replay of l once there is room for it.
func (m *Mirror) run(l *lookup, key, didStr string, latest bool) {
	defer func() {
		m.lookupsMu.Lock()
		delete(m.lookups, key)
		m.lookupsMu.Unlock()
		close(l.done)
	}()
	if !m.limits.rate.Allow(l.client) {
		l.err = errTooOften
		return
	}
	s := m.limits.share(l.client)
	defer s.give()
	if l.err = s.take(context.Background(), room{places: 1}); l.err != nil {
		return
	}
	l.began = time.Now()
	l.st, l.err = m.replayUpstream(s, didStr, latest)
}

// replayUpstream is lookup's work. It has a time limit of its own and nothing of
// the request that began it, whose caller may hang up while others wait.
func (m *Mirror) replayUpstream(s *share, didStr string, latest bool) (st *store.MemoryStore, err error) {
	// The server would answer a panic with its text.
	defer func() {
		if p := recover(); p != nil {
			m.log.Error().Str("did", didStr).Interface("panic", p).Bytes("stack", debug.Stack()).Msg("Verifying a read panicked")
			st, err = nil, errors.New("verifying the read panicked")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), replayTimeout)
	defer cancel()

	u := &upstream{Mirror: m, latest: latest, share: s}
	if u.seq, u.at, err = m.replay.End(ctx); err != nil {
		return nil, err
	}
	// This comes after the end of the log was read, so it has every entry up to
	// there.
	if u.registry, err = m.st.Registry(ctx); err != nil {
		return nil, err
	}
	var logs [][]did.OpLine
	if didStr != "" {
		if logs, err = u.logs(ctx, didStr); err != nil {
			return nil, err
		}
	}
	// The entries come last. They are then all there up to the end of the logs,
	// and an operation cannot be there without the sunset its receipt names.
	entries, err := u.entries(ctx)
	if err != nil {
		return nil, besides("the registry's entries", err)
	}
	return replay.VerifiedCopy(ctx, store.Options{Network: m.opts.Network, RootPins: m.opts.RootPins}, m.opts.MaxOps, m.opts.Now, entries, logs...)
}

// besides adds to err what was fetched besides the DID's own log. That the upstream
// does not have it says nothing about the DID.
func besides(what string, err error) error {
	if errors.Is(err, errUnknownDID) {
		return fmt.Errorf("%s: the upstream does not have it", what)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// upstream fetches for one read. seq and at are the end of what the mirror held
// before the first fetch. The upstream was asked later, so whatever it has and
// the mirror does not must come after that.
type upstream struct {
	*Mirror
	latest   bool
	seq      int64
	at       time.Time
	registry *did.RegistryState // after the entries that the mirror held
	share    *share
}

// logs returns the log of didStr, and of each controller that a controlReveal in
// it names: the controller's keys signed that operation.
//
// A car can have had any number of controllers. For an operation that the mirror
// holds it has the controller's log as well, up to there and further, so it fetches
// only those of the others.
func (u *upstream) logs(ctx context.Context, didStr string) ([][]did.OpLine, error) {
	log, held, err := u.log(ctx, didStr)
	if err != nil {
		return nil, err
	}
	fetch := controllersOf(log[held:], []string{didStr})
	have := controllersOf(log[:held], append([]string{didStr}, fetch...))
	if len(fetch) > maxControllers {
		return nil, fmt.Errorf("the log names %d controllers that the mirror would have to ask for, more than %d", len(fetch), maxControllers)
	}
	logs := [][]did.OpLine{log}
	for _, controller := range have {
		records, err := u.st.GetLog(ctx, controller)
		if err != nil {
			return nil, err
		}
		log := make([]did.OpLine, len(records))
		for i := range records {
			log[i] = records[i].Line()
			line, err := json.Marshal(log[i])
			if err != nil {
				return nil, err
			}
			// It is as much to hold as if it had been fetched.
			if err := u.share.take(ctx, room{bytes: int64(len(line))}); err != nil {
				return nil, err
			}
		}
		logs = append(logs, log)
	}
	for _, controller := range fetch {
		// Nothing has been verified yet, and this goes into a URL.
		if !did.CanExist(controller) {
			return nil, errors.New("the log names a controller that is no DID")
		}
		log, _, err := u.log(ctx, controller)
		if err != nil {
			return nil, besides("a controller's log", err)
		}
		logs = append(logs, log)
	}
	return logs, nil
}

// controllersOf returns the controllers that log names, each once, without those in
// but.
func controllersOf(log []did.OpLine, but []string) []string {
	var out []string
	for i := range log {
		if r := log[i].Operation.ControlReveal; r != nil && !slices.Contains(but, r.Controller) && !slices.Contains(out, r.Controller) {
			out = append(out, r.Controller)
		}
	}
	return out
}

// log returns the whole log of a DID, and how many of its operations, from the
// first, the mirror holds. It is errUnknownDID if there is none.
func (u *upstream) log(ctx context.Context, didStr string) (log []did.OpLine, held int, err error) {
	records, err := u.st.GetLog(ctx, didStr)
	if err != nil {
		return nil, 0, err
	}
	body, err := u.get(ctx, "/"+didStr+"/log/audit")
	if errors.Is(err, errUnknownDID) && len(records) != 0 {
		return nil, 0, errors.New("the upstream denies a DID that the mirror holds")
	}
	if err != nil {
		return nil, 0, err
	}
	if log, err = did.DecodeOpLines(body); err != nil {
		return nil, 0, err
	}
	if len(log) == 0 {
		return nil, 0, errors.New("the upstream answered with an empty log")
	}
	have, fetched := make([]did.Line, len(records)), make([]did.Line, len(log))
	for i := range records {
		line := records[i].Line()
		have[i].Op = &line
	}
	for i := range log {
		if log[i].DID != didStr {
			return nil, 0, errors.New("the upstream answered with another DID's log")
		}
		fetched[i].Op = &log[i]
	}
	return log, len(records), u.extends(have, fetched)
}

// entries returns every registry entry.
func (u *upstream) entries(ctx context.Context) ([]did.EntryLine, error) {
	records, err := u.st.Entries(ctx)
	if err != nil {
		return nil, err
	}
	registry := u.registry
	if int64(len(records)) < registry.N() {
		return nil, errors.New("the mirror's store has lost entries")
	}
	records = records[:registry.N()] // the store may have one more by now
	body, err := u.get(ctx, "/registry/entries")
	if err != nil {
		return nil, err
	}
	entries, err := did.DecodeEntryLines(body)
	if err != nil {
		return nil, err
	}
	held, fetched := make([]did.Line, len(records)), make([]did.Line, len(entries))
	for i := range records {
		line := records[i].Line()
		held[i].Entry = &line
	}
	for i := range entries {
		fetched[i].Entry = &entries[i]
	}
	if err := u.extends(held, fetched); err != nil {
		return nil, err
	}
	// The copy judges each entry by the few records it has. The mirror knows of
	// more: a receiptRecovery that was signed for a log that ended before the
	// mirror's does is void.
	for _, l := range entries[len(records):] {
		at, err := did.ParseCreatedAt(l.CreatedAt)
		if err != nil {
			return nil, err
		}
		if registry, err = registry.Next(&did.SignedEntry{Entry: l.Entry, Sigs: l.Sigs}, l.Seq, at, did.Held{Head: u.seq}); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// extends checks that fetched, a DID's operations or the registry entries, begins
// with the very records that the mirror holds, and that the others came after all
// that the mirror held when the read began. This way an upstream that has a
// receipt key can neither take back what the mirror knows nor write new records
// into the past.
func (u *upstream) extends(held, fetched []did.Line) error {
	if len(fetched) < len(held) {
		return fmt.Errorf("the upstream shows %d records where the mirror holds %d", len(fetched), len(held))
	}
	for i, l := range fetched {
		if i < len(held) {
			if !same(l, held[i]) {
				u.noteHole(held, l)
				return fmt.Errorf("the upstream shows another record than the one that the mirror holds at seq %d", held[i].Seq())
			}
			continue
		}
		at, err := did.ParseCreatedAt(l.CreatedAt())
		if err != nil {
			return err
		}
		if l.Seq() <= u.seq || !at.After(u.at) {
			u.noteHole(held, l)
			return fmt.Errorf("the upstream shows a record at seq %d, %s, that the mirror does not hold, though the mirror's last one is at seq %d, %s",
				l.Seq(), l.CreatedAt(), u.seq, did.FormatCreatedAt(u.at))
		}
	}
	return nil
}

// noteHole logs l as an error if the registry vouched for it and the mirror should
// hold it, but does not. The mirror asked for everything up to its last seq, and
// time does not put that right.
func (u *upstream) noteHole(held []did.Line, l did.Line) {
	if l.Seq() > u.seq || !u.registry.VouchedFor(l) || slices.ContainsFunc(held, func(h did.Line) bool { return same(h, l) }) {
		return
	}
	// Not the DID: it can be a controller's, next to the car it was asked for.
	u.Mirror.log.Error().Int64("seq", l.Seq()).Int64("applied", u.seq).Msg("The mirror does not hold a record that the registry vouched for, at a seq that the mirror has passed. " +
		"Either the mirror's store has a hole and must be built anew, or somebody else has the registry's receipt key.")
}

// same reports whether two lines say the same.
func same(a, b did.Line) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// get returns the body of the upstream's answer to a GET of path, a JSON one. It
// is errUnknownDID for a 404 of the registry's own. A proxy has 404s too.
func (u *upstream) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.opts.Upstream+path, nil)
	if err != nil {
		return nil, err
	}
	if u.latest {
		// So that a mirror in between asks its own upstream too.
		req.Header.Set(fiber.HeaderCacheControl, "no-cache")
	}
	resp, err := u.client.Load().Do(req)
	var named *url.Error
	if errors.As(err, &named) {
		err = named.Err // without the URL: it can name a car's controller
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return nil, fmt.Errorf("upstream answered %d", resp.StatusCode)
	}
	if err := checkType(resp, fiber.MIMEApplicationJSON); err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errUnknownDID
	}
	// As long as the longest log that the registry takes.
	limit := int64(did.MaxLogBytes + did.MaxOperationBytes + (u.opts.MaxOps+1)*lineOverhead)
	body, err := io.ReadAll(io.LimitReader(u.share.reader(ctx, resp.Body), limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("upstream answered with more than %d bytes", limit)
	}
	return body, nil
}
