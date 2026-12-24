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
	// maxReplays is how many such reads are under way at a time, and
	// replayTimeout how long each may take. Anybody can ask for a DID that does
	// not exist.
	maxReplays    = 8
	replayTimeout = 5 * time.Second
	// maxControllers is how many controllers a car's log may name. Each one is
	// another log to fetch.
	maxControllers = 16
	// lineOverhead is more than a line holds besides its operation, nearly all of
	// it the receipt: 6,170 characters if an ML-DSA-87 key signed it.
	lineOverhead = 8 << 10
)

var (
	// errUnknownDID means that neither the mirror nor the upstream has the DID.
	errUnknownDID = errors.New("the upstream does not have the DID")
	// errBusy means that maxReplays reads are under way.
	errBusy = errors.New("too many reads are being verified")
)

// answer is what a verified replay came to. Several reads may share it, so nobody
// writes to its store.
type answer struct {
	began time.Time
	st    *store.MemoryStore
	err   error
}

// lookup returns a verified copy of what the upstream has of a DID, or of the
// registry entries alone if didStr is "". Reads of the same thing that overlap
// share one replay.
//
// A read never gets the answer of a replay that began before it. That one may
// have fetched the log just before the update that this read is here to see. It
// waits for the end of it, and then begins the next or joins it.
func (m *Mirror) lookup(didStr string, latest bool) (*store.MemoryStore, error) {
	asked := time.Now()
	key := fmt.Sprintf("%t %s", latest, didStr)
	for {
		v, _, _ := m.lookups.Do(key, func() (any, error) {
			a := &answer{began: time.Now()}
			a.st, a.err = m.replayUpstream(didStr, latest)
			return a, nil
		})
		if a := v.(*answer); !a.began.Before(asked) {
			return a.st, a.err
		}
	}
}

// replayUpstream is lookup's work. It has a time limit of its own and nothing of
// the request that began it, whose caller may hang up while others wait.
func (m *Mirror) replayUpstream(didStr string, latest bool) (st *store.MemoryStore, err error) {
	select {
	case m.replays <- struct{}{}:
		defer func() { <-m.replays }()
	default:
		return nil, errBusy
	}
	// singleflight would hand a panic to every waiting request, stack and all.
	defer func() {
		if p := recover(); p != nil {
			m.log.Error().Str("did", didStr).Interface("panic", p).Bytes("stack", debug.Stack()).Msg("Verifying a read panicked")
			st, err = nil, errors.New("verifying the read panicked")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), replayTimeout)
	defer cancel()

	u := &upstream{Mirror: m, latest: latest}
	if u.seq, u.at, err = m.replay.End(ctx); err != nil {
		return nil, err
	}
	// This comes after the end of the log was read, so it has every entry up to
	// there.
	registry, err := m.st.Registry(ctx)
	if err != nil {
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
	entries, err := u.entries(ctx, registry)
	if err != nil {
		// No %w: a 404 here says nothing about the DID.
		return nil, fmt.Errorf("the registry's entries: %v", err)
	}
	return replay.VerifiedCopy(ctx, store.Options{Network: m.opts.Network, RootPins: m.opts.RootPins}, m.opts.MaxOps, m.opts.Now, entries, logs...)
}

// upstream fetches for one read. seq and at are the end of what the mirror held
// before the first fetch. The upstream was asked later, so whatever it has and
// the mirror does not must come after that.
type upstream struct {
	*Mirror
	latest bool
	seq    int64
	at     time.Time
}

// logs returns the log of didStr, and of each controller that a controlReveal in
// it names: the controller's keys signed that operation.
func (u *upstream) logs(ctx context.Context, didStr string) ([][]did.OpLine, error) {
	log, err := u.log(ctx, didStr)
	if err != nil {
		return nil, err
	}
	dids := []string{didStr}
	for i := range log {
		if r := log[i].Operation.ControlReveal; r != nil && !slices.Contains(dids, r.Controller) {
			dids = append(dids, r.Controller)
		}
	}
	if n := len(dids) - 1; n > maxControllers {
		return nil, fmt.Errorf("the log names %d controllers, more than %d", n, maxControllers)
	}
	logs := [][]did.OpLine{log}
	for _, controller := range dids[1:] {
		// Nothing has been verified yet, and this goes into a URL.
		if !did.CanExist(controller) {
			return nil, errors.New("the log names a controller that is no DID")
		}
		// No %w: a 404 here says nothing about the car.
		log, err := u.log(ctx, controller)
		if err != nil {
			return nil, fmt.Errorf("a controller's log: %v", err)
		}
		logs = append(logs, log)
	}
	return logs, nil
}

// log returns the whole log of a DID. It is errUnknownDID if there is none.
func (u *upstream) log(ctx context.Context, didStr string) ([]did.OpLine, error) {
	records, err := u.st.GetLog(ctx, didStr)
	if err != nil {
		return nil, err
	}
	body, err := u.get(ctx, "/"+didStr+"/log/audit")
	if errors.Is(err, errUnknownDID) && len(records) != 0 {
		return nil, errors.New("the upstream denies a DID that the mirror holds")
	}
	if err != nil {
		return nil, err
	}
	log, err := did.DecodeOpLines(body)
	if err != nil {
		return nil, err
	}
	if len(log) == 0 {
		return nil, errors.New("the upstream answered with an empty log")
	}
	held, fetched := make([]did.Line, len(records)), make([]did.Line, len(log))
	for i := range records {
		line := records[i].Line()
		held[i].Op = &line
	}
	for i := range log {
		if log[i].DID != didStr {
			return nil, errors.New("the upstream answered with another DID's log")
		}
		fetched[i].Op = &log[i]
	}
	return log, u.extends(held, fetched)
}

// entries returns every registry entry, where registry is the state after those
// that the mirror holds.
func (u *upstream) entries(ctx context.Context, registry *did.RegistryState) ([]did.EntryLine, error) {
	records, err := u.st.Entries(ctx)
	if err != nil {
		return nil, err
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
			want, err := json.Marshal(held[i])
			if err != nil {
				return err
			}
			got, err := json.Marshal(l)
			if err != nil {
				return err
			}
			if !bytes.Equal(got, want) {
				return fmt.Errorf("the upstream shows another record than the one that the mirror holds at seq %d", held[i].Seq())
			}
			continue
		}
		at, err := did.ParseCreatedAt(l.CreatedAt())
		if err != nil {
			return err
		}
		if l.Seq() <= u.seq || !at.After(u.at) {
			return fmt.Errorf("the upstream shows a record at seq %d, %s, that the mirror does not hold, though the mirror's last one is at seq %d, %s",
				l.Seq(), l.CreatedAt(), u.seq, did.FormatCreatedAt(u.at))
		}
	}
	return nil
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("upstream answered with more than %d bytes", limit)
	}
	return body, nil
}
