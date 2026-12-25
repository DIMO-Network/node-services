package deliver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/schema"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"golang.org/x/time/rate"

	"github.com/DIMO-Network/node-services/internal/ingest"

	"github.com/DIMO-Network/node-services/relay/internal/clean"
	"github.com/DIMO-Network/node-services/relay/internal/metrics"
)

// Route sends one vehicle's data to one node, because its controller said so.
type Route struct {
	VehicleDID string
	// Since is when the controller's choice was complete. Nothing produced
	// before it is ever sent, also not from a backlog.
	Since time.Time
	// Connected is when the controller last connected the vehicle, also if the
	// choice was the same. They had a grant for that.
	Connected time.Time
}

// renewed is the last time that a grant is as good as sure to have been there.
func (r Route) renewed() time.Time {
	if r.Connected.After(r.Since) {
		return r.Connected
	}
	return r.Since
}

// Routes answers what is routed now. It is asked again at every send, so a
// withdrawn route stops the backlog too.
type Routes interface {
	// ByToken is the vehicle's route to node, false when it has none.
	ByToken(node string, tokenID uint64) (Route, bool)
	// Earliest is when the first of node's current routes began.
	Earliest(node string) (time.Time, bool)
	// Wait blocks while the relay can't tell what is routed, until ctx is done.
	Wait(ctx context.Context) error
}

// Limits of one request.
type Limits struct {
	// MaxVehicles bounds the distinct vehicles in one request: din checks each
	// against the org host, 20 a second per relay when its cache is cold.
	MaxEvents, MaxVehicles, MaxBytes int
}

// DefaultLimits fit din's 10 s of admission.
var DefaultLimits = Limits{MaxEvents: 500, MaxVehicles: 100, MaxBytes: 5 << 20}

// Worker feeds one node from its own Kafka consumer group, "node-relay.<id>".
// A node that is down stops only its own group: the topics keep its backlog.
type Worker struct {
	NodeID   string
	RelayDID string
	// ChainID and Contract are the vehicle NFT's. Another contract's token id
	// is not a vehicle's.
	ChainID  uint64
	Contract string
	Defs     map[string]*schema.SignalInfo
	Routes   Routes
	Signer   Signer
	// Din is the node now, or why it can't be reached yet.
	Din   func() (*Din, error)
	Kafka *kgo.Client
	// Delivered hears every vehicle din took events of.
	Delivered func(vehicleDID string)
	Backoff   func(attempt int) time.Duration
	Limits    Limits
	// GrantHold is how long a vehicle din refused for want of a grant is left
	// out, so that it costs the node nothing.
	GrantHold time.Duration
	// GiveUp is how long an event waits at a node that can't take it. After that
	// it is dropped.
	GiveUp time.Duration
	Now    func() time.Time
	Log    *slog.Logger

	// Run's goroutine only.
	held map[string]held
	wait waiting
	seq  uint64
	pace *rate.Limiter
	said *rate.Limiter
	// hand is what each partition was when the records in hand were read.
	hand map[partition]*position
	// told is when Kafka was last asked to commit, and sent is set when the node
	// answered for events since then.
	told time.Time
	sent bool
	// commitEvery is how long a commit waits when nothing was sent.
	commitEvery time.Duration

	mu      sync.Mutex
	parts   map[partition]*position // the partitions this member owns
	oldest  time.Time
	refuses bool
	alone   map[string]int // cars that wait though the node takes others', by metrics.Why
	waiting int            // events in memory for that
}

type partition struct {
	topic string
	id    int32
}

type position struct {
	// next is the offset expected next, -1 before the first is known.
	next, high int64
	// done is where the group would go on if nothing waited, -1 before that is
	// known, and committed what Kafka was last told.
	done, committed int64
	// due is how far the partition is finished, up to the first event that still
	// waits: what the next commit tells Kafka.
	due   int64
	epoch int32
	// again is up to where goBack has the partition read a second time.
	again int64
	// gone is set when the topic had already lost records the group never read.
	gone bool
}

// held is a car left out for want of a grant.
type held struct{ from, until time.Time }

// maxPoll bounds the records in hand, and with them what one node can hold of
// the pod's memory.
const maxPoll = 2000

// The pace of one worker: a relay runs two pods, which together stay within a
// node's default share for one relay.
const (
	paceEvents = ingest.RelayEventsPerSecond / 2
	paceBurst  = ingest.RelayEventsBurst / 2
)

// KafkaOpts are the options of the worker's client besides the brokers. since is
// where a group without offsets starts: the first moment a vehicle was routed
// to the node, so that nothing is missed while the node can't be reached yet.
// A group whose offset fell off the topic goes on at the oldest record left.
func (w *Worker) KafkaOpts(since time.Time, topics ...string) []kgo.Opt {
	// What the client starts a partition without a commit at, before startAt.
	unset := kgo.NewOffset().AfterMilli(since.UnixMilli())
	var client atomic.Pointer[kgo.Client]
	return []kgo.Opt{
		kgo.ConsumerGroup(groupPrefix + w.NodeID),
		kgo.ConsumeTopics(topics...),
		kgo.ConsumeStartOffset(unset),
		kgo.AdjustFetchOffsetsFn(func(ctx context.Context, m map[string]map[int32]kgo.Offset) (map[string]map[int32]kgo.Offset, error) {
			return w.startAt(ctx, client.Load(), m, unset, since)
		}),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(), // until count knows whose records it was given
		kgo.FetchMaxBytes(1 << 20),
		kgo.FetchMaxPartitionBytes(256 << 10),
		kgo.OnPartitionsAssigned(func(_ context.Context, c *kgo.Client, m map[string][]int32) {
			client.Store(c) // always before AdjustFetchOffsetsFn is called
			w.assigned(m)
		}),
		// Also when the client is closed.
		kgo.OnPartitionsRevoked(func(ctx context.Context, c *kgo.Client, m map[string][]int32) {
			w.commitLast(ctx, c, m)
			w.lost(m)
		}),
		kgo.OnPartitionsLost(func(_ context.Context, _ *kgo.Client, m map[string][]int32) { w.lost(m) }),
	}
}

// startAt gives every partition of m that has no commit, so that it is unset, the
// offset of its first record from since on, or else its end.
//
// The client can do this itself, but it asks for the end of a partition after
// asking for the first record from since on. A record produced between the two
// would be after that end, and skipped for good. Here the ends are read first, so
// such a record is at that end or after it.
func (w *Worker) startAt(ctx context.Context, c *kgo.Client, m map[string]map[int32]kgo.Offset, unset kgo.Offset, since time.Time) (map[string]map[int32]kgo.Offset, error) {
	var topics []string
	for t, ps := range m {
		for p, o := range ps {
			if o != unset {
				w.goesOn(partition{t, p}, o.EpochOffset().Offset)
			} else if !slices.Contains(topics, t) {
				topics = append(topics, t)
			}
		}
	}
	if len(topics) == 0 {
		return m, nil
	}
	if c == nil {
		return nil, errors.New("where to start: no client")
	}
	adm := kadm.NewClient(c)
	ends, err := adm.ListEndOffsets(ctx, topics...)
	if err != nil {
		return nil, fmt.Errorf("where to start: %w", err)
	}
	from, err := adm.ListOffsetsAfterMilli(ctx, since.UnixMilli(), topics...)
	if err != nil {
		return nil, fmt.Errorf("where to start: %w", err)
	}
	starts, err := adm.ListStartOffsets(ctx, topics...)
	if err != nil {
		return nil, fmt.Errorf("where to start: %w", err)
	}
	out := make(map[string]map[int32]kgo.Offset, len(m))
	for t, ps := range m {
		out[t] = make(map[int32]kgo.Offset, len(ps))
		for p, o := range ps {
			if o == unset {
				end, ok := ends.Lookup(t, p)
				first, ok2 := from.Lookup(t, p)
				if !ok || !ok2 || end.Err != nil || first.Err != nil {
					return nil, fmt.Errorf("where to start %s/%d: %w", t, p, cmp.Or(end.Err, first.Err, errors.New("no answer")))
				}
				at := min(end.Offset, first.Offset)
				// The oldest record left is from after since, which is older than
				// the shortest retention: there were earlier ones.
				start, ok := starts.Lookup(t, p)
				gone := ok && start.Err == nil && start.Offset > 0 && start.Offset == at && at < end.Offset && w.Now().Sub(since) > 30*time.Minute
				w.starts(partition{t, p}, at, gone)
				o = kgo.NewOffset().At(at)
			}
			out[t][p] = o
		}
	}
	return out, nil
}

// starts notes where a partition without a commit begins. commit then tells
// Kafka, so that a relay that restarts before anything is delivered goes on from
// here, and sees what retention took meanwhile.
func (w *Worker) starts(p partition, at int64, gone bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if pos := w.parts[p]; pos != nil {
		pos.done, pos.gone = at, gone
	}
}

// goesOn notes the commit a partition goes on from.
func (w *Worker) goesOn(p partition, at int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if pos := w.parts[p]; pos != nil {
		pos.done, pos.committed, pos.due = at, at, at
	}
}

func (w *Worker) assigned(m map[string][]int32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.parts == nil {
		w.parts = map[partition]*position{}
	}
	for t, ps := range m {
		for _, p := range ps {
			w.parts[partition{t, p}] = &position{next: -1, done: -1, committed: -1, due: -1, epoch: -1}
		}
	}
}

func (w *Worker) lost(m map[string][]int32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for t, ps := range m {
		for _, p := range ps {
			delete(w.parts, partition{t, p})
		}
	}
}

// Run delivers until ctx is done or Kafka fails. An offset is committed only once
// every record before it is delivered, refused for good or not routed.
func (w *Worker) Run(ctx context.Context) error {
	defer w.setOldest(nil)
	metrics.Started()
	if w.commitEvery == 0 {
		w.commitEvery = time.Second
	}
	w.pace, w.said = rate.NewLimiter(paceEvents, paceBurst), rate.NewLimiter(rate.Every(12*time.Second), 5)
	for {
		if err := w.Routes.Wait(ctx); err != nil {
			return err
		}
		if err := w.retry(ctx); err != nil {
			return err
		}
		if err := w.commit(ctx); err != nil {
			return err
		}
		w.setOldest(nil)
		if err := w.goBack(); err != nil {
			return err
		}
		fetches, err := w.poll(ctx)
		w.count(fetches)
		w.Kafka.AllowRebalance()
		if err != nil {
			return err
		}
		if fetches.IsClientClosed() {
			return nil
		}
		var failed error
		fetches.EachError(func(t string, p int32, err error) {
			if !errors.Is(err, context.DeadlineExceeded) { // poll's own
				failed = fmt.Errorf("fetch %s/%d: %w", t, p, err)
			}
		})
		recs := fetches.Records()
		if len(recs) == 0 && failed != nil {
			return failed
		}
		if err := w.deliver(ctx, recs); err != nil {
			return err
		}
	}
}

// poll waits for records, but not past the time something else is due: a commit,
// or a waiting car's next try.
func (w *Worker) poll(ctx context.Context) (kgo.Fetches, error) {
	until := time.Duration(-1)
	if len(w.wait.cars) > 0 {
		until = max(0, w.wait.next.Sub(w.Now()))
	}
	w.mu.Lock()
	for _, p := range w.parts {
		if p.committed < 0 && (until < 0 || until > startPoll) {
			until = startPoll
		}
		if wait := max(0, w.commitEvery-time.Since(w.told)); p.due > p.committed && (until < 0 || until > wait) {
			until = wait
		}
	}
	if len(w.parts) == 0 && (until < 0 || until > startPoll) {
		until = startPoll
	}
	w.mu.Unlock()
	pctx, cancel := ctx, context.CancelFunc(func() {})
	if until >= 0 {
		pctx, cancel = context.WithTimeout(ctx, max(until, time.Millisecond))
	}
	defer cancel()
	fetches := w.Kafka.PollRecords(pctx, maxPoll)
	return fetches, ctx.Err()
}

// startPoll is how soon after joining where the group begins is committed.
const startPoll = time.Second

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// commit tells Kafka how far each partition is finished: at once after something
// was sent, and else at most once every commitEvery. Most records are other nodes',
// and every node's group passes over them. A pod that is killed before it told Kafka
// of those costs nothing: the next one passes over them again.
func (w *Worker) commit(ctx context.Context) error {
	now := w.sent || time.Since(w.told) >= w.commitEvery
	w.sent = false
	offsets := map[string]map[int32]kgo.EpochOffset{}
	w.mu.Lock()
	for id, p := range w.parts {
		at := p.done
		if first, ok := w.firstWaiting(id); ok {
			at = min(at, first)
		}
		p.due = at
		p.owes(id, offsets)
	}
	w.mu.Unlock()
	if len(offsets) == 0 || !now {
		return nil
	}
	w.told = time.Now()
	var failed error
	w.Kafka.CommitOffsetsSync(ctx, offsets, func(_ *kgo.Client, _ *kmsg.OffsetCommitRequest, resp *kmsg.OffsetCommitResponse, err error) {
		if err != nil {
			failed = err
			return
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		for _, t := range resp.Topics {
			for _, p := range t.Partitions {
				err := kerr.ErrorForCode(p.ErrorCode)
				if err != nil {
					failed = err
				} else if pos := w.parts[partition{t.Topic, p.Partition}]; pos != nil {
					pos.committed = offsets[t.Topic][p.Partition].Offset
				}
			}
		}
	})
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(failed, kerr.RebalanceInProgress), errors.Is(failed, kerr.IllegalGeneration), errors.Is(failed, kerr.UnknownMemberID):
		return nil // the next pass commits what is still ours
	case failed != nil:
		return fmt.Errorf("commit: %w", failed)
	}
	return nil
}

// owes adds to offsets what Kafka wasn't told yet of the partition.
func (p *position) owes(id partition, offsets map[string]map[int32]kgo.EpochOffset) {
	if p.due < 0 || p.due <= p.committed {
		return
	}
	if offsets[id.topic] == nil {
		offsets[id.topic] = map[int32]kgo.EpochOffset{}
	}
	offsets[id.topic][id.id] = kgo.EpochOffset{Epoch: p.epoch, Offset: p.due}
}

// commitLast tells Kafka how far the partitions in m are finished before another
// member goes on with them. When it can't, that one passes over some records again.
func (w *Worker) commitLast(ctx context.Context, c *kgo.Client, m map[string][]int32) {
	offsets := map[string]map[int32]kgo.EpochOffset{}
	w.mu.Lock()
	for t, ps := range m {
		for _, id := range ps {
			if p := w.parts[partition{t, id}]; p != nil {
				p.owes(partition{t, id}, offsets)
			}
		}
	}
	w.mu.Unlock()
	if len(offsets) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, lastCommit)
	defer cancel()
	c.CommitOffsetsSync(ctx, offsets, nil)
}

// lastCommit bounds commitLast, so that Kafka can't hold up a pod that stops.
const lastCommit = 3 * time.Second

// count keeps each partition's position and counts the records Kafka deleted
// before this group read them. Records from before every route are no loss: a
// node nobody was connected to leaves its group behind.
func (w *Worker) count(fetches kgo.Fetches) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hand = map[partition]*position{}
	fetches.EachPartition(func(p kgo.FetchTopicPartition) {
		pos := w.parts[partition{p.Topic, p.Partition}]
		w.hand[partition{p.Topic, p.Partition}] = pos
		if pos == nil || len(p.Records) == 0 {
			return
		}
		metrics.LastRecord.SetToCurrentTime()
		first, last := p.Records[0], p.Records[len(p.Records)-1]
		if pos.gone && w.wasRouted(first.Timestamp) {
			metrics.Lost.WithLabelValues(w.NodeID).Inc() // at least one; how many is not known
			w.Log.Error("records left the topic before the node's group ever read it", "node", w.NodeID, "topic", p.Topic)
		}
		pos.gone = false
		if pos.next < 0 {
			pos.next = pos.done
		}
		if pos.next >= 0 && first.Offset > pos.next && w.wasRouted(first.Timestamp) {
			metrics.Lost.WithLabelValues(w.NodeID).Add(float64(first.Offset - pos.next))
			w.Log.Error("records left the topic before the node took them", "node", w.NodeID, "topic", p.Topic, "records", first.Offset-pos.next)
		}
		pos.next, pos.high = last.Offset+1, max(p.HighWatermark, last.Offset+1)
	})
}

func (w *Worker) wasRouted(at time.Time) bool {
	since, ok := w.Routes.Earliest(w.NodeID)
	return ok && !at.Before(since)
}

func (w *Worker) deliver(ctx context.Context, recs []*kgo.Record) error {
	for len(recs) > 0 {
		w.setOldest(recs)
		if err := w.Routes.Wait(ctx); err != nil {
			return err
		}
		batch, used, err := w.batch(recs)
		if err != nil {
			return err
		}
		if err := w.send(ctx, batch); err != nil {
			return err
		}
		w.finish(recs[:used])
		recs = recs[used:]
		if err := w.commit(ctx); err != nil {
			return err
		}
		// A car that waits is tried again on time, however long the backlog is.
		if err := w.retry(ctx); err != nil {
			return err
		}
	}
	return nil
}

// finish moves each partition past recs, which were dealt with or set aside. Not
// one that went to another pod and came back since they were read: it is read
// again from the commit, and what waited of it may have been let go meanwhile.
func (w *Worker) finish(recs []*kgo.Record) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, r := range recs {
		id := partition{r.Topic, r.Partition}
		if p := w.parts[id]; p != nil && p == w.hand[id] {
			p.done, p.epoch = r.Offset+1, r.LeaderEpoch
		}
	}
}

// batch builds the next request from recs and says how many it covers. What can
// never be taken is left out here, and what is a waiting car's is set aside.
func (w *Worker) batch(recs []*kgo.Record) (batch []Event, used int, err error) {
	vehicles, ids, size := map[string]bool{}, map[string]bool{}, 0
	for _, r := range recs {
		if len(batch) >= w.Limits.MaxEvents || size >= w.Limits.MaxBytes {
			break
		}
		tok, ok := w.tokenID(string(r.Key))
		rt := Route{}
		if ok {
			rt, ok = w.Routes.ByToken(w.NodeID, tok)
		}
		if !ok {
			used++
			continue
		}
		if !vehicles[rt.VehicleDID] && len(vehicles) >= w.Limits.MaxVehicles {
			break
		}
		p := partition{r.Topic, r.Partition}
		if w.dealtWith(rt.VehicleDID, p, r.Offset) { // and counted
			used++
			continue
		}
		if r.Timestamp.Before(rt.Since) {
			used++
			metrics.Events.WithLabelValues(w.NodeID, metrics.TooEarly).Inc()
			continue
		}
		if h, ok := w.held[rt.VehicleDID]; ok {
			// Connecting again is a new choice, made with a grant.
			if w.Now().Before(h.until) && !rt.renewed().After(h.from) {
				used++
				metrics.Events.WithLabelValues(w.NodeID, metrics.NoGrant).Inc()
				continue
			}
			delete(w.held, rt.VehicleDID)
		}
		if w.wait.left[rt.VehicleDID] != nil { // it would only be left too
			used++
			w.leave(rt.VehicleDID, p, r.Offset)
			continue
		}
		h, data, oldest, err := Translate(w.Defs, w.RelayDID, rt.VehicleDID, rt.Since, r.Value)
		// A record can't come from the future: if it seems to, this clock is behind.
		now := w.Now()
		if r.Timestamp.After(now) {
			now = r.Timestamp
		}
		if !h.Time.IsZero() && ingest.TimeCode(h.Time, now) != "" {
			used++
			w.drop(metrics.BadTime, rt.VehicleDID, 1)
			continue
		}
		if err == nil && !w.about(r) {
			err = errors.New("the record's subject is not its key")
		}
		if err == nil && ids[h.ID] {
			used++
			metrics.Events.WithLabelValues(w.NodeID, metrics.Duplicate).Inc()
			continue
		}
		var ev Event
		if err == nil {
			ev, err = NewEvent(w.Signer, h, data)
			if err != nil && !errors.Is(err, provenance.ErrInvalidHeader) {
				return nil, 0, fmt.Errorf("sign: %w", err)
			}
		}
		if err != nil {
			used++
			switch {
			case errors.Is(err, errNothing):
			case errors.Is(err, errBefore):
				metrics.Events.WithLabelValues(w.NodeID, metrics.TooEarly).Inc()
			default: // it can never be sent; waiting on it would stop the node
				w.drop(metrics.Malformed, rt.VehicleDID, 1)
			}
			continue
		}
		if len(batch) > 0 && size+len(ev.JSON) > w.Limits.MaxBytes {
			break
		}
		used++
		w.seq++
		ev.token, ev.produced, ev.oldest, ev.seq, ev.part, ev.offset = tok, r.Timestamp, oldest, w.seq, p, r.Offset
		ids[h.ID] = true
		if w.waits(ev.Subject) {
			w.setAside(ev, "")
			continue
		}
		batch, size = append(batch, ev), size+len(ev.JSON)
		vehicles[ev.Subject] = true
	}
	return batch, used, nil
}

// unnamed is in the log for an event that the node refused without saying why.
const unnamed ingest.Code = "refused without a reason"

// send gets batch to the node, or each of its events dealt with: refused for
// good, or set aside. What the node said about some events is never asked again
// because of the others: a failure repeats only what is left. It returns an error
// only when ctx ends.
func (w *Worker) send(ctx context.Context, batch []Event) error {
	work := [][]Event{batch}
	for attempt := 0; len(work) > 0; {
		// The wait for the pace comes first: it can take seconds, and what is asked
		// after it is as of the moment the request goes.
		if err := w.pace.WaitN(ctx, min(len(work[0]), paceBurst)); err != nil {
			return err
		}
		if err := w.Routes.Wait(ctx); err != nil {
			return err
		}
		// Asked again before every request, so that a vehicle withdrawn during an
		// outage, or while a batch is sorted out, does not go out with it. Nor does
		// what an earlier request let wait overtake it.
		part := w.stillOurs(work[0])
		part = slices.DeleteFunc(part, func(e Event) bool {
			after := w.waitsBefore(e)
			if after {
				w.setAside(e, "")
			}
			return after
		})
		if len(part) == 0 {
			work = work[1:]
			continue
		}
		refused, err := w.post(ctx, part)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch {
		case errors.As(err, new(*Unnamed)) && len(part) == 1:
			// The node says no to this one alone, and not why.
			w.setAside(part[0], unnamed)
			work = work[1:]
		case errors.As(err, new(*Unnamed)):
			mid := len(part) / 2
			work = append([][]Event{part[:mid], part[mid:]}, work[1:]...)
		case err != nil:
			d := w.Backoff(attempt)
			var u *Unavailable
			if errors.As(err, &u) && u.RetryAfter > 0 {
				d = u.RetryAfter
			}
			if attempt == 0 {
				w.Log.Warn("node unavailable; its events wait", "node", w.NodeID, "err", clean.Error(err), "retry_in", d)
			}
			attempt++
			work[0] = part
			if err := sleep(ctx, d); err != nil {
				return err
			}
			continue
		case len(refused) == 0:
			w.taken(part)
			work = work[1:]
		default:
			work[0] = w.refused(part, refused)
		}
		attempt = 0
	}
	return nil
}

// post is one request to the node.
func (w *Worker) post(ctx context.Context, events []Event) ([]ingest.Refused, error) {
	din, err := w.Din()
	if err == nil {
		start := time.Now()
		var refused []ingest.Refused
		refused, err = din.Post(ctx, events)
		metrics.PostSeconds.WithLabelValues(w.NodeID).Observe(time.Since(start).Seconds())
		if err == nil {
			w.sent = true
			w.setRefuses(false)
			return refused, nil
		}
	}
	var u *Unavailable
	w.setRefuses(errors.As(err, &u) && u.Relay)
	return nil, err
}

// taken records that the node stored events.
func (w *Worker) taken(events []Event) {
	cars := map[string]bool{}
	for _, e := range events {
		cars[e.Subject] = true
	}
	metrics.Events.WithLabelValues(w.NodeID, metrics.Sent).Add(float64(len(events)))
	w.tookOthers(cars)
	for car := range cars {
		delete(w.held, car)
		w.Delivered(car)
	}
}

// refused acts on what the node said about some of events, and returns the rest,
// which can go again at once.
func (w *Worker) refused(events []Event, refused []ingest.Refused) []Event {
	codes, without := map[int]ingest.Code{}, map[string]bool{}
	for _, r := range refused {
		codes[r.Index] = r.Code
		// A vehicle is connected only with a grant. When the node finds none right
		// after that, it remembers an answer from before.
		if e := events[r.Index]; r.Code == ingest.CodeNoGrant && !w.justConnected(e) {
			without[e.Subject] = true
		}
	}
	rest := make([]Event, 0, len(events))
	for i, e := range events {
		switch {
		case without[e.Subject]:
			w.drop(metrics.NoGrant, e.Subject, 1)
		case codes[i] == ingest.CodeTimeOld:
			w.drop(metrics.BadTime, e.Subject, 1)
		case codes[i] != "":
			w.setAside(e, codes[i])
		default:
			rest = append(rest, e)
		}
	}
	for car := range without {
		if w.wait.cars[car] != nil {
			w.drop(metrics.NoGrant, car, len(w.forget(car)))
		}
		w.hold(car)
	}
	return rest
}

// settling is how long after a vehicle was connected a node may still answer from
// memory that it has no grant.
const settling = 3 * ingest.RefusalMemory

func (w *Worker) justConnected(e Event) bool {
	rt, ok := w.Routes.ByToken(w.NodeID, e.token)
	return ok && w.Now().Sub(rt.renewed()) < settling
}

// hold leaves car out for GrantHold.
func (w *Worker) hold(car string) {
	if w.held == nil {
		w.held = map[string]held{}
	}
	w.held[car] = held{w.Now(), w.Now().Add(w.GrantHold)}
}

// drop counts n events of car that are given up, and says so, if not too often:
// a car can do this with every event it sends.
func (w *Worker) drop(why, car string, n int) {
	metrics.Events.WithLabelValues(w.NodeID, why).Add(float64(n))
	if w.said.Allow() {
		w.Log.Warn("events not sent", "node", w.NodeID, "vehicle", car, "why", why, "events", n)
	}
}

// stillOurs keeps the events whose vehicle is still routed to the node, since
// before anything in them was recorded, and whose partition is still this
// member's.
func (w *Worker) stillOurs(in []Event) []Event {
	out := make([]Event, 0, len(in))
	for _, e := range in {
		if rt, ok := w.Routes.ByToken(w.NodeID, e.token); ok && rt.VehicleDID == e.Subject && !e.oldest.Before(rt.Since) {
			out = append(out, e)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.DeleteFunc(out, func(e Event) bool { return w.parts[e.part] == nil })
}

// tokenID reads the vehicle's token id off the vehicle's did:erc721, the record
// key (DIS keys both topics by subject).
func (w *Worker) tokenID(did string) (uint64, bool) {
	d, err := cloudevent.DecodeERC721DID(did)
	if err != nil || !d.TokenID.IsUint64() || d.ChainID != w.ChainID || !strings.EqualFold(d.ContractAddress.Hex(), w.Contract) {
		return 0, false
	}
	return d.TokenID.Uint64(), true
}

// about is whether the record's own subject is its key's vehicle.
func (w *Worker) about(r *kgo.Record) bool {
	sub, err := subject(r.Value)
	return err == nil && strings.EqualFold(sub, string(r.Key))
}

func (w *Worker) setOldest(recs []*kgo.Record) {
	var t time.Time
	for _, r := range recs {
		if t.IsZero() || r.Timestamp.Before(t) {
			t = r.Timestamp
		}
	}
	alone := map[string]int{}
	for _, q := range w.wait.cars {
		if q.alone() {
			alone[metrics.Why(string(q.code))]++
		}
		// What waits is behind only while the node takes nobody else's: then it may
		// be the node, or what it asks, that is down.
		if q.others.IsZero() && len(q.events) > 0 && (t.IsZero() || q.events[0].produced.Before(t)) {
			t = q.events[0].produced
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.oldest, w.alone, w.waiting = t, alone, w.wait.events
}

func (w *Worker) setRefuses(v bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.refuses = v
}

// OldestUnsent implements metrics.Source.
func (w *Worker) OldestUnsent() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.oldest
}

// Waiting implements metrics.Source.
func (w *Worker) Waiting() (vehicles map[string]int, events int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.alone, w.waiting
}

// LagRecords implements metrics.Source: what the group has not finished, as of the
// last fetch.
func (w *Worker) LagRecords() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	var n int64
	for _, p := range w.parts {
		if p.next >= 0 {
			from := p.next
			if p.due >= 0 {
				from = p.due // Kafka may hear of it a little later
			}
			n += max(0, p.high-from)
		}
	}
	return n
}

// RefusesRelay implements metrics.Source.
func (w *Worker) RefusesRelay() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.refuses
}

// Backoff is 5 s doubling to 5 minutes, less up to a fifth at random.
func Backoff(attempt int) time.Duration {
	d := min(5*time.Second<<min(attempt, 6), 5*time.Minute)
	return d - rand.N(d/5)
}
