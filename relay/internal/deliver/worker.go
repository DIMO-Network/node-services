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
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/DIMO-Network/node-services/relay/internal/clean"
	"github.com/DIMO-Network/node-services/relay/internal/metrics"
)

// Route sends one vehicle's data to one node, because its controller said so.
type Route struct {
	VehicleDID string
	// Since is when the controller's choice was complete. Nothing produced
	// before it is ever sent, also not from a backlog.
	Since time.Time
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
	// Delivered hears every vehicle din took events of, and Refused every
	// vehicle din has no grant for.
	Delivered, Refused func(vehicleDID string)
	Backoff            func(attempt int) time.Duration
	Limits             Limits
	// GrantHold is how long a vehicle din refused for want of a grant is left
	// out, so it can't make every batch split.
	GrantHold time.Duration
	// MalformedHold is how long a node that calls every event of one vehicle
	// malformed is doubted before its word is taken (see send).
	MalformedHold time.Duration
	Now           func() time.Time
	Log           *slog.Logger

	held map[string]time.Time // Run's goroutine only

	mu      sync.Mutex
	parts   map[partition]*position // the partitions this member owns
	oldest  time.Time
	refuses bool
}

type partition struct {
	topic string
	id    int32
}

type position struct {
	// next is the offset expected next, -1 before the first is known.
	next, high int64
}

// maxPoll bounds the records in hand, and with them what one node can hold of
// the pod's memory.
const maxPoll = 2000

// maxRetryAfter caps the wait a node may ask for. Tests shorten it.
var maxRetryAfter = 5 * time.Minute

// KafkaOpts are the options of the worker's client besides the brokers. since is
// where a group without offsets starts: the first moment a vehicle was routed
// to the node, so that nothing is missed while the node can't be reached yet.
// A group whose offset fell off the topic goes on at the oldest record left.
func (w *Worker) KafkaOpts(since time.Time, topics ...string) []kgo.Opt {
	// What the client starts a partition without a commit at, before startAt.
	unset := kgo.NewOffset().AfterMilli(since.UnixMilli())
	var client atomic.Pointer[kgo.Client]
	return []kgo.Opt{
		kgo.ConsumerGroup("node-relay." + w.NodeID),
		kgo.ConsumeTopics(topics...),
		kgo.ConsumeStartOffset(unset),
		kgo.AdjustFetchOffsetsFn(func(ctx context.Context, m map[string]map[int32]kgo.Offset) (map[string]map[int32]kgo.Offset, error) {
			return startAt(ctx, client.Load(), m, unset, since)
		}),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
		kgo.FetchMaxBytes(1 << 20),
		kgo.FetchMaxPartitionBytes(256 << 10),
		kgo.OnPartitionsAssigned(func(_ context.Context, c *kgo.Client, m map[string][]int32) {
			client.Store(c) // always before AdjustFetchOffsetsFn is called
			w.assigned(m)
		}),
		kgo.OnPartitionsRevoked(func(_ context.Context, _ *kgo.Client, m map[string][]int32) { w.lost(m) }),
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
func startAt(ctx context.Context, c *kgo.Client, m map[string]map[int32]kgo.Offset, unset kgo.Offset, since time.Time) (map[string]map[int32]kgo.Offset, error) {
	var topics []string
	for t, ps := range m {
		for _, o := range ps {
			if o == unset {
				topics = append(topics, t)
				break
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
				o = kgo.NewOffset().At(min(end.Offset, first.Offset))
			}
			out[t][p] = o
		}
	}
	return out, nil
}

func (w *Worker) assigned(m map[string][]int32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.parts == nil {
		w.parts = map[partition]*position{}
	}
	for t, ps := range m {
		for _, p := range ps {
			w.parts[partition{t, p}] = &position{next: -1}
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

// owned keeps the records of partitions this member still holds. The rest are
// another member's now, which reads them from the last commit.
func (w *Worker) owned(recs []*kgo.Record) []*kgo.Record {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(recs), func(r *kgo.Record) bool {
		_, ok := w.parts[partition{r.Topic, r.Partition}]
		return !ok
	})
}

// Run delivers until ctx is done or Kafka fails. Offsets are committed only
// once every record before them is delivered, refused for good or not routed.
func (w *Worker) Run(ctx context.Context) error {
	defer w.setOldest(nil)
	for {
		if err := w.Routes.Wait(ctx); err != nil {
			return err
		}
		fetches := w.Kafka.PollRecords(ctx, maxPoll)
		if err := ctx.Err(); err != nil {
			return err
		}
		if fetches.IsClientClosed() {
			return nil
		}
		var failed error
		fetches.EachError(func(t string, p int32, err error) { failed = fmt.Errorf("fetch %s/%d: %w", t, p, err) })
		recs := fetches.Records()
		if len(recs) == 0 && failed != nil {
			return failed
		}
		w.count(fetches)
		if err := w.deliver(ctx, recs); err != nil {
			return err
		}
		if recs = w.owned(recs); len(recs) == 0 {
			continue
		}
		if err := w.Kafka.CommitRecords(ctx, recs...); err != nil && ctx.Err() == nil {
			return fmt.Errorf("commit: %w", err)
		}
	}
}

// count keeps each partition's position and counts the records Kafka deleted
// before this group read them. Records from before every route are no loss: a
// node nobody was connected to leaves its group behind.
func (w *Worker) count(fetches kgo.Fetches) {
	committed := w.Kafka.CommittedOffsets()
	w.mu.Lock()
	defer w.mu.Unlock()
	fetches.EachPartition(func(p kgo.FetchTopicPartition) {
		pos := w.parts[partition{p.Topic, p.Partition}]
		if pos == nil || len(p.Records) == 0 {
			return
		}
		first, last := p.Records[0], p.Records[len(p.Records)-1]
		if pos.next < 0 {
			if o, ok := committed[p.Topic][p.Partition]; ok {
				pos.next = o.Offset
			}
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
	for recs = w.owned(recs); len(recs) > 0; recs = w.owned(recs) {
		w.setOldest(recs)
		if err := w.Routes.Wait(ctx); err != nil {
			return err
		}
		batch, used, err := w.batch(recs)
		if err != nil {
			return err
		}
		first := w.Now()
		refused, err := w.send(ctx, batch, first)
		for attempt := 0; err != nil; attempt++ {
			d := w.Backoff(attempt)
			var u *Unavailable
			if errors.As(err, &u) {
				d = max(d, min(u.RetryAfter, maxRetryAfter))
			}
			if attempt == 0 {
				w.Log.Warn("node unavailable; its events wait", "node", w.NodeID, "err", clean.Error(err), "retry_in", d)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
			}
			if err := w.Routes.Wait(ctx); err != nil {
				return err
			}
			// A vehicle withdrawn during the outage must not go out with the
			// backlog, and a partition another member took is not ours to send.
			if len(w.owned(recs[:used])) < used {
				batch = nil
				break
			}
			batch = w.stillRouted(batch)
			refused, err = w.send(ctx, batch, first)
		}
		if batch == nil && err != nil {
			continue // rebuilt from the records still ours
		}
		w.settle(batch, refused)
		recs = recs[used:]
	}
	w.setOldest(nil)
	return nil
}

// batch builds the next request from recs and says how many it covers.
func (w *Worker) batch(recs []*kgo.Record) (batch []Event, used int, err error) {
	vehicles, size := map[string]bool{}, 0
	for _, r := range recs {
		if len(batch) >= w.Limits.MaxEvents || size >= w.Limits.MaxBytes {
			break
		}
		tok, ok := w.tokenID(string(r.Key))
		rt := Route{}
		if ok {
			rt, ok = w.Routes.ByToken(w.NodeID, tok)
		}
		if !ok || r.Timestamp.Before(rt.Since) || w.Now().Before(w.held[rt.VehicleDID]) {
			used++
			continue
		}
		if !vehicles[rt.VehicleDID] && len(vehicles) >= w.Limits.MaxVehicles {
			break
		}
		h, data, err := Translate(w.Defs, w.RelayDID, rt.VehicleDID, r.Value)
		if err == nil && !w.about(r) {
			err = errors.New("the record's subject is not its key")
		}
		if err != nil {
			used++
			if !errors.Is(err, errNothing) {
				metrics.Events.WithLabelValues(w.NodeID, metrics.Malformed).Inc()
			}
			continue
		}
		ev, err := NewEvent(w.Signer, h, data)
		if errors.Is(err, provenance.ErrInvalidHeader) {
			used++ // the record can never be signed; waiting on it would stop the node
			metrics.Events.WithLabelValues(w.NodeID, metrics.Malformed).Inc()
			continue
		}
		if err != nil {
			return nil, 0, fmt.Errorf("sign: %w", err)
		}
		if len(batch) > 0 && size+len(ev.JSON) > w.Limits.MaxBytes {
			break
		}
		used++
		ev.token, ev.at = tok, r.Timestamp
		batch, size = append(batch, ev), size+len(ev.JSON)
		vehicles[ev.Subject] = true
	}
	return batch, used, nil
}

// send is Din.Send, but a node that takes nothing of a batch and calls all of it
// malformed is more likely broken (its clock, a bad build) than the events are:
// the batch is kept and retried. With several vehicles in it that is certain.
// With one it is not, and a truly bad event must not stop the node for good, so
// after MalformedHold since first, the batch's first try, the node is believed.
func (w *Worker) send(ctx context.Context, batch []Event, first time.Time) (map[string]*Refused, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	din, err := w.Din()
	if err != nil {
		var u *Unavailable
		if !errors.As(err, &u) {
			u = &Unavailable{Err: err}
		}
		w.setRefuses(u.Relay)
		return nil, u
	}
	start := time.Now()
	refused, err := din.Send(ctx, batch)
	if err == nil && len(refused) > 0 && len(refused) < len(batch) {
		err = din.confirm(ctx, batch, refused)
	}
	metrics.PostSeconds.WithLabelValues(w.NodeID).Observe(time.Since(start).Seconds())
	if err != nil {
		var u *Unavailable
		w.setRefuses(errors.As(err, &u) && u.Relay)
		return nil, err
	}
	w.setRefuses(false)
	if len(refused) < len(batch) {
		return refused, nil
	}
	vehicles := map[string]bool{}
	for _, e := range batch {
		if refused[e.ID].Grant {
			return refused, nil
		}
		vehicles[e.Subject] = true
	}
	if len(vehicles) < 2 && w.Now().Sub(first) >= w.MalformedHold {
		return refused, nil
	}
	return nil, &Unavailable{RetryAfter: time.Minute, Err: fmt.Errorf("the node refuses every event: %w", refused[batch[0].ID])}
}

// settle records what became of a batch the node answered.
func (w *Worker) settle(batch []Event, refused map[string]*Refused) {
	sent, noGrant := map[string]bool{}, map[string]bool{}
	for _, e := range batch {
		r := refused[e.ID]
		switch {
		case r == nil:
			sent[e.Subject] = true
			metrics.Events.WithLabelValues(w.NodeID, metrics.Sent).Inc()
		case r.Grant:
			noGrant[e.Subject] = true
			metrics.Events.WithLabelValues(w.NodeID, metrics.NoGrant).Inc()
		default:
			metrics.Events.WithLabelValues(w.NodeID, metrics.Malformed).Inc()
			w.Log.Warn("the node can't take an event", "node", w.NodeID, "vehicle", e.Subject, "err", r)
		}
	}
	for v := range sent {
		delete(w.held, v)
		w.Delivered(v)
	}
	for v := range noGrant {
		if w.held == nil {
			w.held = map[string]time.Time{}
		}
		w.held[v] = w.Now().Add(w.GrantHold)
		w.Log.Info("the vehicle has no grant for this relay", "node", w.NodeID, "vehicle", v)
		if !sent[v] {
			w.Refused(v)
		}
	}
}

func (w *Worker) stillRouted(in []Event) []Event {
	out := make([]Event, 0, len(in))
	for _, e := range in {
		if rt, ok := w.Routes.ByToken(w.NodeID, e.token); ok && rt.VehicleDID == e.Subject && !e.at.Before(rt.Since) {
			out = append(out, e)
		}
	}
	return out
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
	w.mu.Lock()
	defer w.mu.Unlock()
	w.oldest = t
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

// LagRecords implements metrics.Source: what is after the last fetch.
func (w *Worker) LagRecords() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	var n int64
	for _, p := range w.parts {
		if p.next >= 0 {
			n += max(0, p.high-p.next)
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
