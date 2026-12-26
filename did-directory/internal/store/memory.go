package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
)

// MemoryStore implements Store in memory. The service uses it only when
// DATABASE_URL is unset and ALLOW_MEMORY_STORE=true (local runs and demos), but
// it is still a concurrent code path and not only a test fixture: Fiber serves
// every request in its own goroutine, and mu is what keeps concurrent appends
// from losing a sequence number or tripping Go's unrecoverable "concurrent map
// writes".
type MemoryStore struct {
	*memoryLog
	opts   Options
	cached atomic.Pointer[folded] // as PostgresStore's
}

// memoryLog is the records. Every store that Reopen made shares them.
type memoryLog struct {
	clock func() time.Time

	mu      sync.RWMutex
	records []memoryRecord   // in seq order
	byDID   map[string][]int // did -> indices into records
	entries []EntryRecord
	seq     int64 // the last seq handed out
	freeze  *Freeze
}

// memoryRecord is an operation, or an entry when op is nil.
type memoryRecord struct {
	seq   int64
	at    time.Time
	keyN  int64 // as receipt_key_n in Postgres
	op    *OperationRecord
	bytes int64 // op's encoding
	entry *EntryRecord
}

// NewMemoryStore creates an empty in-memory store. Its clock is the process's,
// opts.Now.
func NewMemoryStore(opts Options) (*MemoryStore, error) {
	return (&MemoryStore{memoryLog: &memoryLog{clock: opts.now, byDID: map[string][]int{}}}).Reopen(opts)
}

// Reopen returns a store over the records of s, with the same clock but other
// options, as a second process on one database is.
func (s *MemoryStore) Reopen(opts Options) (*MemoryStore, error) {
	out := &MemoryStore{memoryLog: s.memoryLog, opts: opts}
	if _, err := out.Registry(context.Background()); err != nil {
		return nil, fmt.Errorf("read the registry entries: %w", err)
	}
	return out, nil
}

// moment reads the end of the log. The caller holds mu, which is both locks of
// PostgresStore in one.
func (s *MemoryStore) moment(ctx context.Context) (*moment, error) {
	m := &moment{clock: s.clock(), pod: s.opts.now(), frozen: s.freeze != nil}
	if n := len(s.records); n > 0 {
		m.head, m.last = s.records[n-1].seq, s.records[n-1].at
	}
	var err error
	m.folded, err = s.folded(ctx)
	return m, err
}

// folded is the state now, for a caller that holds mu. It goes on from the last one,
// since nothing takes an entry out of memory or changes one. So a mirror's verified copy
// (replay.VerifiedCopy), which adds every entry there has ever been, judges each of them
// twice, however many there are.
func (s *MemoryStore) folded(ctx context.Context) (*folded, error) {
	last := s.cached.Load()
	if last != nil && last.receipt == lastReceipt(s.entries) {
		return last, nil
	}
	f, err := s.opts.fold(ctx, s.memoryLog, last, s.entries)
	if err != nil {
		return nil, err
	}
	s.cached.Store(f)
	return f, nil
}

func (l *memoryLog) headBelow(_ context.Context, seq int64) (int64, error) {
	return l.lastWhere(seq, func(*memoryRecord) bool { return true }), nil
}

func (l *memoryLog) signedBelow(_ context.Context, seq, keyN int64) (int64, error) {
	return l.lastWhere(seq, func(r *memoryRecord) bool { return r.keyN == keyN }), nil
}

// lastWhere is the seq of the last record below seq that ok holds for, 0 if
// there is none.
func (l *memoryLog) lastWhere(seq int64, ok func(*memoryRecord) bool) int64 {
	for i := len(l.records) - 1; i >= 0; i-- {
		if r := &l.records[i]; r.seq < seq && ok(r) {
			return r.seq
		}
	}
	return 0
}

func (l *memoryLog) headCID(didStr string) string {
	indices := l.byDID[didStr]
	if len(indices) == 0 {
		return ""
	}
	return l.records[indices[len(indices)-1]].op.CID
}

// addOperation and addEntry are the commit: nothing is stored before them, nor
// once ctx has ended.
func (l *memoryLog) addOperation(ctx context.Context, rec *OperationRecord, keyN int64) error {
	encoded, err := json.Marshal(&rec.Operation)
	if err != nil {
		return fmt.Errorf("marshal operation: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	l.byDID[rec.DID] = append(l.byDID[rec.DID], len(l.records))
	l.records = append(l.records, memoryRecord{seq: rec.Seq, at: rec.CreatedAt, keyN: keyN, op: rec, bytes: int64(len(encoded))})
	l.seq = max(l.seq, rec.Seq)
	return nil
}

func (l *memoryLog) addEntry(ctx context.Context, rec *EntryRecord, keyN int64) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	l.records = append(l.records, memoryRecord{seq: rec.Seq, at: rec.CreatedAt, keyN: keyN, entry: rec})
	l.entries = append(l.entries, *rec)
	l.seq = max(l.seq, rec.Seq)
	return nil
}

func (s *MemoryStore) AppendAfter(ctx context.Context, req AppendRequest) (*OperationRecord, error) {
	if s.opts.ReceiptKey == nil {
		return nil, errNoReceiptKey
	}
	if err := req.check(); err != nil {
		return nil, err
	}
	// Handlers pass Fiber params, which alias a reused request buffer; the store
	// must own its copies.
	req.DID, req.CID = strings.Clone(req.DID), strings.Clone(req.CID)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.headCID(req.DID) != req.ExpectedHead {
		return nil, ErrHeadChanged
	}
	m, err := s.moment(ctx)
	if err != nil {
		return nil, err
	}
	at, err := m.admit(&req, s.headCID(req.Controller))
	if err != nil {
		return nil, err
	}
	s.seq++
	rec, keyN, err := s.opts.seal(ctx, &req, m.state, s.seq, at)
	if err != nil {
		return nil, err
	}
	if err := s.addOperation(ctx, rec, keyN); err != nil {
		return nil, err
	}
	out := *rec
	return &out, nil
}

func (s *MemoryStore) ApplyEntry(ctx context.Context, e did.SignedEntry, afterRestore bool) (*EntryRecord, error) {
	if s.opts.ReceiptKey == nil {
		return nil, errNoReceiptKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.moment(ctx)
	if err != nil {
		return nil, err
	}
	if h, ok := m.state.HashAt(e.Entry.N); ok && h == e.Entry.Hash() {
		return nil, ErrEntryHeld
	}
	at, err := m.stamp()
	if err != nil {
		return nil, err
	}
	s.seq++
	seq := entrySeq(&e.Entry, s.seq, afterRestore)
	after, err := next(ctx, s.memoryLog, m.state, &e, seq, at)
	if err != nil {
		return nil, err
	}
	rec, keyN, err := s.opts.sealEntry(ctx, e, m.state, after, seq, at)
	if err != nil {
		return nil, err
	}
	if err := s.addEntry(ctx, rec, keyN); err != nil {
		return nil, err
	}
	out := *rec
	return &out, nil
}

func (s *MemoryStore) Replicate(ctx context.Context, line did.OpLine, req AppendRequest, after, entryN int64) error {
	line.DID, line.CID = strings.Clone(line.DID), strings.Clone(line.CID)
	req.DID, req.CID, req.Op = line.DID, line.CID, &line.Operation
	if err := req.check(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.headCID(req.DID) != req.ExpectedHead {
		return ErrHeadChanged
	}
	m, err := s.moment(ctx)
	if err != nil {
		return err
	}
	rec, keyN, err := m.replicated(&line, &req, after, entryN, s.headCID(req.Controller))
	if err != nil {
		return err
	}
	return s.addOperation(ctx, rec, keyN)
}

func (s *MemoryStore) ReplicateEntry(ctx context.Context, line did.EntryLine, after int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.moment(ctx)
	if err != nil {
		return err
	}
	rec, keyN, err := m.replicatedEntry(ctx, s.memoryLog, &line, after)
	if err != nil {
		return err
	}
	return s.addEntry(ctx, rec, keyN)
}

func (s *MemoryStore) Registry(ctx context.Context) (*did.RegistryState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, err := s.folded(ctx)
	if err != nil {
		return nil, err
	}
	return f.state, nil
}

func (s *MemoryStore) WriteReady(ctx context.Context) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, err := s.folded(ctx)
	if err != nil {
		return err
	}
	return s.opts.writeReady(f)
}

func (s *MemoryStore) SetFreeze(_ context.Context, f *Freeze) error {
	if f != nil {
		f = &Freeze{At: f.At.UTC().Truncate(time.Microsecond), Reason: f.Reason}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.freeze = f
	return nil
}

func (s *MemoryStore) Freeze(context.Context) (*Freeze, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.freeze == nil {
		return nil, nil //nolint:nilnil // no freeze is not an error (Store.Freeze)
	}
	f := *s.freeze
	return &f, nil
}

func (s *MemoryStore) Entries(context.Context) ([]EntryRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]EntryRecord{}, s.entries...), nil
}

func (s *MemoryStore) HeadSeq(context.Context) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.records) == 0 {
		return 0, nil
	}
	return s.records[len(s.records)-1].seq, nil
}

func (s *MemoryStore) Now(context.Context) (time.Time, error) { return s.clock().UTC(), nil }

func (s *MemoryStore) GetLatest(_ context.Context, didStr string) (*OperationRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	indices := s.byDID[didStr]
	if len(indices) == 0 {
		return nil, errNotFound
	}
	rec := *s.records[indices[len(indices)-1]].op
	return &rec, nil
}

func (s *MemoryStore) Head(ctx context.Context, didStr string) (*did.Operation, string, bool, error) {
	return headOf(s.GetLatest(ctx, didStr))
}

func (s *MemoryStore) GetLog(_ context.Context, didStr string) ([]OperationRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	records := []OperationRecord{}
	for _, idx := range s.byDID[didStr] {
		records = append(records, *s.records[idx].op)
	}
	return records, nil
}

func (s *MemoryStore) LogSize(_ context.Context, didStr string) (int, int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var bytes int64
	for _, idx := range s.byDID[didStr] {
		bytes += s.records[idx].bytes
	}
	return len(s.byDID[didStr]), bytes, nil
}

func (s *MemoryStore) Exists(_ context.Context, didStr string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byDID[didStr]) > 0, nil
}

func (s *MemoryStore) Export(_ context.Context, afterSeq int64, limit int) ([]did.Line, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	from := sort.Search(len(s.records), func(i int) bool { return s.records[i].seq > afterSeq })
	lines := []did.Line{}
	for i := from; i < len(s.records) && len(lines) < limit; i++ {
		if r := &s.records[i]; r.op != nil {
			line := r.op.Line()
			lines = append(lines, did.Line{Op: &line})
		} else {
			line := r.entry.Line()
			lines = append(lines, did.Line{Entry: &line})
		}
	}
	return lines, nil
}

// Ping always succeeds: memory is always reachable.
func (s *MemoryStore) Ping(context.Context) error { return nil }

func (s *MemoryStore) Close() error {
	return nil
}
