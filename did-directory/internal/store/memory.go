package store

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
)

// MemoryStore implements Store using in-memory maps. The service uses it only
// when DATABASE_URL is unset and ALLOW_MEMORY_STORE=true (local runs and
// demos), but it is still a concurrent code path and not only a test fixture: Fiber serves every request in its own goroutine, and mu is what keeps
// concurrent appends from losing a sequence number or tripping Go's
// unrecoverable "concurrent map writes".
type MemoryStore struct {
	mu      sync.RWMutex
	records []OperationRecord
	byDID   map[string][]int // did -> indices into records
	seq     int64
}

// NewMemoryStore creates a new in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		records: make([]OperationRecord, 0),
		byDID:   make(map[string][]int),
	}
}

func (s *MemoryStore) AppendAfter(_ context.Context, didStr string, expectedHead string, cid string, op *did.Operation) (int64, error) {
	// Handlers pass Fiber params, which alias a reused request buffer; the store
	// must own its copies.
	didStr = strings.Clone(didStr)
	cid = strings.Clone(cid)
	expectedHead = strings.Clone(expectedHead)

	s.mu.Lock()
	defer s.mu.Unlock()

	var head string
	if indices := s.byDID[didStr]; len(indices) > 0 {
		head = s.records[indices[len(indices)-1]].CID
	}
	if head != expectedHead {
		return 0, ErrHeadChanged
	}

	s.seq++
	rec := OperationRecord{
		DID:       didStr,
		CID:       cid,
		Operation: *op,
		CreatedAt: time.Now().UTC(),
		Seq:       s.seq,
	}
	idx := len(s.records)
	s.records = append(s.records, rec)
	s.byDID[didStr] = append(s.byDID[didStr], idx)
	return rec.Seq, nil
}

func (s *MemoryStore) Replicate(_ context.Context, rec OperationRecord, expectedHead string) error {
	rec.DID = strings.Clone(rec.DID)
	rec.CID = strings.Clone(rec.CID)

	s.mu.Lock()
	defer s.mu.Unlock()

	var head string
	if indices := s.byDID[rec.DID]; len(indices) > 0 {
		head = s.records[indices[len(indices)-1]].CID
	}
	if head != expectedHead {
		return ErrHeadChanged
	}
	if rec.Seq <= s.seq {
		return ErrSeqOrder
	}

	s.seq = rec.Seq
	rec.CreatedAt = rec.CreatedAt.UTC()
	idx := len(s.records)
	s.records = append(s.records, rec)
	s.byDID[rec.DID] = append(s.byDID[rec.DID], idx)
	return nil
}

func (s *MemoryStore) HeadSeq(context.Context) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.seq, nil
}

func (s *MemoryStore) GetLatest(_ context.Context, didStr string) (*OperationRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	indices, ok := s.byDID[didStr]
	if !ok || len(indices) == 0 {
		return nil, errNotFound
	}
	rec := s.records[indices[len(indices)-1]]
	return &rec, nil
}

func (s *MemoryStore) GetLog(_ context.Context, didStr string) ([]OperationRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	indices, ok := s.byDID[didStr]
	if !ok {
		return []OperationRecord{}, nil
	}
	var records []OperationRecord
	for _, idx := range indices {
		records = append(records, s.records[idx])
	}
	return records, nil
}

func (s *MemoryStore) Count(_ context.Context, didStr string) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byDID[didStr]), nil
}

func (s *MemoryStore) Exists(_ context.Context, didStr string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	indices, ok := s.byDID[didStr]
	return ok && len(indices) > 0, nil
}

func (s *MemoryStore) Export(_ context.Context, afterSeq int64, limit int) ([]OperationRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var records []OperationRecord
	for _, rec := range s.records {
		if rec.Seq > afterSeq {
			records = append(records, rec)
			if len(records) >= limit {
				break
			}
		}
	}
	if records == nil {
		records = []OperationRecord{}
	}
	return records, nil
}

// Ping always succeeds: memory is always reachable.
func (s *MemoryStore) Ping(context.Context) error { return nil }

func (s *MemoryStore) Close() error {
	return nil
}
