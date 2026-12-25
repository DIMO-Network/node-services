package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// IssuerRegistration is one customer node's dauth: the iss its identity tokens
// carry, where it publishes its signing keys, and the DIDs it may assert.
type IssuerRegistration struct {
	NodeID      string    `json:"nodeId"`
	DauthIssuer string    `json:"dauthIssuer"`
	JWKSURL     string    `json:"jwksURL"`
	IssuerDIDs  []string  `json:"issuerDIDs"`
	UpdatedBy   string    `json:"updatedBy"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// SharedIssuerDID is the one issuer DID every registration may carry: each
// node's dauth calls /authorize as it.
const SharedIssuerDID = "did:dimo:dauth"

var (
	// ErrIssuerTaken is a dauth issuer another node is registered with.
	ErrIssuerTaken = errors.New("dauth issuer is registered to another node")
	// ErrDIDTaken is an issuer DID another node is registered with. It is
	// wrapped with the first conflicting DID.
	ErrDIDTaken = errors.New("issuer DID is registered to another node")
)

// IssuerStore holds the issuer registry. It is an interface of its own, as
// ProofStore is: only the registry needs it.
type IssuerStore interface {
	// PutIssuer inserts or replaces reg by NodeID and returns the registration
	// it replaced, nil for a new node. When nothing differs but the time, nothing
	// is written: the one that is there stays. It returns ErrIssuerTaken when another
	// node holds reg.DauthIssuer, and ErrDIDTaken when another node holds any
	// of reg.IssuerDIDs other than SharedIssuerDID; on either, nothing changes.
	PutIssuer(ctx context.Context, reg IssuerRegistration) (*IssuerRegistration, error)
	// DeleteIssuer removes nodeID's registration and returns it; (nil, nil)
	// when there was none.
	DeleteIssuer(ctx context.Context, nodeID string) (*IssuerRegistration, error)
	// ListIssuers returns every registration ordered by NodeID; empty, not nil,
	// when there are none.
	ListIssuers(ctx context.Context) ([]IssuerRegistration, error)
}

var (
	_ IssuerStore = (*MemoryStore)(nil)
	_ IssuerStore = (*PostgresStore)(nil)
)

// Same is whether other says the same, whenever it was written.
func (r IssuerRegistration) Same(other IssuerRegistration) bool {
	return r.NodeID == other.NodeID && r.DauthIssuer == other.DauthIssuer && r.JWKSURL == other.JWKSURL &&
		r.UpdatedBy == other.UpdatedBy && slices.Equal(r.IssuerDIDs, other.IssuerDIDs)
}

// clone returns a copy that shares no memory with r.
func (r IssuerRegistration) clone() IssuerRegistration {
	r.NodeID = strings.Clone(r.NodeID)
	r.DauthIssuer = strings.Clone(r.DauthIssuer)
	r.JWKSURL = strings.Clone(r.JWKSURL)
	r.UpdatedBy = strings.Clone(r.UpdatedBy)
	dids := make([]string, len(r.IssuerDIDs))
	for i, d := range r.IssuerDIDs {
		dids[i] = strings.Clone(d)
	}
	r.IssuerDIDs = dids
	return r
}

func (s *MemoryStore) PutIssuer(_ context.Context, reg IssuerRegistration) (*IssuerRegistration, error) {
	reg = reg.clone()
	if reg.UpdatedAt.IsZero() {
		reg.UpdatedAt = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range reg.IssuerDIDs {
		if d == SharedIssuerDID {
			continue
		}
		for id, other := range s.issuers {
			if id != reg.NodeID && slices.Contains(other.IssuerDIDs, d) {
				return nil, fmt.Errorf("%w: %s", ErrDIDTaken, d)
			}
		}
	}
	for id, other := range s.issuers {
		if id != reg.NodeID && other.DauthIssuer == reg.DauthIssuer {
			return nil, ErrIssuerTaken
		}
	}
	var prev *IssuerRegistration
	if old, ok := s.issuers[reg.NodeID]; ok {
		if old.Same(reg) {
			old = old.clone()
			return &old, nil
		}
		prev = &old // no longer in the map, so nothing else holds its slice
	}
	s.issuers[reg.NodeID] = reg
	return prev, nil
}

func (s *MemoryStore) DeleteIssuer(_ context.Context, nodeID string) (*IssuerRegistration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.issuers[nodeID]
	if !ok {
		return nil, nil
	}
	delete(s.issuers, nodeID)
	return &old, nil
}

func (s *MemoryStore) ListIssuers(context.Context) ([]IssuerRegistration, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]IssuerRegistration, 0, len(s.issuers))
	for _, r := range s.issuers {
		out = append(out, r.clone())
	}
	slices.SortFunc(out, func(a, b IssuerRegistration) int { return cmp.Compare(a.NodeID, b.NodeID) })
	return out, nil
}
