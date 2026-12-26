// Package taggranttest is an org host for tests of the code that resolves tag
// grants: it answers from memory, so no test reaches a real host.
package taggranttest

import (
	"context"
	"fmt"
	"sync"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant"
)

// Host is a taggrant.Asker that answers from its fields. A vehicle with no
// coverage set is refused as not covered.
type Host struct {
	mu       sync.Mutex
	coverage map[string]*taggrant.Coverage
	refusal  *taggrant.Refusal
	down     bool
	page     *taggrant.TagPage
	asked    []taggrant.VehicleRequest
	tagAsked []taggrant.TagRequest
}

// Cover makes the host answer questions about vehicle with these windows per
// ability.
func (h *Host) Cover(vehicle string, historical map[string]tokenclaims.Windows) {
	h.CoverWith(&taggrant.Coverage{Vehicle: vehicle, Historical: historical})
}

// CoverWith makes the host answer questions about cov.Vehicle with cov.
func (h *Host) CoverWith(cov *taggrant.Coverage) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.coverage == nil {
		h.coverage = map[string]*taggrant.Coverage{}
	}
	h.coverage[cov.Vehicle] = cov
}

// Remove makes the host stop covering vehicle.
func (h *Host) Remove(vehicle string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.coverage, vehicle)
}

// Refuse makes the host refuse every question with code, as for a revoked
// delegation. An empty code undoes it.
func (h *Host) Refuse(code string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.refusal = nil
	if code != "" {
		h.refusal = &taggrant.Refusal{Status: 403, Code: code, Message: "refused: " + code}
	}
}

// SetDown makes the host give no answer, or answer again.
func (h *Host) SetDown(down bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.down = down
}

// SetPage sets the answer to a question about a tag.
func (h *Host) SetPage(page *taggrant.TagPage) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.page = page
}

// Asked returns the questions about vehicles so far.
func (h *Host) Asked() []taggrant.VehicleRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]taggrant.VehicleRequest{}, h.asked...)
}

// TagAsked returns the questions about tags so far.
func (h *Host) TagAsked() []taggrant.TagRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]taggrant.TagRequest{}, h.tagAsked...)
}

// Vehicle implements taggrant.Asker.
func (h *Host) Vehicle(_ context.Context, req taggrant.VehicleRequest) (*taggrant.Coverage, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = append(h.asked, req)
	switch {
	case h.down:
		return nil, fmt.Errorf("%w: org host: 503 Service Unavailable", taggrant.ErrUnavailable)
	case h.refusal != nil:
		return nil, h.refusal
	}
	if cov := h.coverage[req.Vehicle]; cov != nil {
		return cov, nil
	}
	return nil, &taggrant.Refusal{Status: 403, Code: "not_covered", Message: "the delegation does not cover the vehicle"}
}

// Tag implements taggrant.Asker.
func (h *Host) Tag(_ context.Context, req taggrant.TagRequest) (*taggrant.TagPage, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.tagAsked = append(h.tagAsked, req)
	switch {
	case h.down:
		return nil, fmt.Errorf("%w: org host: 503 Service Unavailable", taggrant.ErrUnavailable)
	case h.refusal != nil:
		return nil, h.refusal
	case h.page == nil:
		return &taggrant.TagPage{Tag: req.Tag, Delegation: req.Delegation, Abilities: req.Abilities}, nil
	}
	return h.page, nil
}

// With returns ctx as one request's, resolving tag grants against h with the
// default TTLs.
func With(ctx context.Context, h *Host) context.Context {
	return taggrant.With(ctx, taggrant.NewResolver(h, taggrant.Config{}, nil))
}

// TagGrant is a tag grant over a test tag with abilities.
func TagGrant(abilities ...string) tokenclaims.Grant {
	return tokenclaims.Grant{Tag: Tag, Delegation: Delegation, Abilities: abilities}
}

// The tag and delegation TagGrant names.
const (
	Tag        = "at://did:web:fleet.example/network.dimo.org.tag/west"
	Delegation = "at://did:web:fleet.example/network.dimo.delegation/3lf2"
)
