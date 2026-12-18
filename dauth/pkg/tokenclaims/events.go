package tokenclaims

import (
	"errors"
	"fmt"
	"slices"
)

// EventScope narrows which of a vehicle's cloud events a grant reads. It is
// the event scope of the delegation the grant was evaluated from (the
// dimo:eventType, dimo:eventSource and dimo:eventId constraints of its ODRL
// policy), carried to the service that serves the events.
//
// Each list is one dimension, and an event is in scope when it matches every
// dimension that is set. An empty list leaves its dimension unrestricted; a
// scope with every list empty is malformed, since it restricts nothing while
// reading as if it did.
type EventScope struct {
	// Types are CloudEvent types, such as dimo.attestation.
	Types []string `json:"types,omitempty"`
	// Sources are the DIDs of the sources that wrote the events.
	Sources []string `json:"sources,omitempty"`
	// IDs are CloudEvent IDs.
	IDs []string `json:"ids,omitempty"`
}

// ReadsCloudEvents reports whether ability reads cloud events as such, which
// is what an event scope narrows: raw:read reads every event, documents:read
// the dimo.document.* ones.
func ReadsCloudEvents(ability string) bool {
	return ability == AbilityRawRead || ability == AbilityDocumentsRead
}

// Validate checks that the scope restricts something and lists no empty or
// repeated value.
func (s *EventScope) Validate() error {
	set := false
	for _, d := range []struct {
		name   string
		values []string
	}{{"types", s.Types}, {"sources", s.Sources}, {"ids", s.IDs}} {
		for i, v := range d.values {
			set = true
			if v == "" {
				return fmt.Errorf("%s must not contain an empty string", d.name)
			}
			if slices.Contains(d.values[:i], v) {
				return fmt.Errorf("%s must not repeat %q", d.name, v)
			}
		}
	}
	if !set {
		return errors.New("must restrict at least one of types, sources or ids")
	}
	return nil
}

// Equal reports whether two scopes admit the same events: both nil, or the
// same values on every dimension, in any order.
func (s *EventScope) Equal(o *EventScope) bool {
	if s == nil || o == nil {
		return s == nil && o == nil
	}
	return sameSet(s.Types, o.Types) && sameSet(s.Sources, o.Sources) && sameSet(s.IDs, o.IDs)
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, v := range a {
		if !slices.Contains(b, v) {
			return false
		}
	}
	return true
}

// Admits reports whether an event with this type, source and ID is in scope.
// A nil scope admits every event.
func (s *EventScope) Admits(eventType, source, id string) bool {
	if s == nil {
		return true
	}
	return admits(s.Types, eventType) && admits(s.Sources, source) && admits(s.IDs, id)
}

func admits(allowed []string, v string) bool {
	return len(allowed) == 0 || slices.Contains(allowed, v)
}

// NarrowTo fits the values a caller asked for on one dimension inside what the
// scope allows there. With nothing allowed listed, the dimension is
// unrestricted and the request stands. With nothing requested, the read is
// pinned to the allowed values, the way an unbounded time range is clamped to
// a grant's windows. Otherwise every requested value must be allowed: ok is
// false, with the first that is not, when the caller names one outside the
// scope.
func NarrowTo(requested, allowed []string) (out []string, outside string, ok bool) {
	if len(allowed) == 0 {
		return requested, "", true
	}
	if len(requested) == 0 {
		return slices.Clone(allowed), "", true
	}
	for _, v := range requested {
		if !slices.Contains(allowed, v) {
			return nil, v, false
		}
	}
	return requested, "", true
}
