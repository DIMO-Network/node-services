// Package ingest is what din's connection port and the relays that feed it agree
// on: the bounds of an event's time, and how din says which events of a request
// it refused.
package ingest

import (
	"encoding/json"
	"mime"
	"time"
	"unicode/utf8"
)

// An event's time must lie within [arrival-MaxEventAge, arrival+TimeSkew], by
// the clock of the node it arrives at. These are din's defaults.
const (
	MaxEventAge = 365 * 24 * time.Hour
	TimeSkew    = 5 * time.Minute
)

// A relay's default share of a din: events a second, and at once. Every request
// spends it, refused ones too.
const (
	RelayEventsPerSecond = 500
	RelayEventsBurst     = 2000
)

// How long din remembers that a relay has a grant for a vehicle, and that it has
// none, give or take a tenth. The first is the default of SOURCES_GRANT_TTL.
const (
	GrantMemory   = time.Minute
	RefusalMemory = 10 * time.Second
)

// StoredTime is an event's time as din stores it: UTC, to the millisecond. A
// signature covers the time down to the nanosecond, so one over a finer time can't
// be verified by who reads the event later. Whoever signs cuts the time first.
func StoredTime(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }

// TimeCode is CodeTimeAhead or CodeTimeOld when an event timed at can't be
// taken at now, and "" when it can.
func TimeCode(at, now time.Time) Code { return TimeCodeWithin(at, now, MaxEventAge, TimeSkew) }

// TimeCodeWithin is TimeCode for a din with other bounds.
func TimeCodeWithin(at, now time.Time, age, skew time.Duration) Code {
	switch {
	case at.After(now.Add(skew)):
		return CodeTimeAhead
	case at.Before(now.Add(-age)):
		return CodeTimeOld
	}
	return ""
}

// Code is why din did not take one event. The values are a contract: a relay
// acts on them.
type Code string

// The codes. The first three are about the event as it is; the next is about
// the vehicle; the next two are about the relay that sent it.
const (
	CodeMalformed Code = "malformed"  // its header, subject or type
	CodeTimeAhead Code = "time-ahead" // later than din's clock allows
	CodeTimeOld   Code = "time-old"   // older than din takes
	CodeNoGrant   Code = "no-grant"   // no grant lets the relay write about the vehicle
	CodeSource    Code = "source"     // its source is not the certificate's DID
	CodeSignature Code = "signature"  // a signature is missing or does not verify
	// CodeUnavailable is an event din could not check: the directory or the org
	// host did not answer about it. It may be sent again.
	CodeUnavailable Code = "unavailable"
)

// Refused is one event of a request.
type Refused struct {
	// Index is its place in the request, from 0.
	Index int `json:"index"`
	// ID is its id, cut to MaxID bytes.
	ID   string `json:"id"`
	Code Code   `json:"code"`
}

// RefusalsType is the media type of Refusals. din sends it in place of its plain
// text to a client that asks with exactly this Accept header, under the same
// status and headers.
const RefusalsType = "application/vnd.dimo.refusals+json"

// Refusals is the answer to a request that din refused because of its events.
// din takes all the events of a request or, as here, none: the ones not listed
// were not stored, and may be sent again without the ones that are.
type Refusals struct {
	// Message is the plain text a client that didn't ask gets.
	Message string `json:"message"`
	// Refused are the events din refused, by index. din checks headers and times
	// first, so an event not listed may still be refused, for its signature or its
	// vehicle's grant, when it is sent again without these.
	Refused []Refused `json:"refused"`
	// Truncated says there are more than MaxListed.
	Truncated bool `json:"truncated,omitempty"`
}

// Bounds of an answer. With the first three it stays under the last, which is as
// much of one as a relay reads.
const (
	MaxListed      = 1000
	MaxID          = 128
	maxMessage     = 1024
	MaxAnswerBytes = 1 << 20
)

// Marshal is the answer for refused.
func Marshal(message string, refused []Refused) ([]byte, error) {
	out := Refusals{Message: cut(message, maxMessage), Refused: make([]Refused, 0, min(len(refused), MaxListed))}
	for _, r := range refused {
		if len(out.Refused) == MaxListed {
			out.Truncated = true
			break
		}
		r.ID = cut(r.ID, MaxID)
		out.Refused = append(out.Refused, r)
	}
	return json.Marshal(out)
}

// IsRefusals is whether a Content-Type or Accept header names RefusalsType.
func IsRefusals(header string) bool {
	t, _, err := mime.ParseMediaType(header)
	return err == nil && t == RefusalsType
}

// cut is the first n bytes of s, less a rune that would be split.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// SameID is whether id, as listed, is the id of an event whose id is full.
func SameID(listed, full string) bool { return listed == cut(full, MaxID) }
