package odrl

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
)

// VectorCase is one golden grant: the record, where it lives, and the ODRL
// policy Marshal writes for it.
type VectorCase struct {
	Name   string             `json:"name"`
	URI    string             `json:"uri"`
	Record *delegation.Record `json:"record"`
	ODRL   json.RawMessage    `json:"odrl"`
}

// VectorFile is the content of testdata/vectors/odrl.json. The transactions SDK
// syncs it and checks the policies it writes against it.
type VectorFile struct {
	Version int          `json:"version"`
	Cases   []VectorCase `json:"cases"`
}

const (
	// DIDs of did-ops.json cases: genesis-wallet-only (the granting person),
	// org-genesis (a grantee) and car-genesis-k1-custody (the vehicle).
	vectorPersonDID  = "did:dimo:bzpy22ybsc6kc2rnb2ts5sg5"
	vectorGranteeDID = "did:dimo:jz3u26dfoc6wfi2bf5n3l6md"
	vectorVehicleDID = "did:dimo:kywzyh2cydvybgcx3pevq3hm"
)

// GenerateVectors builds the golden ODRL vectors from delegation.Record through
// Marshal. Everything is fixed, so regeneration is byte-stable.
func GenerateVectors() (VectorFile, error) {
	at := func(s string) *time.Time {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			panic(err)
		}
		return &t
	}
	rec := func(abilities []string, mutate func(*delegation.Record)) delegation.Record {
		r := delegation.Record{
			Type:       delegation.TypeDelegation,
			From:       vectorPersonDID,
			To:         vectorGranteeDID,
			Covers:     delegation.Covers{Vehicle: vectorVehicleDID},
			Abilities:  abilities,
			Validity:   delegation.Window{From: at("2026-01-01T00:00:00Z")},
			Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone},
			CreatedAt:  *at("2026-01-01T00:00:00Z"),
		}
		if mutate != nil {
			mutate(&r)
		}
		return r
	}
	cases := []struct {
		name   string
		rkey   string
		record delegation.Record
	}{
		{"minimal", "3kminimal0001", rec([]string{"telemetry:read"}, nil)},
		{"with-until", "3kuntil000001", rec([]string{"telemetry:read", "location:approximate"}, func(r *delegation.Record) {
			r.Validity.To = at("2027-01-01T00:00:00Z")
		})},
		{"with-purpose-and-client", "3kpurpose0001", rec([]string{"telemetry:read"}, func(r *delegation.Record) {
			r.Purpose = "fleet-insurance"
			r.ClientAllowlist = []string{"0x1111111111111111111111111111111111111111", "0x2222222222222222222222222222222222222222"}
			r.Validity.To = at("2026-07-01T00:00:00Z")
		})},
		{"all-read-abilities", "3kallread0001", rec([]string{
			"telemetry:read", "location:precise", "location:approximate", "events:read", "documents:read", "raw:read",
		}, nil)},
		{"with-event-scope", "3kevents00001", rec([]string{"raw:read", "documents:read"}, func(r *delegation.Record) {
			r.DataWindow.From = at("2026-01-01T00:00:00Z")
			r.Events = &delegation.EventScope{
				Types:   []string{"dimo.attestation", "dimo.document.vehicle.registration"},
				Sources: []string{"did:web:relay.example"},
				IDs:     []string{"3aTqkJ7wW2VZ9cYx5RrP1mNd0Lh", "3aTqkJ7wW2VZ9cYx5RrP1mNd0Li"},
			}
		})},
		{"validity-subsecond", "3ksubsecond01", rec([]string{"telemetry:read"}, func(r *delegation.Record) {
			r.Validity.From = at("2026-03-04T05:06:07.123Z")
			r.Validity.To = at("2026-09-04T05:06:07.123Z")
			r.CreatedAt = *at("2026-03-04T05:06:07.123Z")
		})},
	}
	f := VectorFile{Version: 1}
	for _, c := range cases {
		uri := "at://" + c.record.From + "/" + delegation.TypeDelegation + "/" + c.rkey
		record := c.record
		raw, err := Marshal(&record, uri)
		if err != nil {
			return VectorFile{}, fmt.Errorf("%s: %w", c.name, err)
		}
		f.Cases = append(f.Cases, VectorCase{Name: c.name, URI: uri, Record: &record, ODRL: raw})
	}
	return f, nil
}
