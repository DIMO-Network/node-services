// Package deliver turns DIS's decoded topics into signed events and gets them to
// one node each.
package deliver

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/schema"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"github.com/DIMO-Network/node-services/internal/ingest"
)

// Signer signs one event as the relay (provenance.Signer in production).
type Signer interface {
	Sign(h provenance.Header, data []byte) (string, error)
}

// Event is one signed CloudEvent, laid out by hand so nothing re-encodes data.
type Event struct {
	Subject string
	ID      string
	JSON    json.RawMessage

	// token is the vehicle, and oldest the time of the earliest of its readings:
	// what is looked at again at every send.
	token  uint64
	oldest time.Time
	// produced is when its record reached Kafka, and waits when it was first set
	// aside, if it was.
	produced, waits time.Time
	// seq orders events as they came, and part and offset say where from.
	seq    uint64
	part   partition
	offset int64
}

// DataVersion names the default module's format, which dq decodes.
const DataVersion = "default/v1.0"

type signalOut struct {
	Timestamp time.Time `json:"timestamp"`
	Name      string    `json:"name"`
	Value     any       `json:"value"`
}

// Translate turns one record of topic.device.signals or topic.device.events
// into the event a node stores and dq decodes: dimo.status or dimo.events in
// the default format. A dimo.signals event would be stored and never decoded.
//
// Only what was recorded at since or later is translated: a device may upload
// long after a trip, and an earlier trip is not this route's to send. A time that
// is missing doesn't show that, so what has none is left out too. oldest is the
// earliest time of what was kept.
func Translate(defs map[string]*schema.SignalInfo, relayDID, vehicleDID string, since time.Time, record []byte) (h provenance.Header, data []byte, oldest time.Time, err error) {
	var hdr cloudevent.CloudEventHeader
	if err = json.Unmarshal(record, &hdr); err != nil {
		return h, nil, oldest, err
	}
	h = provenance.Header{
		ID: eventID(hdr), Source: relayDID, Producer: producerLabel(hdr.Producer), Subject: vehicleDID,
		// The signature is to hold over what the node stores.
		Time: ingest.StoredTime(hdr.Time), DataVersion: DataVersion, DataContentType: "application/json",
	}
	if hdr.Time.IsZero() {
		return h, nil, oldest, errors.New("the event has no time")
	}
	if hdr.Time.Before(since) {
		return h, nil, oldest, errBefore
	}
	oldest = hdr.Time
	early := func(t time.Time) bool {
		if t.IsZero() || t.Before(since) {
			return true
		}
		if t.Before(oldest) {
			oldest = t
		}
		return false
	}
	var out any
	switch hdr.Type {
	case cloudevent.TypeSignals:
		var ce vss.SignalCloudEvent
		if err := json.Unmarshal(record, &ce); err != nil {
			return h, nil, oldest, err
		}
		signals, before := make([]signalOut, 0, len(ce.Data.Signals)), false
		for _, s := range ce.Data.Signals {
			if early(s.Timestamp) {
				before = true
				continue
			}
			def, ok := defs[s.Name]
			if !ok {
				continue
			}
			o := signalOut{Timestamp: s.Timestamp, Name: s.Name}
			switch def.BaseGoType {
			case "float64":
				o.Value = s.ValueNumber
			case "string":
				o.Value = s.ValueString
			default:
				o.Value = s.ValueLocation
			}
			signals = append(signals, o)
		}
		if len(signals) == 0 && before {
			return h, nil, oldest, errBefore
		}
		if len(signals) == 0 {
			return h, nil, oldest, errNothing
		}
		h.Type, out = cloudevent.TypeStatus, map[string]any{"signals": signals}
	case cloudevent.TypeEvents:
		var ce vss.EventCloudEvent
		if err := json.Unmarshal(record, &ce); err != nil {
			return h, nil, oldest, err
		}
		kept := slices.DeleteFunc(slices.Clone(ce.Data.Events), func(e vss.EventData) bool { return early(e.Timestamp) })
		if len(kept) == 0 && len(ce.Data.Events) > 0 {
			return h, nil, oldest, errBefore
		}
		h.Type, out = cloudevent.TypeEvents, map[string]any{"events": kept}
	default:
		return h, nil, oldest, fmt.Errorf("unexpected type %q", hdr.Type)
	}
	data, err = json.Marshal(out)
	return h, data, oldest, err
}

var (
	errNothing = errors.New("nothing to send")
	errBefore  = errors.New("recorded before the vehicle was connected")
)

// eventID is stable across retries and restarts, and unique across the
// connections whose ids meet under the relay's one source DID.
func eventID(h cloudevent.CloudEventHeader) string {
	sum := sha256.Sum256([]byte(h.Source + "\x00" + h.ID + "\x00" + h.Type))
	return hex.EncodeToString(sum[:16])
}

// producerLabel keeps the device's identity without the "did:" prefix. din
// asks a producer that is a DID for its own signature, and these can't sign.
func producerLabel(p string) string {
	for strings.HasPrefix(p, "did:") {
		p = p[len("did:"):]
	}
	if p == "" {
		return "unknown"
	}
	return p
}

// NewEvent signs data under h.
func NewEvent(s Signer, h provenance.Header, data []byte) (Event, error) {
	jws, err := s.Sign(h, data)
	if err != nil {
		return Event{}, err
	}
	head, err := json.Marshal(map[string]string{
		"specversion": "1.0", "id": h.ID, "source": h.Source, "producer": h.Producer, "subject": h.Subject,
		"type": h.Type, "time": h.Time.UTC().Format(time.RFC3339Nano), "dataversion": h.DataVersion,
		"datacontenttype": h.DataContentType, provenance.SourceSignatureAttr: jws,
	})
	if err != nil {
		return Event{}, err
	}
	b := append(head[:len(head)-1], `,"data":`...)
	b = append(append(b, data...), '}')
	return Event{Subject: h.Subject, ID: h.ID, JSON: b}, nil
}

func subject(record []byte) (string, error) {
	var hdr struct {
		Subject string `json:"subject"`
	}
	err := json.Unmarshal(record, &hdr)
	return hdr.Subject, err
}
