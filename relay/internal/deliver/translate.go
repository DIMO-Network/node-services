// Package deliver turns DIS's decoded topics into signed events and gets them to
// one node each.
package deliver

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/schema"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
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

	// token and at are the record's vehicle and when it was produced: what the
	// routes are asked again at every send.
	token uint64
	at    time.Time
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
func Translate(defs map[string]*schema.SignalInfo, relayDID, vehicleDID string, record []byte) (provenance.Header, []byte, error) {
	var hdr cloudevent.CloudEventHeader
	if err := json.Unmarshal(record, &hdr); err != nil {
		return provenance.Header{}, nil, err
	}
	h := provenance.Header{
		ID: eventID(hdr), Source: relayDID, Producer: producerLabel(hdr.Producer), Subject: vehicleDID,
		Time: hdr.Time.UTC(), DataVersion: DataVersion, DataContentType: "application/json",
	}
	var data any
	switch hdr.Type {
	case cloudevent.TypeSignals:
		var ce vss.SignalCloudEvent
		if err := json.Unmarshal(record, &ce); err != nil {
			return h, nil, err
		}
		out := make([]signalOut, 0, len(ce.Data.Signals))
		for _, s := range ce.Data.Signals {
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
			out = append(out, o)
		}
		if len(out) == 0 {
			return h, nil, errNothing
		}
		h.Type, data = cloudevent.TypeStatus, map[string]any{"signals": out}
	case cloudevent.TypeEvents:
		var ce vss.EventCloudEvent
		if err := json.Unmarshal(record, &ce); err != nil {
			return h, nil, err
		}
		h.Type, data = cloudevent.TypeEvents, map[string]any{"events": ce.Data.Events}
	default:
		return h, nil, fmt.Errorf("unexpected type %q", hdr.Type)
	}
	b, err := json.Marshal(data)
	return h, b, err
}

var errNothing = errors.New("nothing to send")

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
