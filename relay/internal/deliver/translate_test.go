package deliver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/defaultmodule"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
)

const (
	testRelay    = "did:dimo:abcdefghijklmnopqrstuvwx"
	testContract = "0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF"
)

func header(token string, typ string) cloudevent.CloudEventHeader {
	return cloudevent.CloudEventHeader{
		SpecVersion: "1.0", ID: "evt-1", Source: "0xConnection", Producer: "did:erc721:137:0x9c94C395cBcBDe662235E0A9d3bB87Ad708561BA:7",
		Subject: "did:erc721:137:" + testContract + ":" + token, Time: time.Date(2026, 12, 1, 10, 0, 0, 5000000, time.UTC), Type: typ,
		DataContentType: "application/json", DataVersion: "ruptela/v1",
	}
}

func testKey(t *testing.T) (*ecdsa.PrivateKey, provenance.Signer) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k, provenance.Signer{Key: k, KID: testRelay + "#signing"}
}

// Every signal DIMO defines reaches dq with the value DIS decoded: dq's decoder
// is the default module.
func TestEverySignalSurvivesDQsDecoder(t *testing.T) {
	defs, _, err := defaultmodule.LoadSignalAndEventNameMap()
	require.NoError(t, err)
	require.Greater(t, len(defs), 100)
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var in []vss.Signal
	for name, d := range defs {
		s := vss.Signal{Data: vss.SignalData{Timestamp: at, Name: name}}
		switch d.BaseGoType {
		case "float64":
			s.Data.ValueNumber = 12.25
		case "string":
			s.Data.ValueString = `a "quoted" value <&>`
		case "vss.Location":
			// The default module has no heading, so dq never gets it; it is
			// the one value lost.
			s.Data.ValueLocation = vss.Location{Latitude: 52.5, Longitude: -13.25, HDOP: 1.5, Heading: 0}
		default:
			t.Fatalf("%s has the new type %s: teach Translate about it", name, d.BaseGoType)
		}
		in = append(in, s)
	}
	record, err := json.Marshal(vss.PackSignals(header("42", cloudevent.TypeSignals), in))
	require.NoError(t, err)

	h, data, _, err := Translate(defs, testRelay, "did:dimo:car", time.Time{}, record)
	require.NoError(t, err)
	assert.Equal(t, cloudevent.TypeStatus, h.Type, "dq decodes dimo.status, and never dimo.signals")
	out, err := defaultmodule.SignalConvert(cloudevent.RawEvent{Data: data}, defs)
	require.NoError(t, err)
	require.Len(t, out, len(in))
	got := map[string]vss.SignalData{}
	for _, s := range out {
		got[s.Data.Name] = s.Data
	}
	for _, s := range in {
		assert.Equal(t, s.Data, got[s.Data.Name])
	}
}

func TestTranslate(t *testing.T) {
	defs, _, err := defaultmodule.LoadSignalAndEventNameMap()
	require.NoError(t, err)
	signals := func(h cloudevent.CloudEventHeader, names ...string) []byte {
		var in []vss.Signal
		for _, n := range names {
			in = append(in, vss.Signal{Data: vss.SignalData{Timestamp: h.Time, Name: n, ValueNumber: 1}})
		}
		b, err := json.Marshal(vss.PackSignals(h, in))
		require.NoError(t, err)
		return b
	}
	hdr := header("42", cloudevent.TypeSignals)
	h, data, _, err := Translate(defs, testRelay, "did:dimo:car", time.Time{}, signals(hdr, "speed", "notASignal"))
	require.NoError(t, err)
	assert.Equal(t, "did:dimo:car", h.Subject)
	assert.Equal(t, testRelay, h.Source)
	assert.Equal(t, "erc721:137:0x9c94C395cBcBDe662235E0A9d3bB87Ad708561BA:7", h.Producer, "a DID producer would have to sign")
	assert.Equal(t, DataVersion, h.DataVersion)
	assert.JSONEq(t, `{"signals":[{"name":"speed","timestamp":"2026-12-01T10:00:00.005Z","value":1}]}`, string(data))

	fine := hdr
	fine.Time = fine.Time.Add(123_456).In(time.FixedZone("", 3600))
	cut, data, _, err := Translate(defs, testRelay, "did:dimo:car", time.Time{}, signals(fine, "speed"))
	require.NoError(t, err)
	assert.Equal(t, hdr.Time, cut.Time, "signed as din stores it: UTC, to the millisecond")
	assert.Contains(t, string(data), `"2026-12-01T11:00:00.005123456+01:00"`, "a reading keeps its own time")

	again, _, _, err := Translate(defs, testRelay, "did:dimo:car", time.Time{}, signals(hdr, "speed"))
	require.NoError(t, err)
	assert.Equal(t, h.ID, again.ID, "a resend has the same id")
	other := hdr
	other.Source = "0xAnotherConnection"
	fromOther, _, _, err := Translate(defs, testRelay, "did:dimo:car", time.Time{}, signals(other, "speed"))
	require.NoError(t, err)
	assert.NotEqual(t, h.ID, fromOther.ID, "two connections may use one id")

	_, _, _, err = Translate(defs, testRelay, "did:dimo:car", time.Time{}, signals(hdr, "notASignal"))
	assert.ErrorIs(t, err, errNothing)

	for _, p := range []string{"", "did:", "did:did:dimo:x", "imei"} {
		assert.NotRegexp(t, "^(did:|$)", producerLabel(p), p)
	}

	eh := header("42", cloudevent.TypeEvents)
	record, err := json.Marshal(vss.PackEvents(eh, []vss.Event{{Data: vss.EventData{Name: "behavior.harshBraking", Timestamp: eh.Time, DurationNs: 3, Metadata: `{"a":1}`, Tags: []string{"x"}}}}))
	require.NoError(t, err)
	h, data, _, err = Translate(defs, testRelay, "did:dimo:car", time.Time{}, record)
	require.NoError(t, err)
	assert.Equal(t, cloudevent.TypeEvents, h.Type)
	var ev defaultmodule.EventsData
	require.NoError(t, json.Unmarshal(data, &ev))
	assert.Equal(t, []defaultmodule.Event{{Name: "behavior.harshBraking", Timestamp: eh.Time, DurationNs: 3, Metadata: `{"a":1}`, Tags: []string{"x"}}}, ev.Events)

	for _, bad := range []string{`{`, `{"type":"dimo.fingerprint"}`, `[]`} {
		_, _, _, err := Translate(defs, testRelay, "did:dimo:car", time.Time{}, []byte(bad))
		assert.Error(t, err, bad)
	}
}

type oneKey struct{ k *didkey.PublicKey }

func (o oneKey) Key(context.Context, string) (*didkey.PublicKey, error) { return o.k, nil }

// The signature must hold over the exact bytes a node reads back out of the
// event. din's own admission of these events is relay/e2e's to show.
func TestNewEvent_Verifies(t *testing.T) {
	key, signer := testKey(t)
	pub, err := didkey.FromECDSA(&key.PublicKey)
	require.NoError(t, err)
	h := provenance.Header{ID: "i", Source: testRelay, Producer: "p<&>", Subject: "did:dimo:car", Type: cloudevent.TypeStatus,
		Time: time.Date(2026, 12, 1, 10, 0, 0, 5, time.UTC), DataVersion: DataVersion, DataContentType: "application/json"}
	ev, err := NewEvent(signer, h, []byte(`{"signals": [ ]}`))
	require.NoError(t, err)
	var sig string
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(ev.JSON, &fields))
	require.NoError(t, json.Unmarshal(fields["sourcesignature"], &sig))
	assert.Equal(t, `{"signals": [ ]}`, string(fields["data"]))
	var hdr struct {
		ID, Source, Producer, Subject, Type, DataVersion, DataContentType string
		Time                                                              time.Time
	}
	require.NoError(t, json.Unmarshal(ev.JSON, &hdr))
	_, err = provenance.Verify(t.Context(), oneKey{pub}, provenance.Header{
		ID: hdr.ID, Source: hdr.Source, Producer: hdr.Producer, Subject: hdr.Subject, Type: hdr.Type, Time: hdr.Time,
		DataVersion: hdr.DataVersion, DataContentType: hdr.DataContentType,
	}, fields["data"], provenance.Signatures{Source: sig})
	assert.NoError(t, err)
}
