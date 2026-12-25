package e2e

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
)

// What a node keeps of an event is enough to check the relay's signature later:
// the row in its lake, with nothing known besides, has every field that is signed,
// as it was signed.
func TestStoredSignaturesVerify(t *testing.T) {
	const n = 400
	r := newRig(t)
	c := &cli{t: t, d: r.dimo, home: t.TempDir()}
	person := c.create("--org-host", r.orgHost)
	car := r.connect(c, person, 1)[0]

	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rnd := rand.New(rand.NewPCG(seed, 0))
	var records []*kgo.Record
	for i := range n {
		records = append(records, randomRecord(rnd, i))
	}
	require.NoError(t, r.kafka.ProduceSync(t.Context(), records...).FirstErr())

	k := 0
	for end := time.Now().Add(60 * time.Second); k < n && time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		require.NoError(t, r.lake.QueryRowContext(t.Context(), `SELECT count(DISTINCT id) FROM lake.raw_events WHERE subject = ?`, car).Scan(&k))
	}
	if k < n {
		rec := httptest.NewRecorder()
		r.ops.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		t.Fatalf("%d of %d events arrived\n%s", k, n, rec.Body)
	}

	rows, err := r.lake.QueryContext(t.Context(), `SELECT id, source, producer, subject, type, "time", data_version, data_content_type, extras, data FROM lake.raw_events WHERE subject = ?`, car)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	bad := 0
	for rows.Next() {
		var h provenance.Header
		var extras, data string
		require.NoError(t, rows.Scan(&h.ID, &h.Source, &h.Producer, &h.Subject, &h.Type, &h.Time, &h.DataVersion, &h.DataContentType, &extras, &data))
		var signed struct{ SourceSignature string }
		require.NoError(t, json.Unmarshal([]byte(extras), &signed))
		kids, err := provenance.Verify(t.Context(), provenance.DIDKeys{Directory: r.client}, h, []byte(data), provenance.Signatures{Source: signed.SourceSignature})
		if err != nil {
			if bad++; bad <= 3 {
				t.Errorf("%v\n%+v\n%s", err, h, data)
			}
			continue
		}
		assert.Equal(t, []string{r.relay.DID + "#signing"}, kids)
	}
	require.NoError(t, rows.Err())
	assert.Zero(t, bad, "signatures that don't verify, of %d", n)
}

// randomRecord is an event as DIS may write it: any time, name, text and number.
func randomRecord(rnd *rand.Rand, i int) *kgo.Record {
	key := fmt.Sprintf("did:erc721:137:%s:%d", contract, token)
	at := time.Now().Add(time.Duration(rnd.IntN(int(time.Second))))
	switch rnd.IntN(4) {
	case 0:
		at = at.Truncate(time.Millisecond)
	case 1:
		at = at.Truncate(time.Second)
	case 2:
		at = at.In(time.FixedZone("", (rnd.IntN(26)-12)*3600+1800))
	}
	texts := []string{"", " ", `<a href="x">&amp;</a>`, "Zürich 東京 🚗", "\u2028\u2029\ufeff", "tab\tline\r\nnul\x00\x1f\x7f", `\u003c\\"`, "e\u0301 \u00e9", "\U0010ffff\ufffd"}
	numbers := []float64{0, math.Copysign(0, -1), 1, -1.5, 0.1, 1e20, 1e21, 1e-6, 1e-7, 5e-324, math.MaxFloat64, 1 << 53, 1<<53 + 2, rnd.NormFloat64() * math.Pow(10, float64(rnd.IntN(40)-20))}
	text, number := func() string { return texts[rnd.IntN(len(texts))] }, func() float64 { return numbers[rnd.IntN(len(numbers))] }
	// DIS takes no other characters than these in a producer, and nor does din.
	producers := []string{"did:erc721:137:0x9c94C395cBcBDe662235E0A9d3bB87Ad708561BA:7", "", "imei 1, a/b_c-d.e", "0xAbC", "did:"}
	h := cloudevent.CloudEventHeader{
		SpecVersion: "1.0", ID: fmt.Sprintf("%d %s", i, text()), Source: "0xConnection " + text(), Producer: producers[rnd.IntN(len(producers))],
		Subject: key, Time: at, DataContentType: "application/json", DataVersion: "v1 " + text(),
	}
	if rnd.IntN(2) == 0 {
		h.DataSchema, h.Signature, h.RawEventID, h.Tags, h.Extras = "https://schema.example/"+text(), "0x12", text(), []string{text()}, map[string]any{"x": text(), "n": number(), "grant": "g"}
	}
	r := &kgo.Record{Topic: signals, Key: []byte(key)}
	if rnd.IntN(3) == 0 {
		r.Topic, h.Type = events, cloudevent.TypeEvents
		var evs []vss.Event
		for range 1 + rnd.IntN(3) {
			evs = append(evs, vss.Event{Data: vss.EventData{Name: "behavior." + text(), Timestamp: at.Add(time.Duration(rnd.IntN(int(time.Second)))), DurationNs: rnd.Uint64(), Metadata: text(), Tags: []string{text(), text()}[:rnd.IntN(3)]}})
		}
		r.Value = must(json.Marshal(vss.PackEvents(h, evs)))
		return r
	}
	h.Type = cloudevent.TypeSignals
	sigs := []vss.Signal{{Data: vss.SignalData{Timestamp: at, Name: "speed", ValueNumber: number()}}}
	for range rnd.IntN(4) {
		later := at.Add(time.Duration(rnd.IntN(int(time.Second))))
		sigs = append(sigs,
			vss.Signal{Data: vss.SignalData{Timestamp: later, Name: "powertrainType", ValueString: text()}},
			vss.Signal{Data: vss.SignalData{Timestamp: later, Name: "currentLocationCoordinates", ValueLocation: vss.Location{Latitude: rnd.Float64()*180 - 90, Longitude: number(), HDOP: number()}}})
	}
	r.Value = must(json.Marshal(vss.PackSignals(h, sigs)))
	return r
}
