package split

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/convert"
	"github.com/DIMO-Network/node-services/din/internal/objstore"
	"github.com/DIMO-Network/node-services/din/internal/stream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeStore records PutObject calls and optionally fails them.
type fakeStore struct {
	puts map[string][]byte
	err  error
}

func newFakeStore() *fakeStore {
	return &fakeStore{puts: map[string][]byte{}}
}

func (f *fakeStore) PutObject(_ context.Context, key string, body []byte) error {
	if f.err != nil {
		return f.err
	}
	f.puts[key] = bytes.Clone(body)
	return nil
}

func newTestSplitter(store ObjectStore, threshold int) *Splitter {
	s := New(store, "cloudevent/blobs/", threshold)
	s.now = func() time.Time { return time.Date(2024, 6, 15, 10, 0, 0, 0, time.UTC) }
	return s
}

func makeJSONEvent(id, subject string, payloadSize int) cloudevent.RawEvent {
	return cloudevent.RawEvent{
		CloudEventHeader: cloudevent.CloudEventHeader{
			SpecVersion:     "1.0",
			ID:              id,
			Source:          "0xSource",
			Subject:         subject,
			Producer:        "did:nft:137:0xProd:1",
			Time:            time.Date(2024, 6, 15, 10, 0, 0, 0, time.UTC),
			Type:            "dimo.attestation",
			DataContentType: "application/json",
		},
		Data: json.RawMessage(`{"padding":"` + strings.Repeat("x", payloadSize) + `"}`),
	}
}

func makeBase64Event(id, subject, contentType string, raw []byte) cloudevent.RawEvent {
	return cloudevent.RawEvent{
		CloudEventHeader: cloudevent.CloudEventHeader{
			SpecVersion:     "1.0",
			ID:              id,
			Source:          "0xSource",
			Subject:         subject,
			Producer:        "did:nft:137:0xProd:1",
			Time:            time.Date(2024, 6, 15, 10, 0, 0, 0, time.UTC),
			Type:            "dimo.attestation",
			DataContentType: contentType,
		},
		DataBase64: base64.StdEncoding.EncodeToString(raw),
	}
}

func TestMaybeSplit_SmallEventPassesThrough(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	splitter := newTestSplitter(store, 1024)

	ev := makeJSONEvent("small-1", "did:erc721:1:0xV:1", 64)
	got, err := splitter.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)

	assert.Empty(t, got.DataIndexKey, "small event should not get a data index key")
	assert.Equal(t, ev, got.RawEvent, "small event must pass through unchanged")
	assert.Empty(t, store.puts, "no blob should be written")
}

func TestMaybeSplit_BigJSONEventSplits(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	splitter := newTestSplitter(store, 1024)

	subject := "did:erc721:1:0xV:99"
	ev := makeJSONEvent("big-1", subject, 4096)
	got, err := splitter.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)

	require.NotEmpty(t, got.DataIndexKey)
	assert.True(t, strings.HasPrefix(got.DataIndexKey, "cloudevent/blobs/"+subject+"/"),
		"key %q must start with prefix and subject", got.DataIndexKey)

	// Key pattern: <prefix><subject>/<year>/<month>/<day>/<msgid>-<digest>
	keyPattern := regexp.MustCompile(
		`^cloudevent/blobs/` + regexp.QuoteMeta(subject) + `/2024/06/15/[0-9a-f]{64}-[0-9a-f]{32}$`)
	assert.Regexp(t, keyPattern, got.DataIndexKey)

	assert.Empty(t, got.Data, "stripped event should have empty data")
	assert.Empty(t, got.DataBase64)
	assert.Equal(t, ev.CloudEventHeader, got.CloudEventHeader, "header should be preserved")

	blob, ok := store.puts[got.DataIndexKey]
	require.True(t, ok, "blob must be stored under the data index key")
	var dataObj map[string]any
	require.NoError(t, json.Unmarshal(blob, &dataObj))
	assert.Contains(t, dataObj, "padding")
}

func TestMaybeSplit_BigBase64EventSplitsAndDecodes(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	splitter := newTestSplitter(store, 1024)

	raw := bytes.Repeat([]byte{0x00, 0x01, 0x7f, 0x80, 0xff}, 1024)
	subject := "did:erc721:1:0xV:99"
	ev := makeBase64Event("img-1", subject, "image/jpeg", raw)

	got, err := splitter.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)
	require.NotEmpty(t, got.DataIndexKey)

	assert.Equal(t, raw, store.puts[got.DataIndexKey], "blob payload should be decoded raw bytes")
	assert.Empty(t, got.Data)
	assert.Empty(t, got.DataBase64, "stripped event must drop data_base64")
}

func TestMaybeSplit_ThresholdIsDataOnly(t *testing.T) {
	t.Parallel()
	// Threshold 1024 bytes against the data field. A header that pushes the
	// whole message over 1024 should NOT trigger a split if the data itself
	// is small.
	store := newFakeStore()
	splitter := newTestSplitter(store, 1024)

	ev := cloudevent.RawEvent{
		CloudEventHeader: cloudevent.CloudEventHeader{
			SpecVersion: "1.0",
			ID:          "small-data",
			Source:      "0xSource",
			Subject:     "did:erc721:1:0xV:1",
			Producer:    "did:nft:137:0xProd:1",
			Time:        time.Date(2024, 6, 15, 10, 0, 0, 0, time.UTC),
			Type:        "dimo.attestation",
			Tags:        []string{strings.Repeat("a", 800), strings.Repeat("b", 800)},
		},
		Data: json.RawMessage(`{"k":"v"}`),
	}
	b, err := json.Marshal(ev)
	require.NoError(t, err)
	require.Greater(t, len(b), 1024, "test setup: full message must exceed threshold")

	got, err := splitter.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)
	assert.Empty(t, got.DataIndexKey, "small data should not split even when header is big")
	assert.Empty(t, store.puts)
}

func TestMaybeSplit_ExactThresholdStaysInline(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	splitter := newTestSplitter(store, 64)

	ev := makeJSONEvent("edge-1", "did:erc721:1:0xV:1", 0)
	ev.Data = json.RawMessage(strings.Repeat("x", 64)) // exactly the threshold
	got, err := splitter.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)
	assert.Empty(t, got.DataIndexKey, "events at the threshold stay inline")
}

func TestMaybeSplit_StoreErrorPropagates(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	store.err = errors.New("bucket on fire")
	splitter := newTestSplitter(store, 1024)

	ev := makeJSONEvent("big-err", "did:erc721:1:0xV:1", 4096)
	_, err := splitter.MaybeSplit(context.Background(), ev)
	require.Error(t, err)
	assert.ErrorIs(t, err, store.err)
	assert.ErrorIs(t, err, objstore.ErrUnavailable, "a put failure is a retryable storage failure")
	assert.Contains(t, err.Error(), "big-err", "error should reference the event id")
}

func TestMaybeSplit_InvalidBase64Errors(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	splitter := newTestSplitter(store, 16)

	ev := makeBase64Event("bad-b64", "did:erc721:1:0xV:1", "image/jpeg", bytes.Repeat([]byte{0xab}, 64))
	ev.DataBase64 = "!!!not-base64!!!" + strings.Repeat("A", 64)

	_, err := splitter.MaybeSplit(context.Background(), ev)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decode data_base64")
	assert.ErrorIs(t, err, convert.ErrValidation, "undecodable data_base64 is the sender's fault")
	assert.NotErrorIs(t, err, objstore.ErrUnavailable)
	assert.Empty(t, store.puts)
}

// A retry of the same event (a lost response, a 503 after the upload) lands on
// the same key, overwriting its own blob instead of orphaning a second one,
// whenever it arrives.
func TestMaybeSplit_SameEventSameKey(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	ev := makeJSONEvent("retry-1", "did:erc721:1:0xV:3", 4096)

	first := newTestSplitter(store, 1024)
	a, err := first.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)

	second := newTestSplitter(store, 1024)
	second.now = func() time.Time { return time.Date(2024, 6, 16, 3, 0, 0, 0, time.UTC) } // retried the next day
	b, err := second.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)

	assert.Equal(t, a.DataIndexKey, b.DataIndexKey)
	assert.Len(t, store.puts, 1, "the retry overwrites, it does not add a blob")
}

// A sender that reuses an event's header with different data gets a different
// key, so it never overwrites the bytes a stored row points at.
func TestMaybeSplit_DifferentDataDifferentKey(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	splitter := newTestSplitter(store, 1024)

	ev := makeJSONEvent("reused", "did:erc721:1:0xV:3", 4096)
	a, err := splitter.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)
	ev.Data = json.RawMessage(`{"padding":"` + strings.Repeat("y", 4096) + `"}`)
	b, err := splitter.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)

	assert.NotEqual(t, a.DataIndexKey, b.DataIndexKey)
	assert.Len(t, store.puts, 2)
}

// The key is <prefix><subject>/<event date>/<MsgID>-<sha256(data)[:16] hex>,
// dated by the event's time (in UTC), not its arrival.
func TestMaybeSplit_KeyDatedByEventTime(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	splitter := newTestSplitter(store, 1024) // now = 2024-06-15

	ev := makeJSONEvent("old-1", "did:erc721:1:0xV:4", 4096)
	ev.Time = time.Date(2024, 2, 3, 23, 30, 0, 0, time.FixedZone("UTC-2", -2*3600)) // 2024-02-04 01:30 UTC
	got, err := splitter.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)

	sum := sha256.Sum256(ev.Data)
	want := "cloudevent/blobs/did:erc721:1:0xV:4/2024/02/04/" +
		stream.MsgID(&ev.CloudEventHeader) + "-" + hex.EncodeToString(sum[:16])
	assert.Equal(t, want, got.DataIndexKey)
}

// An event without a time (never admitted that way, but not this package's
// promise) is dated by arrival rather than year 1.
func TestMaybeSplit_ZeroTimeDatedByNow(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	splitter := newTestSplitter(store, 1024)

	ev := makeJSONEvent("no-time", "did:erc721:1:0xV:5", 4096)
	ev.Time = time.Time{}
	got, err := splitter.MaybeSplit(context.Background(), ev)
	require.NoError(t, err)
	assert.Contains(t, got.DataIndexKey, "/2024/06/15/")
}

func TestMaybeSplit_UniqueKeysPerCall(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	splitter := newTestSplitter(store, 1024)

	subject := "did:erc721:1:0xV:7"
	keys := map[string]struct{}{}
	for i := range 5 {
		ev := makeJSONEvent(fmt.Sprintf("big-%d", i), subject, 4096)
		got, err := splitter.MaybeSplit(context.Background(), ev)
		require.NoError(t, err)
		keys[got.DataIndexKey] = struct{}{}
	}
	assert.Len(t, keys, 5, "every distinct event gets its own blob key")
}

func TestNew_Defaults(t *testing.T) {
	t.Parallel()
	s := New(newFakeStore(), "", 0)
	assert.Equal(t, DefaultPrefix, s.prefix)
	assert.Equal(t, DefaultThreshold, s.threshold)
}
