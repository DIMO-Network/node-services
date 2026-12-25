// Package split externalizes large CloudEvent `data` payloads: when a
// payload exceeds a configured threshold the raw bytes are written to an
// object store and the event is returned with `data` and `data_base64`
// cleared and the blob's object key recorded as DataIndexKey.
package split

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/din/internal/convert"
	"github.com/DIMO-Network/node-services/din/internal/objstore"
	"github.com/DIMO-Network/node-services/din/internal/stream"
)

// Defaults mirror the dis dimo_cloudevent_split processor configuration.
const (
	// DefaultThreshold is the data payload size in bytes above which events
	// are externalized; events at or below it stay inline.
	DefaultThreshold = 1 << 20 // 1 MiB
	// DefaultPrefix is the object key prefix for externalized blobs.
	DefaultPrefix = "cloudevent/blobs/"
	// maxInline is the most bytes that an inline event may take as a message. NATS
	// takes 1 MiB, and counts the message's headers, which have most of the event's
	// header a second time.
	maxInline = 1<<20 - 2*convert.MaxHeaderBytes
)

// ObjectStore persists externalized payload blobs.
type ObjectStore interface {
	PutObject(ctx context.Context, key string, body []byte) error
}

// Splitter externalizes oversized CloudEvent payloads to an ObjectStore.
type Splitter struct {
	store     ObjectStore
	threshold int
	prefix    string
	now       func() time.Time
}

// New returns a Splitter writing blobs to store. A prefix of "" defaults to
// DefaultPrefix; a threshold <= 0 defaults to DefaultThreshold.
func New(store ObjectStore, prefix string, threshold int) *Splitter {
	if prefix == "" {
		prefix = DefaultPrefix
	}
	if threshold <= 0 {
		threshold = DefaultThreshold
	}
	return &Splitter{
		store:     store,
		threshold: threshold,
		prefix:    prefix,
		now:       time.Now,
	}
}

// MaybeSplit returns the event unchanged when its data payload is at or
// below the threshold and fits in a message. Otherwise it uploads the raw payload bytes to the
// object store under the key buildBlobKey derives from the event and returns
// the event with data stripped and DataIndexKey set to the blob key. The
// threshold applies to the decoded `data` payload only, never the header; what
// fits in a message is for the event as it is sent, in base64 if its data is.
//
// An undecodable data_base64 is the sender's fault (convert.ErrValidation); a
// failed upload is objstore.ErrUnavailable, which the sender retries.
func (s *Splitter) MaybeSplit(ctx context.Context, event cloudevent.RawEvent) (cloudevent.StoredEvent, error) {
	if dataPayloadLen(&event) <= s.threshold && fitsInline(&event) {
		return cloudevent.StoredEvent{RawEvent: event}, nil
	}

	raw, err := decodePayload(&event)
	if err != nil {
		return cloudevent.StoredEvent{}, fmt.Errorf("%w: decode data_base64 for event %s: %w", convert.ErrValidation, event.ID, err)
	}

	eventTime := event.Time
	if eventTime.IsZero() {
		// Admission rejects an event without a time; date one that got here
		// anyway by arrival rather than year 1.
		eventTime = s.now()
	}
	key := buildBlobKey(s.prefix, event.Subject, eventTime, stream.MsgID(&event.CloudEventHeader), raw)
	if err := s.store.PutObject(ctx, key, raw); err != nil {
		return cloudevent.StoredEvent{}, fmt.Errorf("%w: put blob %s for event %s: %w", objstore.ErrUnavailable, key, event.ID, err)
	}

	return cloudevent.StoredEvent{
		RawEvent:     cloudevent.RawEvent{CloudEventHeader: event.CloudEventHeader},
		DataIndexKey: key,
	}, nil
}

func fitsInline(ev *cloudevent.RawEvent) bool {
	if len(ev.Data)+len(ev.DataBase64) < maxInline/2 {
		return true // data that isn't JSON is sent in base64, a third longer
	}
	message, err := ev.MarshalJSON()
	return err != nil || len(message) <= maxInline
}

func dataPayloadLen(ev *cloudevent.RawEvent) int {
	if ev.DataBase64 != "" {
		return base64.StdEncoding.DecodedLen(len(ev.DataBase64))
	}
	return len(ev.Data)
}

func decodePayload(ev *cloudevent.RawEvent) ([]byte, error) {
	if ev.DataBase64 != "" {
		return base64.StdEncoding.DecodeString(ev.DataBase64)
	}
	return []byte(ev.Data), nil
}

// buildBlobKey is <prefix><subject>/<yyyy>/<mm>/<dd>/<msgID>-<digest>: dated
// by the event's own time in UTC (not its arrival), msgID the event's JetStream
// dedup ID (stream.MsgID, a hex SHA-256 of the header key), digest the first
// 16 bytes of SHA-256(data) in hex. The same event therefore always maps to the
// same key, so a retry after a lost response or a 503 overwrites its own blob
// instead of leaving an orphan no row references (and erasure never finds).
// The digest keeps a sender that reuses a header with different data from
// overwriting bytes a stored row already points at. Readers (dq, the eraser)
// only check the prefix and fetch the stored key verbatim. For blobs that no row
// names the eraser lists the subject's folder, and compares the dates (BlobDay).
func buildBlobKey(prefix, subject string, eventTime time.Time, msgID string, data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%s%s-%s", BlobDay(prefix, subject, eventTime), msgID, hex.EncodeToString(sum[:16]))
}

// BlobFolder is what the keys of a subject's blobs begin with, and of no other's.
func BlobFolder(prefix, subject string) string {
	return cmp.Or(prefix, DefaultPrefix) + subject + "/"
}

// BlobDay is what the keys of a subject's blobs of one day (UTC) begin with. The keys
// of later days sort after it.
func BlobDay(prefix, subject string, day time.Time) string {
	return BlobFolder(prefix, subject) + day.UTC().Format("2006/01/02/")
}
