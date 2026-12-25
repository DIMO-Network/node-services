package stream

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// SinkConsumer is the durable consumer that stores partition i of n in the lake.
func SinkConsumer(i, n int) string {
	if n <= 1 {
		return "parquet-sink"
	}
	return fmt.Sprintf("parquet-sink-p%03d", i)
}

const resetTimeout = 10 * time.Second

// Replayed is what one partition's sink stores again.
type Replayed struct {
	Stream string
	Events uint64
	Oldest time.Time // when the oldest of them came in; zero without events
}

// Replay sends the sinks back to the first message of each partition. The WAL keeps a
// message for MaxAge, stored or not, so this fills the lake again after its catalog
// went back to an earlier moment. It is for the sinks alone: what the decoded streams'
// consumer has passed on stays passed on.
//
// The server moves the consumer in one step, so din may run meanwhile, and nothing is
// left behind if this is cut off. What a sink holds at that moment it stores twice.
func Replay(ctx context.Context, js jetstream.JetStream, partitions int) ([]Replayed, error) {
	partitions = max(partitions, 1)
	var out []Replayed
	for i := range partitions {
		name, consumer := StreamNameFor(i, partitions), SinkConsumer(i, partitions)
		s, err := js.Stream(ctx, name)
		if err != nil {
			return out, fmt.Errorf("opening stream %s: %w", name, err)
		}
		if _, err := s.Consumer(ctx, consumer); err != nil {
			return out, fmt.Errorf("consumer %s of %s: %w", consumer, name, err)
		}
		// nats.go has no call for this yet. Without a sequence the server goes back to
		// the ack floor only.
		resp, err := js.Conn().Request("$JS.API.CONSUMER.RESET."+name+"."+consumer, []byte(`{"seq":1}`), resetTimeout)
		if err != nil {
			return out, fmt.Errorf("moving consumer %s of %s (a NATS server older than 2.14 can't, and doesn't answer): %w", consumer, name, err)
		}
		var answer struct {
			Error      *jetstream.APIError `json:"error"`
			NumPending uint64              `json:"num_pending"`
		}
		if err := json.Unmarshal(resp.Data, &answer); err != nil {
			return out, fmt.Errorf("moving consumer %s of %s: %w", consumer, name, err)
		}
		if answer.Error != nil {
			return out, fmt.Errorf("moving consumer %s of %s: %w", consumer, name, answer.Error)
		}
		r := Replayed{Stream: name, Events: answer.NumPending}
		if r.Events > 0 {
			info, err := s.Info(ctx)
			if err != nil {
				return out, fmt.Errorf("reading stream %s: %w", name, err)
			}
			r.Oldest = info.State.FirstTime.UTC()
		}
		out = append(out, r)
	}
	return out, nil
}
