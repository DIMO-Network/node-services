// Package cachebroadcast carries webhook-config change notifications between
// vt replicas over NATS so the in-memory webhook cache can
// invalidate within milliseconds instead of waiting for the 5-minute poll.
//
// Topology: every CRUD endpoint in the webhook controller calls the cache's
// ScheduleRefresh after a successful DB write, and that calls Notify. The notifier
// publishes an empty JSON object to a single plain NATS subject (no JetStream -
// this is a fan-out cache invalidation, not durable audit). Every replica
// subscribes with no queue group, so every replica receives every event and
// reads all webhooks again, compiling only what changed. Debouncing inside the
// cache collapses bursty CRUD into one rebuild.
//
// A missed notification (transient NATS outage) is bounded by the existing
// periodic poll, which now runs much less frequently (default 5 min). The
// poll is the reconciliation safety net.
package cachebroadcast

import (
	"context"
	"fmt"

	nc "github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

// Subject is the NATS subject used for cache-change notifications. Single
// subject because we want every replica to receive every event - no need to
// shard by webhook ID.
const Subject = "dimo.cache.webhook.changed"

// NATSNotifier publishes to NATS. Best-effort: a publish failure is logged
// and discarded - subscribers will eventually reconcile via the periodic
// poll on the receiving replicas.
type NATSNotifier struct {
	conn *nc.Conn
	log  zerolog.Logger
}

// NewNATSNotifier wraps an existing connection.
func NewNATSNotifier(conn *nc.Conn, log zerolog.Logger) *NATSNotifier {
	return &NATSNotifier{conn: conn, log: log}
}

// Notify publishes the change event. Returns the underlying NATS error so
// the caller can surface it in tests; production callers should log + ignore.
func (n *NATSNotifier) Notify(context.Context) error {
	// A replica of an earlier version drops what isn't JSON.
	if err := n.conn.Publish(Subject, []byte("{}")); err != nil {
		n.log.Warn().Err(err).Msg("cache invalidate publish failed")
		return fmt.Errorf("cachebroadcast publish: %w", err)
	}
	return nil
}

// Refresher is the callback Subscriber invokes on each received notification:
// it reads the webhooks again without re-broadcasting.
type Refresher interface {
	ScheduleRefreshSilent(ctx context.Context)
}

// Subscribe registers a long-lived subscription on Subject. The returned
// *nc.Subscription must be unsubscribed during shutdown.
func Subscribe(conn *nc.Conn, ctx context.Context, r Refresher, log zerolog.Logger) (*nc.Subscription, error) {
	sub, err := conn.Subscribe(Subject, func(*nc.Msg) {
		log.Debug().Msg("cache invalidate received")
		r.ScheduleRefreshSilent(ctx)
	})
	if err != nil {
		return nil, fmt.Errorf("cachebroadcast subscribe: %w", err)
	}
	return sub, nil
}
