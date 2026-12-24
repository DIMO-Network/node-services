# NATS JetStream Ingest Contract

This document is the contract between **producers** (DIS / device-ingest) and
**vt** for the JetStream-based ingest path. It is what a
producer team needs to publish signals and events that this service will
evaluate against user webhooks.

It applies when vt runs with `NATS_MODE=primary` (Kafka
bridges into NATS) or `NATS_MODE=exclusive` (NATS only, no Kafka).

---

## ⚠️ Webhook receivers MUST dedup on the CloudEvent `id`

This is the single most important thing to know if you build something that
*receives* DIMO webhooks. **The same logical fire can be delivered to your
endpoint more than once**, due to JetStream redelivery, replica races during
cluster events, or in-dispatcher retries on transient network failures. It can
also be delivered not at all: see "Delivery semantics".

The CloudEvent `id`, at the top of the body, is **deterministic**: a hash of
the webhook's ID, the inbound signal/event's CloudEvent ID and the reading's
timestamp. The same logical fire always produces the same `id` regardless of how
many times we deliver it. Two readings have one each, unless they are of the same
signal, in the same message and with the same timestamp: give each reading its own.

`data.webhookId` is not it: that is the webhook, the same in each of its calls.

**Required receiver behavior:**

```
seen = persistent_set()                      // any KV / Redis / DB unique key
on receive(webhook):
  id = webhook.id
  if id in seen:
    return 200                              // already processed; ack and move on
  process(webhook)
  seen.add(id, ttl=24h)                     // TTL > our redelivery window
  return 200
```

`vt_state_cas_conflicts_total{outcome="fallback"}` ticking on
our side is the public symptom that duplicates are reaching your endpoint.
If your endpoint isn't dedup'ing on `id`, your downstream side-effects
WILL execute twice on any meaningful cluster event.

---

## Streams

The service provisions these on startup (idempotent `CreateOrUpdateStream`).
Producers only need to publish to the signal/event subjects; the service owns
the audit and DLQ streams.

| Stream | Subjects | Written by | Read by |
|---|---|---|---|
| `DIMO_SIGNALS` | `dimo.signals.>` | **producer** | triggers-api |
| `DIMO_EVENTS` | `dimo.events.>` | **producer** | triggers-api |
| `DIMO_TRIGGER_AUDIT` | `dimo.trigger.fired.>` | triggers-api | billing/usage |
| `DIMO_TRIGGER_DLQ` | `dimo.dlq.>` | triggers-api | ops (`cmd/triggers-dlq`) |

Stream names and subjects are configurable via `NATS_*` env (see `sample.env`),
but the defaults above are the contract.

### What is kept of a vehicle, and for how long

Deleting a vehicle erases nothing here. What it sent goes by age, so whoever
promises its owner a time has to keep each of these below it:

| Where | What | Setting, default |
|---|---|---|
| `DIMO_SIGNALS`, `DIMO_EVENTS` | every reading and event | `NATS_SIGNALS_MAX_AGE`, `NATS_EVENTS_MAX_AGE`: 24 h |
| `DIMO_TRIGGER_DLQ` | readings and events that couldn't be handled | `NATS_DLQ_MAX_AGE`: 7 days |
| `DIMO_TRIGGER_AUDIT` | each webhook as it was sent, with its value | `NATS_AUDIT_MAX_AGE`: 90 days; 7 on a DIMO node |
| KV `signal_history` | the last value sent to an owner for a signal, and the last event of an event webhook whose condition compares with it | `NATS_SIGNAL_HISTORY_TTL`: 7 days |
| KV `trigger_state` | when a webhook last fired for the vehicle, and nothing it sent | `NATS_TRIGGER_STATE_TTL`: 63 days, at least twice the longest cooldown |
| `DIMO_CONFIG_AUDIT`, the table `vehicle_subscriptions` | which webhook watched the vehicle | `NATS_CONFIG_AUDIT_MAX_AGE`: 90 days; the table until it is unsubscribed |

A record in `trigger_state` that an earlier version wrote has the last event in it.
It is written anew when the webhook fires again, or goes with its age. This version
doesn't read that event, so an event webhook that compares with its last one finds
none the first time after the update.

## Subjects

Cardinality scales with the number of signal/event **names**, not the number
of vehicles. The vehicle identity travels in the payload, never the subject.

```
dimo.signals.<signalName>     e.g. dimo.signals.speed
dimo.events.<eventName>       e.g. dimo.events.harshBraking
```

`<signalName>` / `<eventName>` are the raw VSS names (no `vss.` prefix on the
subject). Characters illegal in NATS tokens (space, `.`, `*`, `>`, control
chars) must be replaced with `_`. The service applies the same sanitization on
its filter side, so a name containing a `.` (e.g. `powertrain.fuelLevel`)
becomes the subject token `powertrain_fuelLevel`.

Publishing one message **per signal** (single-element CloudEvent) is preferred
so consumers can filter precisely. A multi-signal envelope on a single subject
also works — the service unpacks it — but then the subject name is whichever
signal you keyed on, which muddies filtering. Prefer one publish per signal.

## Payload

Standard DIMO CloudEvent, JSON-encoded, exactly as on the Kafka topics today.

- Signals: `vss.SignalCloudEvent` (produced by `vss.PackSignals`)
- Events: `vss.EventCloudEvent` (produced by `vss.PackEvents`)

### Required CloudEvent header fields

| Field | Requirement | Notes |
|---|---|---|
| `subject` | **required** | DID of the vehicle, e.g. `did:dimo:7f3c9a51d2e84b06`. The service matches it, as written, against subscriptions. A bad DID fails the message (→ retried → DLQ). |
| `specversion` | `"1.0"` | |
| `type` | `dimo.signal` / `dimo.event` | |
| `time` | RFC3339 | Used for latency metrics. |
| `producer` | recommended | Surfaced in the webhook payload. |
| `source` | recommended | Surfaced in the webhook payload. |

### Signal data fields (`vss.SignalData`)

| Field | Notes |
|---|---|
| `name` | VSS signal name (e.g. `speed`). Must match the subject token (pre-sanitization). |
| `timestamp` | Signal observation time. |
| `valueNumber` / `valueString` / `valueLocation` | One set per the signal's value type. |

## Delivery semantics

- **At least once from the stream to the queue, not to the endpoint.** The
  service uses durable pull consumers with explicit ack. A handler failure naks
  the message; JetStream redelivers per the backoff ladder up to
  `NATS_MAX_DELIVER` (default 5). The message is acked once its calls are in the
  dispatcher's queue, which is in memory. A shutdown sends what is there first;
  a crash loses it. A call that fails at the endpoint isn't made again either
  (README, "When Deliveries Fail").
- **Several messages can have one CloudEvent ID**: a producer splits the
  readings of one signal that are more than a message holds (NATS takes 1 MiB).
- **After max deliveries**, the message is republished to
  `dimo.dlq.<original-subject>` with headers `X-Original-Subject`,
  `X-Failure-Reason`, `X-Delivered-Count`, then terminated so it stops
  redelivering. Inspect/replay with `cmd/triggers-dlq`.
- **Backpressure** (the webhook's owner has as many calls waiting as it may and the
  message called no other owner's webhook, or the org host or dauth gives
  no answer) is redelivered after 30s, then 75s, 165s and 345s with the default
  `NATS_ACK_WAIT`, with the same limit and the same dead letter after it.
  Messages waiting for a place, or for an org host that fails, are bounded to half of
  `NATS_MAX_ACK_PENDING`, and up to a sixteenth more for each further replica
  when they fill it at the same moment; more are dead-lettered at once. While the org host
  only limits vt (429) or is busy (503 `busy`), redeliveries are spread at random, the first within a
  minute, and past that half vt holds messages for up to two minutes before it
  dead-letters any.
- **A redelivery runs only the webhooks that failed**, on the replica that
  handled the message before. Another replica runs all of them again. A webhook
  that already fired then sends the same `id`, which receivers drop.
  One whose condition compares with the previous value can fire falsely: if a
  later reading was delivered in between, the older one looks like a change
  back. Such a webhook carries the older reading's `timestamp`, so a receiver
  that keeps the latest timestamp per vehicle and signal can tell. A webhook
  that itself failed can fire late in the same way on any replica.
- **The dead letter is not skipped.** If it cannot be written, or vt stops
  during the last delivery, the message comes back up to 10 more times, only to
  be dead-lettered. The consumer's own `MaxDeliver` is therefore
  `NATS_MAX_DELIVER` + 10.
- **Duplicates are possible** (redelivery, and another replica). Webhook evaluation
  is idempotent w.r.t. cooldown: the `trigger_state` KV records the last fire
  per (trigger, vehicle), so a redelivered message inside the cooldown window
  does not re-fire.

## Audit stream (consumers: billing/usage)

Every successful webhook delivery publishes the full webhook CloudEvent
payload to:

```
dimo.trigger.fired.<owner>
```

`<owner>` is the DID of the webhook's owner (e.g. `did:dimo:4c1d…`), with any
`.` written as `_` so it stays one subject token. The
payload `data` carries `webhookId` (== the trigger ID), `assetDid`,
`metricName`, `service`, and the signal/event detail. Aggregate per owner
for usage accounting. Publishes are async/best-effort and must never
be assumed to block delivery — treat the stream as eventually-consistent.

## ID semantics

- **Trigger ID == webhook ID.** The API returns `id` on webhook registration;
  that same value is `triggers.id` in Postgres, the `webhookId` in webhook and
  audit payloads, and the trigger-half of the `trigger_state` KV key
  (`<triggerID>.<assetDID>`).

## Versioning

Payload schema follows `vss` from `github.com/DIMO-Network/model-garage`. A
breaking change to the CloudEvent shape requires coordinating the
model-garage version across producer and this service. The subject layout
(`dimo.signals.<name>`) is independent of payload version and is not expected
to change.
