# vt Operations Runbook

Operator-facing procedures. Read top to bottom in an incident.

---

## Health quick check

```
GET /health
```

Returns 200 when Postgres answers, the connection to NATS is up and every
configured stream (`DIMO_SIGNALS`, `DIMO_EVENTS`, `DIMO_TRIGGER_AUDIT`,
`DIMO_TRIGGER_DLQ`) returns a valid `Info` with a leader. Returns 503 when any
of those probes fails. The answer doesn't say which, because it is public: the
log line `health check: not ready` names each one.

If 503 and the log names a stream: check `nats stream report` against the cluster; usually a node lost
quorum or a stream lost a replica.

---

## Metric surfaces

Prometheus namespace: `vt`.

| Metric | Use |
|---|---|
| `vt_nats_publish_total{stream, outcome}` | Per-stream publish health (`ok` / `error`). |
| `vt_nats_consume_total{stream, outcome}` | Consume outcomes (`ack`, `nak`, `dlq`). `dlq`: messages that vt gave up on, because an owner's queue was full, the org host didn't answer, or they can't be read. The series begins with the first one, so `increase()` doesn't count a first burst. `triggers-dlq get` shows the reason. |
| `vt_nats_eval_latency_seconds{stream, outcome}` | Histogram, JetStream timestamp to handler return. SLO surface. |
| `vt_state_cas_conflicts_total{bucket, outcome}` | Concurrent writers on the same `(trigger, vehicle)`. `retry` = resolved on retry; `fallback` = persistent, ended in unconditional Put. A steady non-zero rate means duplicate webhook fires are happening; receivers must dedup via the deterministic CloudEvent ID. |
| `vt_condition_over_cost_total{service}` | Conditions that stopped at the cost limit for a reading, and so count as not met. The webhook stays `enabled` and its owner sees nothing: the log line `failed to process webhook` with `actual cost limit exceeded` has its `trigger_id`. Its condition has to get shorter, or look at less of a long `metadata`. |
| `vt_dispatcher_queue_full_total`, `vt_dispatcher_over_share_dropped_total` | Calls that found no place in the queue because their owner had as many waiting as it may, and those of them that were dropped; the messages of the others are delivered again. See "An owner's queue is full". |
| `vt_state_decode_errors_total{bucket}` | KV record JSON decode failures. Non-zero = schema mismatch or corruption. |
| `vt_access_cache_total{outcome}` | Outcomes of the cache in front of the org host's `/authorize` (`hit`, `miss`, `error`, `negative_set`, `negative_hit`). Spikes in `miss` at autoscale events are expected. Answers live for `GRANT_CACHE_TTL` (1m), far shorter than the 15m of the token-exchange cache this replaced, so expect a lower steady-state hit rate than the old > 90%; the new baseline has not been measured. Sustained `error` means the org host or dauth is not answering: nothing is delivered while it lasts. |
| `vt_tagindex_refresh_total{outcome}` | Answers to asking the org host for the vehicles of a tag that webhooks are subscribed to, every `TAG_MEMBERS_REFRESH` (1m) on each replica (`ok`, `refused`, `unavailable`). `refused` is a grant that is revoked or gone: the subscription stays and covers no vehicle. Sustained `unavailable` means the org host is not answering: the tags keep the vehicles they had, so vehicles that joined since wait, and each reading is still checked. The log line `the org host gave no answer about the members of subscribed tags` comes once a minute meanwhile. |
| `vt_tagindex_members`, `vt_tagindex_subscriptions` | Vehicles that a webhook covers through a tag on this replica, and the distinct (owner, tag, grant, abilities) it asks the org host about at each refresh: one request for every 100 vehicles of each. |

---

## Inspection tools

| Tool | Use |
|---|---|
| `triggers-state list / get / dump / watch` | Per-(trigger, vehicle) cooldown KV (`trigger_state` bucket). |
| `triggers-dlq list / get / replay / purge` | Dead-letter stream. Use `replay --all` after fixing the upstream cause; messages re-enter the normal evaluation path. |
| `triggers-bench` | Standalone load + latency probe. Useful for capacity tests on a fresh cluster. |

---

## Daily JetStream backup (Helm)

> The CronJob described here was part of vt's Helm chart, which was removed when vt was
> imported into this repository. Nothing in this repository runs the backup now. The
> templates are in history: `git show f76652d^:vt/charts/vt/templates/backup-cronjob.yaml`
> and `backup-script-configmap.yaml` beside it. The restore steps below still apply to a
> backup made that way.

In the chart, it was set in `values.yaml`:

```yaml
backup:
  enabled: true
  schedule: "0 6 * * *"
  image: <internal-image-with-nats-and-aws-cli>
  s3Bucket: my-backup-bucket
  s3Prefix: vt/jetstream
```

The CronJob runs `nats stream backup` for each stream and KV bucket, tarballs
the result, and uploads to `s3://<bucket>/<prefix>/vt-backup-<ts>.tar.gz`.

`natsio/nats-box` does not include the AWS CLI. For S3 uploads in prod,
bake an image that includes both and set `backup.image`.

---

## Restore from backup

Restoring is destructive: it deletes the existing stream/KV and re-creates
from the snapshot. Make sure traffic is paused first (scale the service to
0 replicas) so the consumer isn't fighting the restore.

```sh
# 1. Pull the tarball
aws s3 cp s3://my-backup-bucket/vt/jetstream/vt-backup-<ts>.tar.gz .
tar -xzf vt-backup-<ts>.tar.gz
cd backup-<ts>

# 2. Restore each stream
for d in stream-*; do
  name="${d#stream-}"
  nats stream restore --force "$name" "$d"
done

# 3. Restore each KV (stored as KV_<bucket>)
for d in kv-*; do
  name="${d#kv-}"
  nats stream restore --force "KV_${name}" "$d"
done

# 4. Scale the service back up
kubectl scale deployment vt --replicas=<N>
```

Verify with `/health` and `triggers-state dump` / `triggers-dlq list`.

---

## Encrypting the signing secrets

vt signs each call of a webhook with a secret that is in its database. With
`SIGNING_SECRET_KEY_HEX` (64 hex characters, as from `openssl rand -hex 32`) it
stores these secrets encrypted. The setting is optional. Without it whoever can
read the database or a backup of it can sign calls as vt.

- **Setting it** changes nothing for the webhooks that are there: their secrets
  stay stored as they are, and calls are signed as before. A secret is encrypted
  when its owner rotates it, and those of new webhooks are from the start. While
  replicas without the key still run, their calls of such a webhook are unsigned.
- **Update first, set the key afterwards.** A version of vt from before this section
  signs with the encrypted text, so its calls look forged, and with the key it sends
  those of the older webhooks unsigned. A receiver that refuses them gets its
  webhook switched off after 5. For the same reason don't go back to such a version
  once the key is set.
- **Once set it has to stay**, and be kept where the backups of the database are not.
  With another key, or without one, vt doesn't start while a webhook has an
  encrypted secret, and says how many can't be read. Give it the old key again.
- **There is no change of key.** If it is lost, set `signing_secret` to NULL in the
  table `triggers` where it is longer than 64 characters. Those webhooks send
  unsigned calls until their owners ask for a new secret with `rotate-secret`.
- The migration that made room for encrypted secrets can't be undone while there are any.

---

## Common incidents

### Webhook deliveries silently failing

1. Is the webhook on? After `MAX_WEBHOOK_FAILURE_COUNT` failed deliveries in a
   row it is `failed` and stays off until its owner sends
   `PUT /v1/webhooks/{webhookId}` with `{"status":"enabled"}` (README, "When
   Deliveries Fail"): `SELECT id, status, failure_count FROM triggers`. The log
   says `webhook delivery failed` with the reason, then `webhook disabled due to
   excessive failures`.
2. Calls that a receiver refused are gone: they aren't in the dead-letter
   stream, and nothing sends them again. So are those that vt didn't send because
   the endpoint had just given no answer five times
   (`vt_dispatcher_delivery_total{outcome="not_tried"}`, and `webhook call dropped`
   in the log): they don't count as failed deliveries.
3. The dead-letter stream has readings for which an owner's queue was full (below),
   and those that vt couldn't evaluate, such as while
   the org host didn't answer. Check `vt_nats_consume_total{outcome="dlq"}`,
   then `triggers-dlq list`, and `triggers-dlq get <seq>` for one record.
4. If the cause is mended, `triggers-dlq replay --all`. If it looks like our
   parsing, log into a pod and inspect the body.

### vt was killed

`OOMKilled`, a machine that is gone, or a stop that took longer than the pod's grace
period: the calls that waited in memory are lost, at most `vt_dispatcher_queue_depth`
of the pod before it, and those under way. Their messages were acked, so neither
JetStream nor the dead-letter stream has them, and no counter shows it. The readings are
in the node's query service: tell the owners whose endpoints are slow from when to when,
as theirs were the ones that waited. A normal stop loses nothing if the grace period is
long enough for the queue: with 32 workers and an endpoint that takes a second, 4,096
calls need over two minutes.

### An owner's queue is full

`vt_dispatcher_queue_full_total` rises. An owner (DID) alone can have
`NATS_DISPATCHER_WORKERS` calls under way (32) and `NATS_DISPATCHER_QUEUE_SIZE`
waiting (4,096), in each replica. Each may have three times what is free, so with
more owners in the queue it is less: about 2,340 waiting for each of two, 530 for
each of ten. The usual cause is one customer's endpoint that answers slowly or not
at all; other owners' webhooks go on. With a good endpoint it is a burst, such as
the readings that waited while vt or the node was away: at 100 ms a call, 32 workers
make about 320 a second.

1. Whose is it? The log lines `webhook delivery failed` have the `triggerId`:
   `SELECT owner_did, target_uri, status FROM vt.triggers WHERE id = '...'`. An
   endpoint that is slow and still answers 2xx leaves no such line: look at
   `vt_dispatcher_delivery_latency_seconds`, and for the owner with the most calls in
   `DIMO_TRIGGER_AUDIT`.
2. What is lost? `vt_dispatcher_over_share_dropped_total` counts the calls that are
   dropped for good. The other messages are delivered to vt again, and go to the
   dead-letter stream after `NATS_MAX_DELIVER` tries, or at once while more than half of
   `NATS_MAX_ACK_PENDING` (2,500) are waiting: `triggers-dlq replay` sends them again
   once the endpoint keeps up.
3. More workers or a longer queue help only if the endpoint is good and there are
   simply many calls. They cost memory, and a longer queue makes the calls later. The
   customer's endpoint should answer first and work afterwards (README, "When
   Deliveries Fail").

### CAS conflict counter rising

This means two replicas are racing on the same `(trigger, vehicle)`. The
state store is still correct (last write wins) but webhooks are firing
twice. Receivers should dedup on the CloudEvent ID. If they can't, see
PROD_HARDENING.md P1 "decouple webhook delivery from eval" - that's the
fix.

### Access cache hit rate drops

`vt_access_cache_total{outcome=miss}` rate spikes
typically happen at autoscale-up (cold caches on new pods). Sustained drop
in hit rate means either:

- `GRANT_CACHE_TTL` was lowered, or readings per (owner, vehicle) arrive less often than it
- subscriptions ballooned → more distinct (owner, vehicle) pairs to ask about

Tune `GRANT_CACHE_TTL` if needed: longer means fewer org host calls and a longer wait before a revoked grant stops delivering.

### Latency histogram p99 climbs

Buckets are 1ms-30s. p99 > 100ms typically means slow webhook receivers
(HTTP dispatch is in-line). Mitigate: get receiver to fix; or build the P1
async dispatcher.

### NATS cluster lost a node

`/health` returns 503, and the log line `health check: not ready` names the
failed stream. JetStream auto-recovers when the node returns. If permanent: rebalance replicas with `nats stream
edit --replicas`.

---

## Updating from a version with one previous value for all owners

That version kept the last value of a signal once for everybody, in
`signal_history` under `<vehicle>.<signal>`; now each owner has its own, under
`<vehicle>.owner.<hash>.<signal>`. Nothing has to be done, and in the first minutes:

- Every condition that uses a `previous` variable starts without one, as a new webhook
  does: it can call once more for each owner, vehicle and signal.
- The `id` of a call is made in another way. A reading that is delivered again across
  the update has a new one, so a receiver that drops what it has seen takes that
  reading twice.
- The old records are not read, and go after `NATS_SIGNAL_HISTORY_TTL` (7 days).

---

## Cutover procedure

Documented in PROD_HARDENING.md under "Cutover gates". Summary:

- merge with `NATS_MODE=off`
- enable in dev (`NATS_MODE=primary`)
- soak 1 week
- enable in staging
- enable in prod
- once DIS publishes natively, flip to `NATS_MODE=exclusive`
- after exclusive is clean in prod, remove Kafka deps in a follow-up PR
