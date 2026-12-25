# din — DIMO Ingest Node

Single Go binary replacing dis + dps + parquet-processor: HTTP ingest (mTLS, plus DPoP-bound v2 documents) → NATS JetStream WAL → [DuckLake](https://ducklake.select) `raw_events` table (partitioned parquet on object storage, tracked by a SQL catalog), with built-in lake maintenance and an optional decoded-stream bridge for vehicle-triggers-api.

## Build

```bash
git clone git@github.com:DIMO-Network/node-services.git
cd node-services && go build ./din/... && go test ./din/...
```

Building needs CGO (the embedded DuckDB): a C/C++ toolchain must be present (`xcode-select --install` on macOS, `build-essential` on Debian). `duckdb-go` ships prebuilt static DuckDB bindings, so nothing else to install.

## Storage layout

Raw events live in a DuckLake: parquet files under `DUCKLAKE_DATA_PATH`, tracked by the catalog database at `DUCKLAKE_CATALOG_DSN`. The catalog is the source of truth — which files exist, which snapshot they belong to, partition/sort metadata. Readers (dq) attach the same catalog read-only; never enumerate the data path directly.

| Setting | Value | Meaning |
|---|---|---|
| `DUCKLAKE_CATALOG_DSN` | `postgres://…` | production: multi-process catalog |
| | `/data/lake/meta.ducklake` | single-node/dev: local file catalog |
| `DUCKLAKE_DATA_PATH` | `s3://bucket/lake/`, `gs://bucket/lake/` or `/data/lake/data` | where parquet lands; **immutable once the catalog exists** (see `DUCKLAKE_OVERRIDE_DATA_PATH`) |

The table is partitioned by `(type, year(time), month(time), day(time))` and sorted by `(subject, time)`. The year/month/day triple is required for a date partition — DuckLake's `day(x)` alone extracts day-of-month (1–31), not a date. Bundles smaller than DuckLake's inlining threshold are stored as catalog rows and materialized to parquet by maintenance.

Blobs (payloads over `DOCUMENT_SIZE_THRESHOLD`, or an event too large for a NATS message, which takes 1 MiB with its headers) keep their own bucket: `BLOB_BUCKET` is an S3 bucket name, a `gs://` GCS bucket, or an absolute local path (filesystem writes are crash-safe: temp file + fsync + atomic rename).

#### Credentials: none stored

- **AWS:** with no `S3_AWS_ACCESS_KEY_ID`, the SDK and DuckDB's `credential_chain` take the pod's IRSA role (web identity).
- **GCP:** a `gs://` `DUCKLAKE_DATA_PATH` / `BLOB_BUCKET` uses Application Default Credentials, i.e. the pod's Workload Identity service account. Blobs go through the native GCS client. DuckDB reaches the lake with a GCS secret holding an OAuth access token (`BEARER_TOKEN`), which din mints from ADC and replaces every minute when it changes, well before the hour-long token expires. No HMAC keys, no `S3_ENDPOINT`. DuckDB deletes files several at a time, and nobody has seen yet whether Google calls one that is gone already an error, as S3 doesn't; if it does, the maintainer takes such files off DuckLake's list and deletes the rest.
- **Moving a GCS lake from HMAC to Workload Identity:** a lake created as `s3://bucket/lake/` (HMAC over the S3 XML API) keeps that path in its catalog. Set `DUCKLAKE_DATA_PATH=gs://bucket/lake/` and `DUCKLAKE_OVERRIDE_DATA_PATH=true` on din and dq together; data files are stored relative to the data path, so the same objects are read under the new scheme. Files registered by absolute `s3://` URL (`din lake-backfill`) are not rewritten and stay unreadable without keys.

### Maintenance

`ducklake_merge_adjacent_files` + snapshot expiry + file cleanup replace the old compactor, manifests, and watermark protocol. Merging preserves the snapshot change feed, so it needs no coordination with readers; the one contract left is `LAKE_SNAPSHOT_RETENTION` (default 72h), which must exceed the slowest consumer's lag.

A merge writes its partition anew, so not every cycle merges everything: small files (under 64 kB, under 1 MB in `raw_events`) go together every cycle, the files of the day so far every four hours, and a finished day (UTC) joins its partition in the first cycles after midnight. Until then a day has a few files for each partition.

A file that was replaced stays for `LAKE_CLEANUP_GRACE` (default `LAKE_SNAPSHOT_RETENTION`, 72h), counted from when it was replaced. So the catalog's database can be restored to any moment of that time. It costs storage: with the decoded tables partitioned by month, about three times the month to date and three days of small files, 13 GB for 500 vehicles with an event a minute at the end of a month, beside 64 GB for a year of their data.

Run **exactly one** maintenance process per catalog:

- single-node: `LAKE_MAINTENANCE_ENABLED=true` in the service (runs every `LAKE_MAINTENANCE_INTERVAL`, default 15m), or
- multi-replica: the chart's `maintenance.enabled` runs a dedicated single-replica Deployment (`din maintain`) — long-lived, so its health gauge `din_lake_oldest_unexpired_snapshot_age_seconds` stays scrapable. Alert when it approaches `LAKE_SNAPSHOT_RETENTION`.

The maintainer deletes files that the catalog doesn't know after `LAKE_ORPHAN_RETENTION`. It looks for them in its first cycle and then once a day, because that lists the whole bucket. If some are older than the catalog itself, its database was probably lost and made anew, and the old one may still be restored: then none are deleted, and `din_lake_orphan_sweep_held` is 1. Alert on that (`DinOrphanSweepHeld`). See [docs/catalog-backup-restore.md](docs/catalog-backup-restore.md).

### Erasure on hard delete

With `ERASE_DIRECTORY_URL` set, the maintenance process tails did-directory's `/export` feed. A tombstone counts only when `/control` confirms `hardDeleted`; a soft delete or an unconfirmed line erases nothing. Progress lives in `meta.din_erasures`, so a restart resumes.

- **What is erased:** the car's final era, meaning raw rows whose envelope `time` is at or after `HardDeletedFrom`. When `HardDeletedFrom` is absent, the car was hard-deleted from genesis and everything under its DID goes. The car's WAL messages go first, then its blobs by the exact keys read from the rows (`data_index_key`), then the rows. A row DELETE only removes rows whose blob key was just deleted (or that have none), so a row that commits mid-pass keeps its blob reachable for the next pass. An event whose row wasn't stored yet when the WAL was purged has left a blob that no row names: the second pass lists the car's folder under `BLOB_PREFIX` and deletes those too.
- **Time bounds:** serving stops at once (org host, dq). Tables, blobs and WAL clear within about 15 minutes: a second pass runs `ERASE_SETTLE` after the first to catch rows the sink still held in memory, and `lake_done_at` waits for a recount of zero. After that, every tick recounts the car's raw rows until it is physically done: rows that land late (a slow sink commit, events admitted after the WAL purge) are deleted again, and if they land after the rewrite, the rewrite runs again. The Parquet bytes go once the rewrite finishes (after dq is done too) and the replaced files age out past snapshot expiry (72h after the last rewrite by default, the longer of `LAKE_SNAPSHOT_RETENTION` and `LAKE_CLEANUP_GRACE`; the release checks don't run before the former).
- **What stays:** data under legacy `did:erc721:` subjects stored before connection-license ingest was retired (not linked to the car's `did:dimo` DID), catalog PITR backups and noncurrent bucket versions until their retention ends, and any copy a grantee already downloaded.
- **Permissions:** the blob bucket role needs `s3:DeleteObject` and `s3:ListBucket` (GCS: object delete and list). Without either no erasure finishes.
- **Alerts:** `DinErasureStalled` fires when a car's raw rows are not verified gone 2h after confirmation (`din_erase_oldest_unsettled_seconds`). `DinErasurePhysicalOverdue` fires when an erasure is not physically done after 80.5h, which is 8.5h more than both default to. `DinErasureFeedFailing` fires when the export feed has kept failing for 1h: a failing line holds the cursor, so every later hard delete waits behind it.
- **A directory restored from a backup** has a head below the stored cursor. The feed is then read again from the start, deletes already recorded are skipped, and `din_erase_feed_went_back_total` counts it. A delete that the directory lost has to be asked for again. If the directory has passed the old cursor before din asks again, din can't tell: clear `meta.din_erase_cursor`, and it reads everything.

`din maintain` refuses `NATS_MODE=embedded` while the eraser is on, because the embedded WAL is reachable only in-process. In single-node mode the in-process maintainer runs the eraser too.

### Consumer progress floor

Retention alone is a soft contract — expire a snapshot a consumer hasn't read and its change feed truncates. To make that safe, a downstream consumer (the dq materializer) reports how far it has consumed, and expiry never drops a snapshot at or past the slowest **live** consumer's cursor. A consumer that stops reporting for longer than `LAKE_CONSUMER_STALENESS` (default 1h) is presumed dead and dropped from the floor, so a crashed consumer can't wedge the lake — the tradeoff is it must rescan if it returns after its snapshots have expired. `din_lake_expiry_floor_binding` goes to 1 when a live consumer is holding expiry back below retention; alert on it.

Progress lives in `meta.din_consumer_progress` — a plain table in the catalog database (the catalog Postgres in prod, a sibling DuckDB file for a local catalog), **not** a DuckLake table. The consumer upserts its cursor after committing each materialization batch:

```sql
-- the consumer holds a write grant on this one table
DELETE FROM meta.din_consumer_progress WHERE consumer = 'dq-materializer';
INSERT INTO meta.din_consumer_progress VALUES ('dq-materializer', :last_snapshot_id, now());
```

With no consumer reporting, expiry falls back to pure time-based retention (current behavior), so this is inert until dq adopts it.

## Ingest (:9443): relays only

The mTLS connection port takes events only from **relays** (did-directory `docs/2026-10-24-sources.md`). A relay is a party with a DID in the directory and a `#signing` key. It sends:

- **Certificate:** a client certificate issued by a CA in `TLS_CA_CERT_FILE` that names the relay's DID as a URI SAN (`URI:did:dimo:…`). That DID is the source. A certificate with no `did:` URI SAN, such as a connection-license certificate with the license address in its CN, is refused with **403** and a message pointing here.
- **Relay list:** with `SOURCES_RELAY_DIDS` set, only those DIDs; any other certificate gets **403** before its body is read. Unset, any relay the client CA certified.
- **Body:** one CloudEvent or a JSON array of them, each with `source` = the certificate's DID, a DID `subject` (the vehicle), a telemetry `type` (`dimo.status`, `dimo.fingerprint`, `dimo.events`, `dimo.signals`, `dimo.raw.status`), and every header field set (`id`, `time`, `specversion`, `datacontenttype`): din fills in nothing, since the header is signed.
- **Signatures:** the source's provenance signature over the header and the exact `data` bytes (and the producer's, when the producer is a DID).
- **Grant:** the org host (`SOURCES_ORG_HOST_URL`) must answer that the relay holds `telemetry:write` on the subject. din marks the question as `background`, so that nobody can tell from how fast the host answers about a car that it is sending. din stores the event as sent, plus `arrivedat` and `grant` extensions (`internal/admit`).
- **Time:** each event's `time` must lie within `[arrival - MAX_EVENT_AGE, arrival + ALLOWABLE_TIME_SKEW]` (default 365 days back, 5 minutes ahead), bounds included. An event outside it is **400**: din does not rewrite a signed time, so a broken relay clock is refused rather than stored in a stray day partition.
- **Batch size:** at most `MAX_EVENTS_PER_REQUEST` events (default 1000) per request; more is **413** with a message naming the cap. Split larger batches.

A batch is admitted whole or not at all; an error names the first failing event's index and id. Every event's header and time are checked before any signature or grant. The answers:

- **400** malformed event, or a time outside the window.
- **403** wrong source, missing or bad signature, a kid the DID does not list, no grant, or a DID the directory refuses (400 malformed, 404 unknown, 410 deactivated, 422 unusable). Deactivating a relay's DID cuts it off; din does not ask it to retry.
- **413** body over `MAX_BODY_BYTES`, or more than `MAX_EVENTS_PER_REQUEST` events.
- **503** + `Retry-After: 5` the directory or org host did not answer: any other status (429, 408, a 401/403/407 from a proxy in front of the directory, 5xx) or a timeout. Retry.
- **503** + `Retry-After: 5` the blob store failed an upload, the publish was not acknowledged, or the request ran out of time. Retry.

Every 400 and 403 carries `X-Dimo-Refusal`, saying what was refused, and an answer worth retrying never does:

- `relay`: this relay, whatever it sends (not on the list, no DID in the certificate, or ingest is off on the node). Keep the backlog.
- `signature`: a `source` that is not the certificate's DID, or a signature or DID that did not pass.
- `event`: malformed, or a time outside the window.
- `grant:<code>`: the org host's answer for that vehicle, such as `grant:not_covered`. Only this one is about one vehicle's permission.

**Sign times to the millisecond.** din stores `time` in UTC, cut to the millisecond, and the signature covers it to the nanosecond. An event with a finer time is taken as before, but nobody can verify its signature from the stored event. The 200 then carries `X-Dimo-Notice: time-cut`, and the sender should cut the time before it signs.

**Which events.** A relay that sends `Accept: application/vnd.dimo.refusals+json` gets, under the same status and headers, a JSON body in place of the text (`internal/ingest`):

```json
{"message": "event 3 (a1): forbidden: ...", "refused": [{"index": 3, "id": "a1", "code": "no-grant"}, {"index": 9, "id": "b7", "code": "unavailable"}]}
```

`message` is the text any other relay gets. `refused` lists every event refused so far, at most 1000, with its id cut to 128 bytes. None of the request was stored, so send the rest again without them. din still checks headers and times first: an event that isn't listed can be refused for its signature or its grant next time, so at most three requests settle a batch. Asking costs a check of every vehicle in the batch, where the plain answer stops at the first one refused.

| Code | Meaning |
| --- | --- |
| `malformed` | its header, subject or type; never accepted |
| `time-ahead`, `time-old` | its time against din's clock |
| `no-grant` | no grant lets this relay write about the vehicle |
| `source`, `signature` | the relay's own: `source` isn't the certificate's DID, or a signature is missing or doesn't verify |
| `unavailable` | the directory or the org host did not answer about it; send it again. A 503 can carry these |

An event sent twice in one request is not a refusal: din stores it once and answers 200.

Admission is all or nothing, but what comes after it is not. If a blob upload or a publish fails (503, or 413 for an event over the NATS limit, which only a NATS with a smaller `max_payload` has), the other events of the request may have been stored. Such an answer has no list. Send everything again: din drops an id it stored in the last 2 minutes.

Each request runs under one deadline, 20s from the handler's start on :9443 (25s on :9442): body read, admission (at most 10s of it), blob uploads and the publish-ack wait share it, 5s inside the listener's write timeout so the 503 is always written. A `data` payload over `DOCUMENT_SIZE_THRESHOLD` goes to the blob store (4 uploads at a time per request) under `BLOB_PREFIX<subject>/<yyyy>/<mm>/<dd>/<msgid>-<digest>`, dated by the event's `time` in UTC, where `msgid` is the event's JetStream dedup ID and `digest` the first 16 bytes of SHA-256 of the payload, in hex. A retry of the same event overwrites its own blob instead of leaving an unreferenced one; blobs orphaned before this layout (random UUID names, dated by arrival) are not swept. On SIGTERM din stops accepting and lets in-flight requests finish for up to 30s, the longer listener write timeout.

din caches each source's DID document for `SOURCES_KEY_TTL` (default 1m, ±10% so a batch's entries do not expire together) and a directory refusal for 10s, so a batch costs one directory read per distinct DID (source or producer) rather than one per event. A kid the cached document does not list is rechecked once the document is 10s old. Outages are never cached. Grant answers are cached for `SOURCES_GRANT_TTL` ±10% (refusals 10s ±10%), one check per distinct vehicle in a batch. Directory and org host reads run 4 at a time per request and are paced twice: each relay (keyed on its certificate DID) gets 20 calls/s with a burst of 50, and all relays together share 80 calls/s with a burst of 200. din reaches both services on their public URLs, behind Traefik's per-IP limit (100/s average, burst 300) on the node's one egress IP, where a 429 would fail the whole batch; the per-relay share keeps one relay sending cold batches back to back from using up the pace every other relay is admitted on. The paces are per replica, so two ingest replicas can together exceed Traefik's average. Concurrent misses on one DID or one grant share one call, and a relay that gives up does not fail the others waiting on that call. Each relay takes its own turn before it starts or joins a call, so a relay whose share is spent waits (or gets 503) alone; the shared call then waits only for its global turn (at most 5s) and still gets its full read timeout (5s directory, 10s org host) after that wait. A batch's cold cost is its distinct DID producers plus its distinct vehicles. At 20/s with a burst of 50, plan on at most about 150–200 of them per cold batch per relay within the 10s admission budget, and fewer when many relays are being admitted at once and the shared 80/s is the bound. A larger cold batch gets 503; the retries make progress, because every answer already fetched stays cached for about a minute, so such a batch may take a few 503/retry rounds. The same pace also caps a relay's steady state: grants and DID documents stay cached for about a minute and the caches are per replica, so a relay stays admitted only while its distinct vehicles plus distinct producer DIDs per minute per replica stay under about 1,200 (20/s × 60s; about 600 vehicles when each vehicle signs with its own producer key, fewer when the shared 80/s is contended). Past that every minute's cache refill outruns the pace and the relay gets 503s for good. Point din at in-cluster directory and org host URLs (a follow-up) before onboarding a fleet-scale relay. An org host that this node is registered at as an issuer limits the node as a whole, din and vt with all their replicas together, and that limit is usually reached first: see Capacity in [did-directory's docs](../did-directory/docs/README.md).

With `SOURCES_ORG_HOST_URL` unset, the port refuses every request.

**Connection-license ingest is retired.** It took a license address from the certificate CN, rewrote subject and producer to `did:erc721` and checked no grant; dq on a v2 node serves only `did:dimo` grants, so nothing it stored was readable, and erasure never reached it. A license sender becomes a relay: register a DID, get a certificate naming it, wrap each payload in a signed CloudEvent about the car's `did:dimo` DID, and hold a `telemetry:write` grant from the car's controller. `AFTERMARKET_NFT_ADDRESS` and `SYNTHETIC_NFT_ADDRESS` are no longer read.

### Certificate and client CA reload

din rereads `TLS_CERT_FILE`, `TLS_KEY_FILE` and `TLS_CA_CERT_FILE` without a restart, so a cert-manager renewal or a new CA root (an ML-DSA root next to the P-256 one) takes effect on a running pod. A :9443 handshake checks the files at most every 30s (no background goroutine) and compares their bytes, which follows a Kubernetes secret volume's `..data` symlink swap. New material replaces the old only once it loads: the certificate must parse with a key that matches it, and every block of the CA file must be a certificate that parses. A half-written file, or a new certificate whose key has not been written yet, keeps the last good certificate and CA pool serving, and logs an Error (`TLS reload failed`, with `kind` `server certificate` or `client CAs`) at most every 5 minutes per kind until the files load; the next good load logs an Info (`reloaded the TLS server certificate` / `reloaded the TLS client CAs`). Connections already open keep the certificate they started with. At startup the files must load or din exits.

- `din_tls_cert_not_after_seconds{kind="server"}`: the served :9443 certificate's NotAfter in unix seconds, set at startup and on each reload. A rotation that never loads leaves it at the old expiry; dimo-node's `DinTLSCertExpiring` fires when it is less than 14 days away.

### Metrics and refusal logs

- `din_http_requests_total{listener,code}`: every request on the `connection` (:9443) and `documents` (:9442) listeners, refusals from the rate limit and the body budget included. `code` is `2xx`, `4xx`, `429`, `5xx` or `503`; 429 and 503 are not in the 4xx and 5xx buckets. `din_http_request_seconds{listener}` is the duration histogram.
- `din_admit_ready{reason}`: din probes its admission dependencies at boot and every 5m (after a failure, retries at 5s doubling up to 5m, so a recovery shows quickly): one dauth token and DPoP proof, and one `/authorize` call to the org host for a vehicle nobody holds, through the global upstream pace (no relay's share). Four series, `reason` = `dauth` (no identity token or proof), `orghost_not_issuer` (org host answered 403 with no code, or 401: din's DID is not one of its issuers, or this node is not registered there, not yet or no longer), `orghost_busy` (it kept answering 429: this node asks more than its rate there allows) and `orghost_down` (network error, timeout, 5xx). Each is 1 while that dependency is fine; the one that failed is 0, so all are 1 when ready and none is left stale after a recovery. Any grant or refusal with a code (such as `not_covered`) counts as ready. The alert is `din_admit_ready == 0` for 10m. It is a gauge only: it never gates `/ready` and never ends the process. Absent until the first probe finishes. A state change logs once (Error when not ready, Info on recovery).
- `din_admit_total{outcome}`: how each :9443 request ended. `ok` counts once per batch published and acknowledged (`DinIngestStopped` reads it).

| outcome | answers |
| --- | --- |
| `ok` | 200 |
| `not_relay` | 403 for a certificate or source that names no relay DID; 401 for a request with no verified client certificate or no client identity |
| `forbidden` | 403 from admission (a refused relay, source or signature) or relay ingest being off |
| `invalid` | 400 (malformed), 413 (body, event or batch count too large), 408 (body not received: the read timeout, a disconnect or a broken connection), 405 (not a POST) |
| `limited` | 429 from the request rate limit, the relay events-per-second limit or the in-flight body budget |
| `unavailable` | 503 (directory, org host or dauth, blob store, NATS publish, or the request deadline), 500 (ours, a recovered panic included) |

The body-budget shed is counted by the budget's own hook (`din_requests_rejected_body_budget_total` and `limited` together). dimo-node's `DinAdmissionUnavailable` reads `unavailable` only, so a relay held at its rate limit does not page as an outage.
- A `forbidden` or `not_relay` refusal, and a 408, writes a Warn (`request refused`) with `source`, `reason` and, when a body was read, `first_event_id`, at most 5 lines a minute per process. Events and signatures are never logged.

## Run it locally (verified single-node quickstart)

No S3, no Postgres, no NATS cluster, no Kubernetes. You need a TLS keypair for the mTLS port (self-signed is fine locally; the URI SAN makes the same cert usable as a relay client cert):

```bash
D=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout $D/key.pem -out $D/cert.pem -days 365 -nodes -subj "/CN=local relay" \
  -addext "subjectAltName=DNS:localhost,URI:did:dimo:local-relay"

NATS_MODE=embedded NATS_STORE_DIR=$D/nats \
DUCKLAKE_CATALOG_DSN=$D/lake/meta.ducklake DUCKLAKE_DATA_PATH=$D/lake/data \
LAKE_MAINTENANCE_ENABLED=true \
BLOB_BUCKET=$D/pipeline-blobs \
TLS_CERT_FILE=$D/cert.pem TLS_KEY_FILE=$D/key.pem TLS_CA_CERT_FILE=$D/cert.pem \
go run ./cmd/din
```

You should see `din started` with `connection: 0.0.0.0:9443`, `attestation: 0.0.0.0:9442`. Admitting events also needs the `SOURCES_*` settings (an org host, did-directory, dauth, and din's own DID and key) and a relay registered in that directory; without them the port answers 403. The e2e tests in `tests/` drive the same path in-process with a stand-in admitter.

Once admitted, a 200 means the event is JetStream-acked; within 5 minutes (`SINK_MAX_AGE_HARD`) the row is committed to the lake, or after 1 minute (`SINK_MAX_AGE`) once 16 MiB (`SINK_MIN_FLUSH_BYTES`) are waiting. A single event takes the 5 minutes. Query it with the DuckDB CLI:

```bash
duckdb -c "INSTALL ducklake; ATTACH 'ducklake:$D/lake/meta.ducklake' AS lake (READ_ONLY); SELECT * FROM lake.raw_events;"
```

Scaling out is the same binary with a PostgreSQL `DUCKLAKE_CATALOG_DSN`, an S3 `DUCKLAKE_DATA_PATH`, and an external NATS cluster (`NATS_MODE=external NATS_URL=...`) — the catalog and object storage are the only shared state.

### Environment reference

| Env | Required | Notes |
|---|---|---|
| `DUCKLAKE_CATALOG_DSN` | yes | PostgreSQL DSN, or local catalog file path (single-node) |
| `DUCKLAKE_DATA_PATH` | yes | `s3://bucket/prefix/`, `gs://bucket/prefix/` or absolute local path |
| `DUCKLAKE_OVERRIDE_DATA_PATH` | no | `true` attaches with DuckLake `OVERRIDE_DATA_PATH` (moving a GCS lake from `s3://` to `gs://`); must match dq |
| `BLOB_BUCKET` | yes | S3 bucket, `gs://` bucket, or path for payloads over about 1 MB |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` / `TLS_CA_CERT_FILE` | yes | mTLS device port :9443; reread on change, see [certificate and client CA reload](#certificate-and-client-ca-reload) |
| `SOURCES_ORG_HOST_URL` / `SOURCES_DIRECTORY_URL` / `SOURCES_DAUTH_URL` / `SOURCES_DID` / `SOURCES_KEY_FILE` | for ingest | [relay ingest](#ingest-9443-relays-only): the org host asked for `telemetry:write`, did-directory for signing keys, dauth where din signs in, din's DID and its key. Unset `SOURCES_ORG_HOST_URL` = the connection port refuses everything |
| `SOURCES_RELAY_DIDS` | no | comma-separated relay DIDs, the only ones :9443 takes events from; an entry that is not a DID, or a value naming none, stops startup. Unset = any relay with a certificate from the client CA |
| `SOURCES_GRANT_TTL` | no | how long an org host answer is reused per (source, vehicle, ability), default `1m`; bounds how late a grant revocation takes effect. Refusals are reused for 10s |
| `SOURCES_KEY_TTL` | no | how long a source's DID document (its signing keys) is reused, default `1m`, > 0; bounds how late a key revocation takes effect. Directory refusals are reused for 10s, outages never |
| `MAX_EVENT_AGE` | no | oldest relay event `time` admitted, default `8760h` (365 days), > 0. The future bound is `ALLOWABLE_TIME_SKEW` (default `5m`, not negative). Outside the window: 400 |
| `MAX_EVENTS_PER_REQUEST` | no | most events one relay request may carry, default `1000`, at least 1. More: 413 naming the cap |
| `RELAY_EVENTS_PER_SECOND` / `RELAY_EVENTS_BURST` | no | each relay's (certificate DID's) events on :9443, per pod: a token bucket refilled at `RELAY_EVENTS_PER_SECOND` (default `500`, > 0) holding at most `RELAY_EVENTS_BURST` (default `2000`, at least `MAX_EVENTS_PER_REQUEST` so one full batch can always pass; startup fails otherwise). A request is charged its event count once the body parses and before any directory or org host call; over budget it gets 429 + `Retry-After` (whole seconds until the bucket holds that many events) and nothing is spent. Counts `din_rate_limited_total{listener="connection"}`, which `RATE_LIMIT_RPS` refusals (`connection`, `documents`) also count |
| `MAX_BODY_BYTES` / `MAX_INFLIGHT_BODY_BYTES` | no | per-request body cap on :9443 (default 32 MiB) / bytes of request bodies in flight on :9443 (default 128 MiB, 0 = off). A request is charged up to 64 KiB on arrival (less if its Content-Length is smaller), then each chunk of body as it is read, and holds it all until its handler returns, so a sender that declares a large body and stalls holds only what it has sent. A request that cannot get budget within 100 ms, on arrival or part-way through its body, gets 429 + `Retry-After: 1` and counts `din_requests_rejected_body_budget_total{listener}`. Size it under the pod's memory limit |
| `MAX_INFLIGHT_BODY_BYTES_PER_SOURCE` | no | the most of the :9443 budget one relay (its certificate DID) may hold across its concurrent requests (default `MAX_BODY_BYTES`: one full request; 0 = off). A single request is never shed by it, only a relay's next request while it already holds its share |
| `MAX_INFLIGHT_DOCUMENT_BODY_BYTES` | no | the same bound for `POST /v2/documents` on :9442, a separate budget so unauthenticated slow bodies cannot starve :9443 (default 16 MiB, 0 = off) |
| `NATS_MODE` | no | `embedded` (single-node) or `external` (default) + `NATS_URL` |
| `LAKE_MAINTENANCE_ENABLED` | no | default false; one maintenance process per catalog |
| `LAKE_MAINTENANCE_INTERVAL` / `LAKE_SNAPSHOT_RETENTION` | no | defaults 15m / 72h; retention must exceed consumer lag |
| `LAKE_ORPHAN_RETENTION` | no | default 168h; how long a file that the catalog doesn't know is kept. Negative: for good, as after a restore |
| `LAKE_SWEEP_OLDER_FILES` | no | the id of a catalog whose maintainer may also delete files older than the catalog (the log names it, see [docs/catalog-backup-restore.md](docs/catalog-backup-restore.md)) |
| `LAKE_CONSUMER_STALENESS` | no | default 1h; a consumer quiet this long is dropped from the expiry floor |
| `ERASE_DIRECTORY_URL` | no | did-directory base URL (a trailing `/` is trimmed); setting it turns on [erasure on hard delete](#erasure-on-hard-delete). Unset (default) = off. Needs `NATS_MODE=external` for `din maintain` |
| `ERASE_POLL_INTERVAL` / `ERASE_SETTLE` | no | defaults 30s / 10m; settle must be at least `SINK_MAX_AGE_HARD` + the sink flush timeout `min(5m, SINK_MAX_AGE_HARD+2m)`, and at least `SINK_MAX_AGE_HARD` + 3m: 10m at the default 5m hard cap |
| `LAKE_ENCRYPTION_ENABLED` | no | default false; DuckLake `ENCRYPTED` (per-file keys in the catalog, so read [docs/catalog-backup-restore.md](docs/catalog-backup-restore.md) first). Fixed at catalog creation. din also pins `hive_file_pattern=true` so DuckDB 1.5.x can compact the catalog; object keys then show partition values (event type and date for din's tables, `subject_bucket` and date for dq's). A catalog that already mixes path styles still fails merge on 1.5.x: din logs one explanation and the maintainer restarts after 4 failed cycles |
| `DUCKDB_MEMORY_LIMIT` / `DUCKDB_THREADS` / `LAKE_TARGET_FILE_SIZE` | no | DuckDB/DuckLake tuning (e.g. `1GB`, `4`, `512MB`) |
| `DUCKDB_MAX_TEMP_DIRECTORY_SIZE` | no | caps DuckDB spill (`max_temp_directory_size`, e.g. `18GiB`) so a runaway merge fails instead of filling the spill volume (`DUCKDB_TEMP_DIRECTORY`). Unset keeps DuckDB's default, 90% of the filesystem's free space. Keep it under the volume's size. Startup rejects anything that is not a number with a `B`/`KB`/`MB`/`GB`/`TB`/`KiB`/`MiB`/`GiB`/`TiB` unit |
| `LAKE_COMPRESSION` | no | parquet codec: `snappy` (default — fastest write) \| `zstd` (~1.6× smaller, ~30% slower) \| `lz4` \| `uncompressed` |
| `LAKE_ROW_GROUP_SIZE` | no | rows per parquet row group, default `16384`; bounds what a by-id read fetches (parquet reads whole row groups). `0` keeps DuckDB's 122,880 |
| `DUCKDB_EXTENSION_DIR` | no | pre-baked DuckDB extensions (set in the container image) |
| `DECODESTREAM_ENABLED` | no | default true; the bridge that decodes status and event messages onto `DIMO_SIGNALS` / `DIMO_EVENTS` for vt. More readings of one signal than a message holds go in several. An event with its data in the blob bucket isn't decoded there, so it calls no webhook; dq has it. Status messages decode only for `did:dimo` subjects, the only ones relays write about; `VEHICLE_NFT_ADDRESS` and `DIMO_REGISTRY_CHAIN_ID`, which picked the `did:erc721` subjects it decoded, are no longer read |
| `DOCUMENTS_TOKEN_ISSUER_URL` / `DOCUMENTS_TOKEN_JWK_KEY_SET_URL` | no | turn on `POST /v2/documents` (below): dauth's `/exchange` issuer (its `EXCHANGE_ISSUER`, e.g. `https://dauth.dimo.zone/exchange`) and JWKS (`<dauth>/exchange/keys`). Set both or neither |
| `DOCUMENTS_TOKEN_AUDIENCE` | no | the `aud` a documents token must carry, default `din` |
| `DOCUMENTS_PUBLIC_URL` | no | the origin clients address the attestation listener at (e.g. `https://din-attest.dev.dimo.zone`), for the DPoP proof's `htu` behind a proxy; default: the request's `Host` and `X-Forwarded-Proto` |
| `DOCUMENTS_CORS_ORIGINS` | no | comma-separated browser origins allowed on `/v2/documents`, default `https://login.dev.dimo.org,http://localhost:3000` |

### v2 documents (`POST /v2/documents`)

The attestation listener (:9442) serves only `POST /v2/documents`; every other path is 404, and so is `/v2/documents` while documents are off. With `DOCUMENTS_TOKEN_JWK_KEY_SET_URL` set, it takes `POST /v2/documents`: a document a person writes about a `did:dimo` car they control, such as its details (`dimo.document.thing.definition`). The contract is accounts `docs/superpowers/specs/2026-12-01-v2-car-details-contract.md`, "din: the write".

- **Auth:** `Authorization: DPoP <token>` and one `DPoP: <proof>` header. The token comes from dauth's `POST /exchange {"vehicle": <car>, "abilities": ["documents:write"], "audience": ["din"]}` as the car's controller. din checks its RS256 signature against dauth's JWKS, `iss`, `aud` (`DOCUMENTS_TOKEN_AUDIENCE`), `exp` (30 s leeway), and the proof (did-directory `pkg/dpop`: `htm` POST, `htu` this URL, `ath` over the token, signed by the key in `cnf.jkt`, accepted once per replica).
- **Body:** one CloudEvent, at most 16 KiB: `specversion` `1.0`, a UUID v4 `id`, a `did:dimo` `subject` the token holds `documents:write` on, the `type` `dimo.document.thing.definition` (the only document type this path takes for now), a `time` not in the future, and `data`, which is `{"name": 1-100 characters, "make"?, "model"?, "year"?: 1900-2100, "vin"?: 17 characters with a valid check digit when North American, "definitionId"?}` and nothing else.
- **Stored:** in `raw_events`. din sets `source` and `producer` to the token's `sub` (the person's DID) and drops any `signature` or extension attribute the caller sent. The answer is `202 {"id": "<event id>"}`.
- **Errors:** `400` invalid event, `401` missing or invalid token or proof (with a `WWW-Authenticate: DPoP` challenge), `403` the token does not cover `documents:write` on the subject, `413` body over 16 KiB, `503` the WAL or the proof replay cache could not take it.
- **CORS:** preflights from `DOCUMENTS_CORS_ORIGINS` are answered with `POST` and the `Authorization`, `DPoP` and `Content-Type` headers. A route that answers CORS itself (an HTTPRoute CORS filter, such as the chart's `attestRoute.cors`) must allow the `DPoP` header, which its default header list leaves out, or be dropped so din answers the preflight.

### Subcommands

```bash
din maintain                          # run the lake maintenance service (ops server + loop)
din replay                            # after the catalog was restored: store every event again that is still in the WAL
din lake-backfill <source>            # register existing objects from a source into the lake
din install-duckdb-extensions <dir>   # bake extensions into the image at build time
```

DuckDB's download server has one build of each extension for a DuckDB version, and replaces it there. `internal/duckext` lists the builds that the tests ran with. `install-duckdb-extensions` (and dq's `installext`) fails when it gets another one, so an image never has a build that nobody tried, and din and dq don't start with one either. A new build comes into that list in a change of its own. A developer's machine keeps what it downloaded once: when the list moves on, delete `~/.duckdb/extensions/<version>`.

## Tests

```bash
go test ./...                                            # unit + e2e (no Docker needed)
go test ./tests/ -run TestIngestPerformance -v -perf     # throughput gates
```
