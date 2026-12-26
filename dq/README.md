# dq (DIMO Query)

This is the result of a merger of two services: [Telemetry](https://github.com/DIMO-Network/telemetry-api) and [Fetch](https://github.com/DIMO-Network/fetch-api).

## Authentication

This service accepts the access tokens dauth's `/exchange` mints (design spec §11.1): short-lived RS256 tokens, verified against `TOKEN_EXCHANGE_JWK_KEY_SET_URL` with issuer `TOKEN_EXCHANGE_ISSUER_URL` and audience `TOKEN_AUDIENCE` (default `dq`). dq reads the keys again every five minutes and when a token names a new one. While dauth is away it keeps those it has, so tokens stay good until they expire. Beyond the standard claims a token carries

```json
{
  "cnf": { "jkt": "<thumbprint of the caller's DPoP key>" },
  "grants": [
    {
      "subject": "did:dimo:veh…",
      "abilities": ["telemetry:read", "location:precise"],
      "windows": [["2026-09-01T00:00:00Z", "2026-09-08T00:00:00Z"]]
    },
    { "subject": "did:dimo:veh…", "abilities": ["raw:read"] }
  ]
}
```

Every authenticated request must also carry a `DPoP` header: an RFC 9449 proof for the request's method and URL, with `ath` over the token, signed by the key `cnf.jkt` names (`PUBLIC_BASE_URL` is the origin the proof's `htu` is checked against when dq sits behind a proxy). The token may be presented as `Authorization: DPoP <token>` or `Bearer <token>`. Browsers on the origins in `CORS_ALLOWED_ORIGINS` (comma-separated, e.g. `https://login.dev.dimo.org,http://localhost:3000`) may call `/query` directly: dq answers their preflights and allows the `Authorization`, `Content-Type` and `DPoP` headers.

A query's `subject` must be a grant subject, and each field's privileges (`@requiresAllOfPrivileges`, `@requiresOneOfPrivilege`) must be abilities the token holds for it. A grant's `windows` are the data timestamps its abilities may read: a query with `from`/`to` is clamped to the union of the subject's windows, a query with nothing covered is refused, and a query that straddles a gap in coverage is refused with the covered ranges named, so the caller splits it. A field's own abilities must then cover the whole clamped range; a read with no range (latest, snapshot, summary) needs the ability to cover the current time. Cloud-event reads take `raw:read` and have `after`/`before` clamped the same way. `documents:read` also serves them when the filter names only `dimo.document.*` types, so a v2 car's controller reads the car's details, its latest `dimo.document.thing.definition`:

```graphql
latestCloudEvent(subject: "did:dimo:…", filter: {type: "dimo.document.thing.definition"}) {
  header { id type subject source producer time }
  data
}
```

`latestCloudEvent` is null when nothing matches. The fetch gRPC port takes the same token as a bearer without the DPoP check and scopes each read to the subjects it names. Set `GRPC_PORT: 0` to disable the fetch gRPC server entirely (it is not created or listened on; a negative value is rejected at boot). Every fetch RPC is capped at 30s server-side, so a longer client deadline is clamped, and shutdown force-stops gRPC if it has not drained after 25s.

A `raw:read` or `documents:read` grant may carry an **event scope**, `events`: the types, sources and IDs the delegation behind it is limited to.

```json
{ "subject": "did:dimo:veh…", "abilities": ["raw:read"], "windows": [[null, null]],
  "events": { "types": ["dimo.attestation"], "sources": ["did:web:relay.example"] } }
```

Cloud-event reads (`cloudEvents`, `latestCloudEvent`, `availableCloudEventTypes`, their MCP tools and the fetch gRPC calls) are narrowed to it the way `after`/`before` are clamped to the windows. Where the filter leaves a scoped dimension open, it is pinned to the grant's list, so the grant above reads attestations from that relay with no filter at all. Where the filter names a type, source or ID outside the scope, the read is refused; it is never served in part. A list missing from `events` leaves that dimension open. On the gRPC port, an `or` clause on a scoped dimension is refused, the plain `SearchOptions` must name a value where the scope allows several, and `ListCloudEventsFromIndex` checks the scope against the events as fetched. A scoped grant reads cloud events only: no decoded signal, event or location field counts it as holding `raw:read`.

Each grant also carries `era`, the vehicle's control era the org host evaluated it in. With `DIRECTORY_URL` set, dq reads the vehicle's control state from did-directory (cached 5 seconds) and refuses a token whose era the vehicle has left, after a sale, a `revoke-since` or a tombstone, with 401 and `WWW-Authenticate: DPoP error="invalid_token", error_description="token_stale"` (gRPC: `Unauthenticated`, `token_stale`). Exchange again for a current token. When the directory cannot be read, dq serves each grant's windows only up to its last read that confirmed the era, drops live abilities, and answers 503 `control_unavailable` with `Retry-After` when nothing is left (gRPC: `Unavailable`). `REQUIRE_GRANT_ERA` (default false) also refuses grants without an era.

A deleted car's tombstone ends its final era. dq reads the control state for grants without an era too, and applies the deletion, in this order:

1. **Hard delete** (`hardDeleted`): a grant in any era the delete covers is `token_stale`, whatever `REQUIRE_GRANT_ERA` says: the final era, and the eras back to `hardDeletedFrom` that a revoke-since or an erasable sale opened. A grant without an era keeps only its windows before `hardDeletedFrom`, where the deleted history starts, and loses its live abilities, so earlier owners' history is still served; with no `hardDeletedFrom` (hard from the genesis era) it is `token_stale`.
2. **A grant with an era:** the era check above.
3. **Soft delete:** a grant without an era, on a deactivated car with no era in force, in a token issued at or after the final era's end, keeps its windows up to that end and loses its live abilities.
4. **Otherwise** a grant without an era is `token_stale` under `REQUIRE_GRANT_ERA`, and served unchecked without it.

A car left with nothing after a cut is `token_stale`. A tombstone is final, so during a directory outage the last read that found the car deleted decides it the same way; a grant without an era and no read on file within 2 hours 10 minutes gets `control_unavailable`. Metrics: `dq_token_era_missing_total` counts subjects whose grants carry no era, served unchecked; `dq_token_closed_era_total{mode="soft"|"hard"}` counts those served cut because the car was deleted, which `REQUIRE_GRANT_ERA` keeps serving.

In the charts, `TOKEN_EXCHANGE_ISSUER_URL` is dauth's `<public URL>/exchange` and `TOKEN_EXCHANGE_JWK_KEY_SET_URL` is `<public URL>/exchange/keys`; dev and prod read the directory in-cluster, at `http://did-directory-dev:8080` and `http://did-directory-prod:8080`, and leave `REQUIRE_GRANT_ERA` off.

### Tag grants

A grant can name a tag in place of a vehicle:

```json
{ "tag": "at://did:web:fleet.example/network.dimo.org.tag/west",
  "delegation": "at://did:web:fleet.example/network.dimo.delegation/3lf2",
  "client": "did:web:app.example",
  "abilities": ["telemetry:read", "location:precise"] }
```

It says that the token's `sub` may exercise that delegation over whichever vehicles are in the tag when the token is used, so it carries no windows, era or event scope, and only abilities that read data. When such a token reads a vehicle it does not name, dq asks the org host (`POST /authorize`, as its own DID) what the delegation gives the caller over that vehicle now, and judges the read by the answer exactly as by a grant for that vehicle: the same windows, clamping, event scope and refusals, on `/query`, `/mcp` and the fetch gRPC port. A token that also names the vehicle is judged by that grant alone, and nothing is asked. What the org host answers for a vehicle is then held to that vehicle's control era like a token's own grants: if control has moved, the tag grant gives nothing over it.

The answer is reused for `TAG_GRANT_TTL`, and a refusal for `TAG_REFUSAL_TTL` (10 seconds each by default, at most 5 minutes). That is how late a vehicle that leaves the tag, a leave date, a revoked delegation or a vehicle that joins takes effect; one request keeps the answer it started with. A vehicle that left the tag with a leave date stays readable up to that date. When the org host gives no answer and none is in its time, the field fails with code `SERVICE_UNAVAILABLE` ("tag membership cannot be checked right now, retry"; gRPC: `Unavailable`) and never as unauthorized: retry it. An old answer is never served.

`tagVehicles(tag:, delegation:, after:, limit:)` (MCP: `dq_list_tag_vehicles`) lists the vehicles a tag grant covers now, each with the windows per ability, a page at a time. It needs a token holding a tag grant for exactly that tag.

Settings: `ORG_HOST_URL` (the org host), `DAUTH_URL` (the base URL of the dauth dq signs in at), `DQ_DID` (dq's own DID, which the org host must list among its issuers) and `DQ_KEY_FILE` (PEM, SEC 1 or PKCS #8, the P-256 key of the DID's `#signing` method). Set all four or none: with none, a tag grant grants nothing, and with some, dq does not start. Nothing is sent until a token holding a tag grant reads a vehicle. Metrics: `dq_tag_grant_asks_total{outcome="hit"|"miss"|"refused"|"unavailable"}` and `dq_tag_grant_lists_total{outcome}`.

## Query limits

`/query` and `/mcp` share one policy. A query over 3,000 lexer tokens is refused at parse time, a query reports at most 20 validation errors (plus one summary error), and a request body over 256 KiB is refused. Inline geofence polygons over about 400 vertices (7 tokens each) exceed the token limit; pass them as variables, which count toward the body cap but not the token limit.

Aliased root fields share one budget per operation. Signals and `events` draw on one cell budget, `MAX_SIGNAL_DATA_POINTS` (default 300,000): signals count time buckets × selected signal fields, `events` count rows × selected event fields. `cloudEvents` and `latestCloudEvent` draw on a payload budget, `MAX_OPERATION_PAYLOAD_BYTES` (default 67,108,864 bytes, 64 MiB), which counts the `data` and `dataBase64` bytes they resolve; blob payloads served as `dataUrl` cost nothing. Over either budget the request is a `BAD_REQUEST`. The fetch gRPC API is not a GraphQL operation and keeps its 256 MiB per-call payload cap. `cloudEvents` still clamps `limit` to 1,000.

## Migrating

### From Telemetry

The primary identifier for all queries is now the `subject` string. All `tokenId` parameters should be transformed into subject DIDs. The `did` parameters merely need to be renamed.

Enum values are now all consistently upper snake case, so `ignitionDetection` is now `IGNITION_DETECTION`.

The queries `attestations` and `vinVCLatest` queries have been removed. These can be replicated using queries imported from Fetch with appropriate filter settings. More specifically:

```graphql
# Before
attestations(tokenId: 42)

# After
cloudEvents(
  subject: "did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:42",
  filter: {type: "dimo.attestation"}
)
```

```graphql
# Before
vinVCLatest(tokenId: 42)

# After
latestCloudEvent(
  subject: "did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:42",
  filter: {type: "dimo.attestation", dataversion: "vin/v1.0"}
)
```

### From Fetch

The queries `indexes` and `latestIndex` have been removed. If a client does not want to incur the cost of loading the referenced documents, then it should not request the fields `data` or `dataBase64`. Note that we no longer expose the `indexKey` field, since clients have no way of making use of it.

## Storage backend (parse-on-read)

The service reads from a DuckLake catalog: decoded signals/events in `lake.signals`/`lake.events` and raw cloudevents in `lake.raw_events`, written by din and the materializer. DuckLake is the only backend — there is no query-backend switch.

Configure the catalog with `DUCKLAKE_CATALOG_DSN` (a Postgres DSN in prod for concurrent writers, or a local catalog-file path for single-node/tests) and `DUCKLAKE_DATA_PATH` (where parquet data files live — an `s3://` or `gs://` prefix in prod, a local directory in tests). The concurrent writers are din and one materializer: run a single one per catalog, because two that refresh `lake.signals_latest` at the same moment can leave its rows there twice. `BLOB_BUCKET` is the bucket the fetch path presigns/downloads externalized cloudevent payloads from (`gs://name` for GCS). Neither needs stored keys: on AWS the IRSA role is picked up through the default credential chain; on GCP a `gs://` path uses Workload Identity (DuckDB gets a refreshed OAuth bearer token, blobs use the native GCS client, presigned URLs are signed through IAM signBlob). `DUCKLAKE_OVERRIDE_DATA_PATH=true` moves a GCS lake created as `s3://` to `gs://`; see the din README.

### DuckDB spill cap

`DUCKDB_TEMP_DIRECTORY` is where DuckDB spills past `DUCKDB_MEMORY_LIMIT`, normally a sized emptyDir. DuckDB's own cap on that spill defaults to 90% of the node filesystem's free space, which can be far more than the emptyDir, so a runaway query would get the pod evicted. `DUCKDB_MAX_TEMP_DIRECTORY_SIZE` (for example `18GiB`, `4500MiB`) sets `max_temp_directory_size`; a spill past it fails that query only. Keep it under the volume's `sizeLimit`.

A materializer pod (`MATERIALIZER_ENABLED=true`) runs two DuckDB instances on the same mount: the decode instance uses `DUCKDB_MAX_TEMP_DIRECTORY_SIZE`, and the idle query instance uses `DUCKDB_QUERY_MAX_TEMP_DIRECTORY_SIZE` when set (mirroring `DUCKDB_QUERY_MEMORY_LIMIT`), so the two shares add up to less than the volume. A query pod ignores the override. Both are optional (unset keeps the DuckDB default) and are checked at startup: a value other than a number with a `B`, `KB`, `MB`, `GB`, `TB`, `KiB`, `MiB`, `GiB` or `TiB` unit is rejected.

### Materializer stall watchdog

A DuckDB call into the Postgres catalog ignores context deadlines, so a blackholed catalog or a row-lock wait can wedge a materializer pass forever while the pod stays Ready. The materializer therefore watches each loop iteration (the decode pass plus rollup flush, prune, raw-types refresh, erasure and daily refresh). If one runs longer than `MATERIALIZER_STALL_TIMEOUT`, the process logs a fatal error and exits so Kubernetes restarts it. That is safe: the cursor and the inserts commit in one transaction, and the intermediate rollup steps are idempotent.

`MATERIALIZER_STALL_TIMEOUT` is a Go duration. Empty means the default, `30m`. `0` disables the watchdog. Any other value must be at least `5m`. Startup rejects anything else. The boot-time rollup rebuild (`LAKE_REBUILD_ROLLUP_ON_BOOT`) runs before the loop and is not covered.

`dq_materializer_loop_heartbeat_timestamp_seconds` is set to the current Unix time at the start and end of every iteration, and only materializer processes register it. A value that stops advancing means a wedged iteration (`DQMaterializerLoopStuck`).

### Erasure of hard-deleted cars

din records each car the DIMO directory hard-deletes in `meta.din_erasures` and deletes its raw rows. The materializer follows that table when it exists; a missing table means nothing to erase. A car's final era is its rows with payload `timestamp >= hard_deleted_from`, or its whole history when `hard_deleted_from` is NULL.

- From the moment a car is listed, the materializer stops decoding its final-era rows.
- Once din sets `lake_done_at`, the materializer's next caught-up pass deletes the car's final-era rows from `lake.signals` and `lake.events` and recounts them, because a DELETE racing din's compaction can remove nothing. It then recomputes the car's `signals_latest` rows (bounded at the daily watermark) and `events_latest` rows and its `raw_types_latest` rows, and checks that none of those rollups still holds an erased-era or duplicate row for the car (their DELETEs can lose the same race). Only then does it delete and refold the car's signals-latest KV key from the recomputed rollup, so negative serving still answers the car's earlier era. Last, it writes `meta.dq_erasures (subject, hard_deleted_from, done_at)`. din rewrites the data files once `done_at` is set. A failed attempt is redone from the start about a minute later. A pass takes on at most 8 cars, so a bulk hard-delete is worked off over several passes, and the KV half of a pass gets one 30 s budget that its first failure ends.
- A backfill (`dq -backfill-from ... -backfill-to ...`) may run meanwhile. If an erasure's DELETE and a backfill's commit overlap, one of them fails and does it again: the backfill at once, up to five times, and without the car, the erasure about a minute later. A backfill that fails all five times, while many cars are being erased, wrote nothing and can be run again.

`dq_materializer_erase_pending` counts the cars din has finished with that dq has not. `DQErasureStalled` fires when it stays above zero for an hour.

### Seeding a local catalog

`cmd/dq-seed` plays din for a local run: it writes `dimo.status` events carrying a speed signal into `lake.raw_events` in din's shape and decodes them once, so dq boots over a catalog that already has signals. The catalog file has one writer, so run it before starting dq. did-directory's `scripts/demo.sh` uses it.

```bash
go run ./cmd/dq-seed -catalog /data/catalog.ducklake -data-path /data/lake \
  -subject did:dimo:… -from 2026-09-22T17:00:00Z -every 2s
```

### Single-node quickstart

Run against a local DuckLake catalog file; the materializer decodes din's raw_events into it:

```bash
DUCKLAKE_CATALOG_DSN=/data/catalog.ducklake \
DUCKLAKE_DATA_PATH=/data/lake \
BLOB_BUCKET=/data/pipeline \
MATERIALIZER_ENABLED=true \
go run ./cmd/dq
```

Once dq on DuckDB 2.0 has written to a catalog file, DuckDB 1.5 (din, or an older dq) can't use it again: 2.0 writes the `.ducklake` file in its own storage format, so 1.5 either refuses to open it or, until 2.0 checkpoints it, opens it and silently misses 2.0's writes. `DUCKLAKE_VERSION` keeps only a Postgres catalog usable by 1.5.

**Local dev:** the whole query surface — signals, events, raw, segments, and the eventrepo fetch path — is served from DuckLake (the catalog plus S3, or entirely from a local catalog + parquet). The fastest way to see the full parse-on-read path run with zero infra is the test suite, which exercises raw bundles → materializer → DuckDB → real GraphQL execution end to end:

```bash
go test ./tests/ -run 'TestDuckLake_MaterializeFromRawEvents|TestDISParity'
```

No external query engine is required.
