# docs

| File | What it is |
|---|---|
| [2026-09-23-spec-compliance-review.md](2026-09-23-spec-compliance-review.md) | Cross-repository spec review: authorization and history findings, reproduction results, scope deviations and validation limits. |
| [2026-10-01-identity-explorer.md](2026-10-01-identity-explorer.md) | What replaces the identity-api: the directory as it is for public data, the org host read with each caller's own token for private data, and the routes to add first. |
| `eras-tags-and-grants.html` | Visual explainer for the controller-of-record and delegation model: today's on-chain permission stack next to the new one, where records live, coverage over time, narrowing chains, token issuance, and the RentalCo case study. Open it in a browser. |

Design spec: `superpowers/specs/2026-09-16-dimo-orgs-fleets-delegation-design.md`. Org host plan: `superpowers/plans/2026-09-22-org-host-plan.md`. Pushed revocation, NATS feeds, acceptance, inbox notices and host moves (draft, from the atproto Spaces beta): `superpowers/specs/2026-12-02-spaces-beta-lessons-design.md`.

## Org host

`cmd/org-host` serves org repositories (plan §3). Each org's records live in a hash-chained commit log signed by its `#dimo_org` key; `pkg/repo` defines the commit and verifies a whole log offline against that key.

Run it against Postgres with a sealed-key master key, or with no `DATABASE_URL` for an in-memory store:

```
openssl rand -base64 32   # MASTER_KEY
DATABASE_URL=postgres://... MASTER_KEY=... IDENTITY_JWKS_URL=http://localhost:8080/signin/keys \
  IDENTITY_ISSUER=http://localhost:8080/signin IDENTITY_AUDIENCE=http://localhost:8081 \
  go run ./cmd/org-host -settings /dev/null
```

Every route but `/ping` and `/health` takes an identity token (RS256, `sub` = DID) with the `DPoP` scheme and a proof by the key that the token is bound to; a `Bearer` token is 401. The token is verified against the configured JWKS: dauth's `/signin/keys`, which `dimocli signin --audience <host URL>` obtains a token from. The token must carry `IDENTITY_ISSUER` as `iss` and name `IDENTITY_AUDIENCE`, the host's own URL, in `aud`; a token a member signed in with for any other service is refused. `DIRECTORY_URL` names the DID directory the host reads control state from; `ISSUER_DIDS` lists who may call `/authorize` (dauth) and `ADMIN_DIDS` who may set party attributes (DIMO).

`IDENTITY_AUDIENCE` and `PUBLIC_URL` must be plain http(s) URLs in normal form (lower-case scheme and host, no default port) without a trailing `/`, userinfo, query or fragment, or the host refuses to start. The host URL, a token's `aud` and a DID's `#dimo_org_host` are compared after one normalisation (scheme and host lowercased, default port and trailing slash dropped). With a KMS client (`ORG_SIGNER=kms`, or any org whose key is in KMS) the host probes KMS once at startup and refuses to start if it does not answer. While no KMS org exists yet, that probe proves only that the credentials authenticate and KMS is reachable, not that the role may create keys, aliases or sign, nor that `KMS_REGION` is right; the first register is that check. Every accepted DPoP proof is remembered until it expires, in the `dpop_proofs` table when there is a database, so a proof one replica accepted is refused by the others; one caller DID may hold `DPOP_MAX_PROOFS_PER_SUBJECT` (15000) live proofs, past which it alone gets 429 (`ISSUER_DIDS` are not capped).

The host fetches `IDENTITY_JWKS_URL` again every five minutes whatever the requests name, replacing its key set, so a key dauth removes stops verifying here within five minutes; a token naming a key id it does not hold triggers a fetch at most once a minute. Fetches are single-flight, give up after five seconds, and a failed one keeps the keys the host had. When rotating dauth's signing keys, add one more step after removing the old key: **restart or refresh every verifier** (each org host replica, accounts, anything else caching dauth's JWKS). That is the step that matters for a compromised key; waiting out the five minutes is enough only for a routine rotation.

Customer nodes may call `/authorize` too, once `ISSUER_ADMIN_DIDS` (node-control) registers their dauth with `PUT /admin/issuers/:nodeId`; `GET /admin/issuers` lists them and `DELETE` removes one. A registered node's token is good for the DIDs registered for it and for `/authorize` only, and those DIDs may call it only with a token from that node's own dauth, not one signed in at this host's issuer. Each of them but `did:dimo:dauth` must have an alias beside the node's dauth in its document (`alsoKnownAs`: `din.<H>` for the issuer `https://dauth.<H>/signin`, as written there, without scheme or port), or the `PUT` is 400 `did_unnamed`. This host asks `DIRECTORY_URL` for the document at every try, past a mirror's copy, and remembers none; it doesn't ask again about a DID that the node has registered for the same issuer, so a registration can be repeated whatever became of the document. When the directory doesn't answer the `PUT` is 503 `temporarily_unavailable`: try again. These settings limit how fast registered nodes may call it, on each replica; past the first three a node gets 429 with Retry-After, and `ISSUER_DIDS` are not limited by them. None can be turned off.

| Setting | Default | Limits |
|---|---|---|
| `NODE_RATE_LIMIT_RPS` | 70 | requests a second from one node |
| `NODE_RATE_LIMIT_BURST` | 140 | one node's burst |
| `ALL_NODES_RATE_LIMIT_RPS` | 100 (bursts of 200) | requests a second from all registered nodes together, shared equally when they want more; keep it at half the directory's `RATE_LIMIT_RPS` (200) or less |
| `AUTHORIZE_CONCURRENCY` | 4 | questions of one asker that are answered at once: of a node, whichever of its DIDs asks, or about one `caller` that one of `ISSUER_DIDS` asks for, its `background` questions by themselves. The others wait up to 2 s. Then a node gets 503 `busy`, and an own issuer 500, since `busy` would stop what it asks for others |

**Capacity.** vt and din remember a grant for a minute, each replica for itself. So the requests a second are **active cars x (vt replicas + din replicas) / 60**. din asks about a car when a relay sends its events, vt when a webhook's condition is met. With two replicas of each, and a webhook that is met for every car, the default 70 a second is enough for 1,000 active cars on one node, which is as many as DIMO's relay connects to one, and the default 100 for 1,500 on all nodes together. In simulation, a node at its limit was never late, and one with a fifth more cars was late 13% of the time. For more cars:

| Active cars on one node | `NODE_RATE_LIMIT_RPS` / `_BURST` | `ALL_NODES_RATE_LIMIT_RPS`, at least | Directory `RATE_LIMIT_RPS` / `_BURST` | `DPOP_MAX_PROOFS_PER_SUBJECT` |
|---|---|---|---|---|
| up to 1,000 | 70 / 140 | 100 | 200 / 400 | 15000 |
| 2,500 | 180 / 360 | 180 | 360 / 720 | 36000 |
| 5,000 | 340 / 680 | 340 | 680 / 1360 | 72000 |

- What a question costs depends on what is written about the car, and the rates don't know that. An ordinary one is 10 to 40 statements, one after the other, and one about a large fleet with many roles and bookings up to 80. Past 200 statements, or 512 KiB of records, it is a costly one, and an asker has a single turn for those: the next waits up to 2 s for it, without a connection, and then gets the same as one that waited for `AUTHORIZE_CONCURRENCY`. So who asks costly questions holds up itself. Every question has 4 s, waiting included, and then says 500 as if it took too much to read, never a refusal.
- With 0.5 CPU, 10 connections and the database 1 ms away or nearer, 67 questions a second from one node (1,000 cars), and 100 a second about one caller, such as a relay or an oracle that sends for many cars, were all answered, 95% of them within 0.4 s, and mostly within 0.05 s. Beside a node with 70 costly ones a second the others mostly got theirs within 0.25 s. In 3 of 71 runs of 15 s, each time while other work kept the machine busy, everybody waited for seconds; with 4 connections it was 6 of 63, in quiet minutes too. So give each replica 10, with `pool_max_conns=10` in `DATABASE_URL`: the default is 4, or the number of the machine's CPUs if that is more. Many callers at an own issuer are many askers: what they cost together has no limit here.
- The first two rows were simulated; the third is the same arithmetic.
- `ALL_NODES_RATE_LIMIT_RPS` is for this node alone: add what the other nodes use at the same time. The directory's limit is twice that, so this host's own issuers keep half.
- `DPOP_MAX_PROOFS_PER_SUBJECT` counts one DID's proofs over six minutes, on all replicas together. At 15000 it stops vt's DID, or din's, at about 41 requests a second, whatever `NODE_RATE_LIMIT_RPS` says. A caller at this host's own issuer has as many again for requests that only take access back.
- A proxy in front of this host or the directory may have its own limit for each client address. dimo-node's Traefik allows 100 a second on each of its pods, which one node passes at 1,500 cars.
- Where only vt asks, half of this is enough.
- After a cold start every active car is asked about at once, so the first answers take about a minute even at the right rate. Meanwhile vt delivers readings late and din may answer relays 503.

**What this host remembers of a car, and for whom.** It keeps a car's control state for `CONTROL_CACHE_TTL` (30 s), and an answer from it comes quicker. So that nobody can tell by that what a car just did, a question to `/authorize` that something the car sent is the reason for carries `"background": true`, and what it leaves is found only by the same node's background questions (this host's own issuers count as one node). These carry it: din's when it admits events, and vt's when it evaluates a reading or checks a waiting webhook call again. Not dauth's, vt's for its API, or the relay's when somebody connects a car: a question counts as a person's unless a reading is known to be its reason.

**What a request may write and read.** Nothing here can be set.

- A request body has at most 256 KiB (413 with plain text past it), and one to `/authorize` 32 KiB.
- A record has at most 64 KiB, and one key at most 1,000 versions of 4 MiB together. A write past that answers 400.
- **No limit refuses what takes access back.** Whatever a key has had, its record can be tombstoned, and changed so that it gives less: an earlier `until` of a custody leg or `leftAt` of a membership, and for a grant or role an earlier last day, less data or fewer abilities, with nothing else different. For any other change that gives less, tombstone the record and write it again. A record that was tombstoned can be written again under the same key. But where the versions of a membership's key are more than a request reads (below), write it again under another key once the old one is tombstoned: a request goes through all of a key's versions. A role's versions count under every key, revoked or not: give it to another DID of the member's instead. A caller past `DPOP_MAX_PROOFS_PER_SUBJECT` has a second share, as large, for these requests, for `/revoke-authored-by` with `uris` and for approving a change that gives less; what else it sends is refused and doesn't use that share. A request that revokes has memory of its own (below). The org itself can always revoke; a member whose roles in the org are more than a request reads can't, as nobody can tell what they may do.
- A request reads at most 8 MiB of records, and 2,000 roles and memberships, revoked ones included. What needs more has no answer: `/authorize` and proofs say 500 and never refuse, and other routes 500 with the code `too_much`. Two things are read by themselves, each with the whole limit: every record of a list that is checked for whether the caller may see it (one that takes more ends the list with `too_much`), and the places in which `/authorize` looks, below.
- **Which grant answers.** Without a `uri` the answer is the first root or grant that gives all of the abilities asked for, in the order below; when none does, it is the one that gives the most of them, the first of equals. It is always what that one gives by itself, with its own `chain` and `events`: several aren't joined, so a caller with one grant for telemetry and another for location, who asks for both, gets one. Ask for each by itself then. An org's member needs all the abilities asked for in one role. A question that no grant gives in full reads as much as one that is refused, but skips grants that have no more of the abilities than what was found.
- **Whose records count for whom.** `/authorize` with a `uri` reads what belongs to that one grant and those above it, and the caller's roles in the org that the grant is to. Without a `uri` it looks at the caller's roles with the controller, then at the grants under the controller, and for history at the same two of former controllers. When the grants are too much together, it looks at the controller's own, and then at up to 50 of those that may be passed on, one by one and each with a part of the limit. Each grant that the caller could use then has a part of its own as well, and so has each former controller's roles. So what a party writes under its own grant, or about the caller's roles with it, takes nothing from anybody who has a way of their own. What it finds that way may allow; it still doesn't refuse, and what it allows may cover less time, or fewer of the abilities, than the caller has. An error is left for
  - everybody who needs a grant and doesn't ask with its `uri`, when the controller itself wrote too much over the vehicle;
  - everybody under one of the controller's grants who doesn't ask with a `uri`, when it was somebody under that same grant;
  - an org's member who has more roles there than are read, for what that org may do;
  - everybody who asks for a live ability such as `command:unlock`, the controller too, when it was somebody whom the controller lets hold the vehicle exclusively or let others: a hold that isn't read can't be ruled out. A question about history alone looks at holds only to say why it is refused (`exclusive_hold` when somebody else has the vehicle and the grant gives no history yet), and is refused all the same, as `not_covered`, when they can't be read.
- In an org's own routes what counts is what its members wrote. `/descendants` and `/orgs/:org/vehicles/:vehicle/access` are the exception. They list also what was passed on under the org's grants, by those the grants were given to, and are `too_much` as a whole. `/descendants` of one grant reads only what is under that grant.
- Where either side of a grant may take it back, a member of one side can, whatever the other has written about their roles.
- Lists come in pages of at most 4 MiB. `GET /orgs/:org/:collection` and `/commits` go on with `?after=`, and **only an empty page is the end**. `GET /me/roles` and `/me/delegations` have at most 1,000 entries and name the rest in `next`, which goes into `?after=`; without `next` it was all. An org that gave the caller too many roles to judge is named in `unread`, and a delegation that takes too much to judge is refused as `too_much`. `/pending` and `/orgs/:org/delegations/:rkey/vehicles` have `next` as well, and so does `/revoke-authored-by`, where it goes into the body as `after`. A page with `next` may be empty. The last of these lists names a vehicle that takes too much to judge in `unread`. `/me/...` and `/revoke-authored-by` go by the time of the last change, so a record that changes between two pages comes again: go by `uri`, the later one counts.
- All requests together hold at most 76 MiB of what they read, in three parts that take nothing from each other: 24 MiB for `/authorize`, 20 MiB for what revokes (every `DELETE`, `/revoke-authored-by` with `uris`, a custody leg or membership that has its end, and a grant or role that is changed so that it gives less), and 32 MiB for the rest. In each part large requests have at most 16, 16 and 20 MiB, and one caller 12, 8 and 16 MiB. A registered node is one caller, whichever of its DIDs asks. The host's own issuers ask for everybody and have no limit of their own. What one caller may have is enough for the largest request there: the org itself revokes as many records at once as fit into a body, some 1,800, and a member, whose authority is read for each, some 600. Once a request is answered it counts with the size of its answer, until that is sent. Past any of these a request answers 503 with `Retry-After` and the code `busy`. In a container the process keeps itself under 90% of the memory limit, unless `GOMEMLIMIT` says otherwise. 256 MiB is enough.
- A database statement for a request has 8 seconds, unless `DATABASE_URL` sets a `statement_timeout`. (`/authorize` ends sooner, as each question has 4 s.) A request whose statement takes longer answers 503 with `Retry-After` and the code `busy`, or `temporarily_unavailable` while its credentials are checked. What the host does at its start, to reload the issuer registry and to delete old proofs has no such limit.

### Count what is over the limits

Before the first deploy of a version with these limits over a database that had none. It only reads, on the old schema as well. Each query should find nothing:

```sql
BEGIN READ ONLY;
-- Keys past 1,000 versions or 4 MiB. Their live record can only be ended or tombstoned, and then written again: past 8 MiB, with 1 KiB more for each version, a membership under another key and a role for another DID.
SELECT org, collection, rkey, count(*) AS versions, sum(octet_length(record)) AS bytes
FROM commits GROUP BY org, collection, rkey
HAVING count(*) >= 1000 OR sum(octet_length(record)) > 4 * 1024 * 1024 ORDER BY bytes DESC;
-- Writes over 64 KiB that wait for approval. They can only be withdrawn.
SELECT org, id, collection, rkey, committed_by, octet_length(record) AS bytes
FROM pending WHERE octet_length(record) > 64 * 1024 ORDER BY bytes DESC;
-- Who has more roles in one org than are read for a request, revoked ones and all versions included. What they ask there is an error.
SELECT org, record_json->>'assignee' AS member, count(DISTINCT rkey) AS roles, sum(octet_length(record)) AS bytes
FROM commits WHERE collection = 'network.dimo.org.role' GROUP BY 1, 2
HAVING count(DISTINCT rkey) > 2000 OR sum(octet_length(record)) + 1024 * count(*) > 8 * 1024 * 1024 ORDER BY roles DESC;
COMMIT;
```

### Requests

Request bodies must be uncompressed: any `Content-Encoding` but `identity` is 415.

Under `/orgs` the org itself may write anything to its own repository, subject to the same approvals as anyone. Anyone else is a member only through a live `network.dimo.org.role` record, and each write takes the ability plan §3.2 names over the record's scope: `delegation:create` plus the abilities handed out for a delegation, `org:members` plus the abilities handed out for a role, `tag:write` for tags and memberships (plus, for a membership, the abilities of every delegation over the tag, spec §9.2), `org:admin` for control openings and `delegation:create` over the vehicle for custody. Delegations and roles pass `delegation.CheckCommit` under the policy the member's role names in `constraints.policy` (`default`, or `rental-booking` for a booking service); a write the policy wants a second approval for answers `202 {pending, uri, reasons}` and commits when somebody else approves it: the org, or a member holding `delegation:create` (`org:members` for a role, `tag:write` for a membership) over its scope. An org's first role therefore carries no live abilities, and its booking role waits for that admin. Reads take any live role; the openings and the commit log take `org:admin`.

| Route | What it does |
|---|---|
| `POST /orgs/:org` | Registers the org on this host and mints its `#dimo_org` key (or, under the local signer, takes one as `{"privateKey": <base64 PKCS#8>}`). Only the org itself may call it, with an `approve` token, and only once its DID names this host as `#dimo_org_host`. Returns the did:key to publish with `dimocli update --org-key`; `dimocli create --org-host` does the whole round (create, sign in, register, publish), retrying a 503 once and reading the key back on a 409; `dimocli register --did <org>` finishes a run that failed after the genesis, and is safe to run again. A register is charged only once it will make a key, so one refused (403), malformed (400) or for an org already here (409) spends nothing; then per caller (`REGISTER_RATE_LIMIT_PER_CALLER_PER_MINUTE`, 3), against a daily cap on new orgs counted across replicas (`ORG_REGISTER_MAX_PER_DAY`, 200, logged at error level when hit) and host-wide (`REGISTER_RATE_LIMIT_PER_MINUTE`, 10): 429 with Retry-After. A KMS register that should be retried answers 503. |
| `GET /orgs/:org` | The org's key, to anyone signed in; its log head too, to the org and its members. |
| `PUT /orgs/:org/:collection/:rkey` | Creates or updates a record. `POST /orgs/:org/:collection` does the same under a fresh TID. |
| `DELETE /orgs/:org/:collection/:rkey` | Tombstones a record: by a principal its `revocableBy` names, or a member of one holding `delegation:create` (`org:members` for a role) over its scope. |
| `GET /orgs/:org/pending` | Writes awaiting approval. `POST /orgs/:org/pending/:id/approve` commits one as the caller's approval; the author and the recipient cannot. A pending write the caller could neither see nor approve answers 404, as an unknown id does. `DELETE /orgs/:org/pending/:id` withdraws one. |
| `POST /orgs/:org/revoke-authored-by` | `{member, since}` lists the live records whose current version the member committed after `since`; with `uris` it tombstones that reviewed set as one batch, every tombstone checked as a `DELETE` first. |
| `GET /orgs/:org/:collection[/:rkey]` | Lists live records, or reads one (a tombstoned record answers 410 with its last body and who revoked it). |
| `GET /orgs/:org/delegations/:rkey/proof?vehicle=` | The §11.3 coverage proof for one delegation over one vehicle, evaluated now: for the delegation's recipient or the org. Verify it offline with `pkg/proof.Verify` or `dimocli verify-proof`. |
| `GET /orgs/:org/delegations/:rkey/descendants?vehicle=` | Every live delegation below this one, across the host's repositories: what its recipient passed on, what those recipients did, and so on, each resolved over the vehicle or listed with its refusal code (§9.3): for the org. |
| `GET /orgs/:org/commits?after=&limit=` | The commit log, for sync and offline verification with `repo.VerifyLog`. |
| `POST /authorize` | For the issuer: `{uri, caller, clientId?, vehicle, abilities, background?}` runs `delegation.Evaluator.Authorize` at the host clock and returns the coverage plus `at`, or 403 with a `code` (`not_covered`, `exclusive_hold` with the `suspended` abilities, `unauthorized`, `revoked`, `not_valid`, ...) and 404 for a record that is not here. `at` in the request is refused in v1. |
| `PUT /parties/:did` | Admins record `{kind: person\|org, operator}` for a DID (plan §1 decision E). `GET` reads it. An org with no row is an org and not an operator; any other unlisted DID is nobody in particular. |

### Booking SDK

`pkg/agreement/booking` is what an operator's booking service links (plan §5, decision F). `Client.Sync(ctx, agreement, catalog, now)` compiles the agreement with `agreement.Compile` and brings the operator's repository into line with it: custody legs under `bookingID:<leg start>`, every compiled grant under its stable key, and a tombstone for every key `agreement.Keys` lists that the compilation no longer produces (custody after the return, roadside once the incident closes, everything after a cancellation before pickup). It is stateless and idempotent, and can be called on a timer: it reads each record first and writes only what changed (`OpUnchanged` for the rest). It writes as the booking service with the identity token its role was written to, and returns the host's answer per write; a write the host parks for approval is reported as `OpPending` rather than as an error. The host never learns what a booking is.

Tests run against the in-memory store by default; `make test-postgres` also runs them against a local `org_host_test` database.

## End-to-end demo

The DID directory (`cmd/did-directory`) refuses to start without `DATABASE_URL` unless `ALLOW_MEMORY_STORE=true`, so a missing database in a deployment is a crash and not a silent in-memory log; the demo scripts set it. `scripts/demo.sh` runs the whole model on one machine: it builds and starts the directory, the org host, dauth and dq (from sibling checkouts, `DAUTH_DIR` and `DQ_DIR`, default `../dauth` and `../dq`) in memory, then walks the RentalCo story of spec §13.1 and the consumer case of §13.3 with a token from dauth's `/exchange` at every step: an org and its fleet, staff roles and a two-person approval, three partner grants including one redelegated through a second repository, a booking compiled by `dimocli booking` through pickup, breakdown and return, a sale by `dimocli transfer`, the buyer's consent, a stolen key answered by `dimocli revoke-since` (the grant written inside the window is void, the insurer's earlier consent stands), a move of another car to a second RentalCo account by `dimocli move` (same era, whole history) and an erasable sale of a third with the buyer's acceptance v2 (see Transfers), the first car's telemetry queried through dq with `dimocli query` under three grants (the renter's, the insurer's from RentalCo, the insurer's from the buyer), each getting the slice its windows allow, and a coverage proof verified by `dimocli verify-proof` after the host has been stopped. dq's data comes from `cmd/dq-seed` in the dq repo, which plays din for an hour of readings. It needs `go` with cgo (dq embeds DuckDB), `jq`, `curl` and `openssl`, and ports 3000 and 8080 to 8082 free (`DQ_PORT`, `DIRECTORY_PORT`, `ORG_HOST_PORT`, `DAUTH_PORT` move them).

```
./scripts/demo.sh                 # straight through, about 90 seconds
DEMO_PRESENT=1 ./scripts/demo.sh  # for a room: one step per screen, a keypress between steps and before the key moments
```

DIDs are shown by name (RentalCo, car-1, Renter) throughout; the closing summary lists the real identifiers. In presenter mode a token prints as one line per grant: abilities, window, chain.

`dimocli create --org` makes a secp256k1 root (the type of a Turnkey org root) when the key stays in the keystore. ES256 proofs need P-256, so `signin`, `exchange`, `query` and `booking` sign dauth's challenge with such a root and bind the token to a P-256 DPoP key kept beside it (`<did>.dpop.json`), which `dimocli dpop` then uses. A transfer or a move to a custody key the new controller supplies takes their acceptance (see Transfers below). `--public-opening` on `dimocli create`, `transfer` and `revoke-since` marks the new control opening public, so the org feed carries it whole (decision 47); it does not change the commitment.

The `dimocli` commands it uses beyond DID operations: `signin` (an identity token from dauth), `exchange` (sign in, DPoP-prove the DID's key with its `#signing` key, mint an access token for one delegation over one vehicle; `--claims` prints what the token carries, `--client` attests an app with an assertion signed by the app's key and bound to the caller's DPoP key), `query` (mint as `exchange` does, then send a GraphQL query to dq with the token and a DPoP proof for the request), `booking` (sync an agreement JSON to the operator's host as the booking service, under `agreement.RentalCatalog`) and `verify-proof` (check a fetched coverage proof against the directory's `#dimo_org` keys and era log).

## Transfers

A car changes hands in three ways. Each is one directory operation, signed by the car's current custody key, and each hands custody to a key the new side supplies.

| | Operation | Era | The old side keeps | The new side's hard delete reaches |
|---|---|---|---|---|
| **Move** between two accounts of the same owner | `dimo_move` | the same: only its commitment changes | nothing of this era; eras it held before its own `revoke-since` stay with it | the whole era, and back through revoke-since and erasable eras |
| **Sale, protected** (the default) | `dimo_transfer` with `dimo_prior_era: protected` | a new one for the buyer | reading its own eras | only the buyer's eras |
| **Sale, erasable** | `dimo_transfer` with `dimo_prior_era: erasable` | a new one for the buyer | reading its own eras until a delete erases them | the seller's eras too, back to the first era a protected sale or the genesis opened |

The seller's choice is the marker service `"dimo_prior_era": {"type": "DimoPriorEraMode", "endpoint": "protected" | "erasable"}`. The directory takes it only on a `dimo_transfer`, as its only service; no marker reads as protected. `dimocli transfer` always writes it, protected unless `--erasable` ("Let the new owner delete your data from before the sale?"), copies none of the car's other services (it names any it dropped in one line), and `rotate`, `revoke-since` and `move` drop a marker the head carries.

The new side accepts with its custody key. `dimocli custody-proof --car <car> --to <them> --key-file <file> [--generate]` signs one of two texts, each line joined by `\n`, as a base64url r||s signature over the SHA-256 of the UTF-8 bytes:

- v1, `DIMO custody acceptance v1`, `Car: <car>`, `To: <them>`, `Era: <next era>`: for a transfer where the seller makes the buyer's opening (`dimocli transfer --new-custody-key --new-custody-proof`), as before.
- v2, `DIMO custody acceptance v2`, the same three lines, then `Kind: move|transfer` and `Commitment: <controlCommitment>`: the new side made its own opening and keeps it. `--commitment` signs over a commitment made elsewhere (the SDK); `--opening-file <path>` makes the opening there and signs over its commitment. `--kind move` needs v2, and its era is the current one; a transfer's is the next.

With v2 the seller passes the commitment on: `dimocli transfer ... --commitment <c> [--erasable]`, or `dimocli move --car <car> --to <them> --new-custody-key <k> --proof <p> --commitment <c>`. dimocli checks the proof against that commitment, kind and era, and that `--to` is a live DID, before signing, uses the commitment as given and stores no opening. `effectiveAt` is now, in whole seconds, and always after the era start, as the directory requires. `scripts/demo.sh` step 7 runs a move and an erasable sale.

A move can't prove "same owner": both accounts' consent is the check. The directory refuses a move to any commitment the car's log has held, so an opening a move replaced never verifies again. What remains is time-bound. The org host caches control state for 30 s, so for up to about 30 s after a move it still accepts the old account's opening, and the old account can keep minting tokens. A move keeps the era number, so dq can't tell those tokens, or any minted before the move, from the new account's: each lasts until it expires, up to 2 h for a history token and up to 5 min for a live one (command abilities such as `command:unlock`). After a sale, dq's era check refuses them, as the era changed. The old account's shares stop verifying when the host re-reads control state, and work again once the new account re-issues the ones it keeps.

## Sharing and deleting vehicles

For a fleet whose keys are in dimocli's keystore. `-vehicles` takes a DID, several with commas, or a file with one a line (or a CSV with them in the first column). `dimocli relay connect` prints each vehicle's DID, and keeps them all in `~/.dimo/keys/<controller>.vehicles.json`, which `-vehicles` takes as it is. The vehicles that were disconnected since are in it too. Every command says what it will do and asks; `-yes` answers for a script. It prints one line a vehicle, exits with an error if any failed, and can be run again: what is done stays done.

```
dimocli grant  -vehicles <did|file> -to <did> -abilities <ability,...> [-controller <did>] [-yes]
dimocli revoke -vehicles <did|file> -to <did> [-controller <did>] [-yes]
dimocli delete -vehicles <did|file> -erase [-yes]
dimocli delete -vehicles <did|file> -keep-history [-yes]
```

- **`grant`** lets an app, a person or a relay do what `-abilities` names with each vehicle: `telemetry:read`, `location:precise`, `location:approximate`, `events:read`, `documents:read`, `raw:read`, `summary:read`, and `telemetry:write` for a relay of your own. The vehicle's node must list that relay as well. There is one such grant for each recipient and vehicle, `at://<controller>/network.dimo.delegation/grant-...`, and another `grant` takes its place, so to take back a part, grant the rest. It also writes the vehicle's control record to the org host if it isn't there or is from an earlier era, and refuses a vehicle that is deleted, or that the controller doesn't control now. So after `revoke-since`, run `grant` and `relay connect` again for these vehicles: both write their grants again when they are from before it. The org host needs up to half a minute to see the operation, so a run that is refused right after it goes through when it is repeated.
- **`revoke`** takes back every grant over the vehicle to that recipient, whatever program made it. Grants over a tag stay, and it warns of them. An access token that is out already works until it ends, up to 2 hours. To stop DIMO's relay use `dimocli relay disconnect`, which takes the vehicle off its list too.
- **`delete`** deactivates the vehicle's DID for good, with the custody key in the keystore. One of the two flags is required, and neither can be changed later. With `-erase` (the tombstone's `dimo_delete` is `hard`) the vehicle's node stops answering about it within seconds, and removes its rows and files within 15 minutes, older data files within about 3 days and backups within 11, with the settings a DIMO node has. It finds the deletion in the directory's feed by itself. Data from before a sale goes only if the seller allowed it (Transfers, above), and the command says so before it asks. With `-keep-history` (`soft`) nothing is erased, and whoever the vehicle was shared with can go on reading what is from before. Either way the directory keeps the DID's own history, and what DIMO itself has of the vehicle, in the DIMO app and its APIs, isn't touched. A vehicle connected again after that gets a new DID.

