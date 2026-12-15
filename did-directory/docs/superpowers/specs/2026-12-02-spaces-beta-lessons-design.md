# Pushed revocation, sync, acceptance, notices and host moves

**Date:** 2026-12-02
**Status:** Draft for review. Nothing here is built. Phase 1 (§3.2) is the work to schedule now. Everything in §4–§8 waits for the triggers in §3.3. Decisions 43–45 were settled on 2026-12-02, and 43 and 45 were then revised the same day when the push engine moved to Phase 2. On 2026-12-03, §3, §8 and §9 were checked against did-directory, dauth, dq and dimo-node on `main`. Decision 44 was revised then: dq serves only history, so failing open for history failed open for everything.
**Builds on:** `2026-09-16-dimo-orgs-fleets-delegation-design.md` (§2, §6, §11, decisions 1, 3 and 27, §20) and `../plans/2026-09-22-org-host-plan.md` (§3.5, §5, §7).
**Prompted by:** the atproto Spaces public beta of 2026-12-01. Sources are listed at the end.

---

## 1. Summary

The Spaces beta confirms §2 of the design spec. Spaces is not our permission model, and our org repository should not become a Space (§2 below). The beta does ship answers to five problems that we have marked open or not built. This spec designs all five in our terms, but builds only a small first phase now (§3):

| # | Problem today | What Spaces or Atmosphere Groups does | What we build | Where |
|---|---|---|---|---|
| 1 | A revoked grant's tokens stay valid until they expire: 15 minutes for live abilities, 2 hours for history. Nothing tells dq. After a sale, a token minted before the sale with an open-ended window reads the new owner's data until it expires. | Short credentials, plus the authority pushes revoked credential ids (`notifyCredentialsRevoked`). Hosts keep each id for the credential's maximum lifetime. | dauth registers each token's `jti` when it calls `/authorize`. The host re-evaluates the registrations that a commit or a control change touches, and publishes the `jti`s whose coverage shrank. dq refuses them. | org host, dauth, dq |
| 2 | Nothing says how org commits, revocations and notices reach other services and other nodes. `ORG_COVERAGE` is planned as a NATS stream inside DIMO's cluster. | A notice only says "this changed". The receiver pulls the data from its source and verifies it. | NATS JetStream for every service-to-service feed, in the cloud and in the single binary. Streams carry signed commits, and receivers verify them as a mirror does. Nodes join as leaf nodes that dial out, so a node behind NAT works. | org host, dauth, dq, dimo-node |
| 3 | Grantee countersignature (decision 3) is not built. | Membership has two sides: the group writes `membership` and the member writes `confirmation`. | A detached acceptance signed by the grantee's own key, stored by the grantor's host beside its grants. A grant with `terms` waits for it. | org host, `pkg/proof`, dimocli |
| 4 | Lender notification (decision 1) and the dissolve notice (§2) are not built. | In Atmosphere Groups, each user hosts an `inbox` space that any group may write an invite to and only the user reads. | An inbox per DID on an org host, written with notices signed by the sender's `#dimo_org` key. | org host, DID document |
| 5 | Nothing says what moves when an org changes host. A proof whose commits predate a `#dimo_org` rotation does not verify (`pkg/proof/anchors.go:28`). | The signed group state migrates. Join requests, the moderation queue and OAuth sessions stay behind. | The new host imports the signed log, and each commit is verified against the key in force when it was made. Everything else stays behind. | org host, `pkg/repo`, `pkg/proof` |

A sixth item corrects the design spec where it is out of date (§2 and §6.2). That correction lands with this spec.

**What we build now** is not the table above: era-bound tokens, 5-minute live tokens and per-period commit keys (§3.2). They close the leaks that matter today without adding any stateful service.

## 2. What the beta says, against what our §2 said

| Topic | Our §2 (2026-09-16, from proposal 0016) | Public beta |
|---|---|---|
| Credential lifetime | 2 hours | 10 minutes by default, 60 at most |
| Credential binding | DPoP | HTTP Message Signatures (RFC 9421) with a P-256 `did:key` that the app supplies (`cnf.kid`). Not DPoP. |
| Revocation | Delete the space | Expiry, plus `com.atproto.space.notifyCredentialsRevoked` naming `jti`s. Repo hosts refuse those and keep them at least 60 minutes. |
| Who decides access | The authority decides membership | Still the authority. The new `managedspace` policy asks an app (`managingApp`, `checkAccess`), but the answer is read and/or write per account for the whole space. |
| Repository integrity | Not covered | An LtHash set-hash digest with HMAC authenticity. Public repos use signed MST commits instead. A third party cannot verify a space repo. |
| Sync | Not covered | There is no firehose. `authorizeSpaceSync` registers a notify endpoint, a notice only says a repo changed, and the syncer pulls from the writer's host. |
| Identity | Not covered | The authority resolves as an atproto account (`#atproto_pds`, `#atproto` key), so it must be did:plc or did:web. A did:dimo cannot be an authority. |

The `managedspace`, notice-format and HMAC rows come from parts of proposal 0016 that we read only in summary. The atproto site says its spec page is not complete, and the beta may still change. Nothing in the design below depends on those details being exact.

## 3. Phasing and decisions

### 3.1 Why phase it

The first draft built all five items at once. That is about six new pieces of infrastructure across three repositories: registrations, read-set indexes, re-evaluation workers, three notice feeds, an inbox and an import path. Most of it serves a topology we do not run yet. v1 is one org host serving every org, self-hosting is out of scope (plan §2), and dimo-node deploys neither an org host nor a mirror. The risks we actually carry today are narrower:

| Risk today | Exposure | Cheapest fix |
|---|---|---|
| After a sale, an insurer's token minted before the sale reads the new owner's data. Its window is open-ended (`pkg/delegation/interval.go`: nil ends are unbounded). | up to 2 h | Bind each token grant to the vehicle's control era. dq refuses the token once the era moves. |
| After a sale, the seller's controller token (decision 30) minted before the sale still reads the sold car's data. Once a service executes commands under dauth tokens, it would still send them too. | up to 2 h for data; commands: none yet, because no service executes `command:*` under a dauth token | The same era check, in dq now and in the command service when one is built. |
| After a return, the renter's unlock token still works. After a pickup, the operator's command token still works during custody. A departed member's tokens still work. | up to 15 min, once a service executes live abilities | Live tokens last 5 minutes. |
| A grant is tombstoned without a sale: an insurer's contract ends, say. Its history token keeps reading data in the grant's windows, including data recorded after the revocation. | up to 2 h | None in Phase 1; this is the residual we accept. Pushed revocation (§4) is the fix, and a customer objecting to it is the trigger. |
| A proof whose commits predate a `#dimo_org` rotation does not verify (`pkg/proof/anchors.go:28-30`). | every rotation | Verify each commit against the key in force when it was made (decision 42). |

The era check plus 5-minute live tokens cover the high-harm cases at a small fraction of the push engine's cost. They add no new stateful service, and the push engine (§4) stays available if they turn out not to be enough. Everything else waits for a concrete trigger (§3.3).

### 3.2 Phase 1: build now

1. **Commit keys by period (decision 42), #41.** Each commit verifies against the `#dimo_org` key in force at its `committedAt`, from the org's audit log, so a rotation no longer breaks every proof. A retired key can still sign a commit dated inside its own period. That is accepted, because what it buys is bounded by control, not by the key (§8, "Forgery"). It reaches proofs, never `/authorize`, and a grant it forges covers only the eras the org itself controlled.
2. **Era-bound tokens (decision 46).**
   - **Host.** The `/authorize` answer (`AuthorizeResponse`, `internal/orghost/authorize.go`) gains `era`: `state.EraAt(at).Number`, the era in force at the evaluation time, taken from the same control state the evaluation read. Every path reaches the chain's root, which reads control state (`pkg/delegation/evaluate.go`, `root`), so this adds no read. One request evaluates against one control state: the host pins the first read of the vehicle for the whole request, so an anyGrant search, or the two reads of an `afterTransfer: drop` basis, cannot straddle a cache expiry and pair one state's coverage with another's era. A tombstone closes the final era at its `effectiveAt`, and until then the evaluator still answers from that era, live abilities included, so the answer names it. Once no era is in force, the answer carries no `era`, and dq refuses the grant as it refuses any grant of a deactivated DID.
   - **Which era.** The host and dq both use `EraAt`, never `State.Current()`. A transfer's `effectiveAt` may lie up to 5 minutes ahead of the registry clock (`did.MaxClockSkew`). In that window `Current()` already names the buyer's era while the seller still holds the car, so dq would refuse every token for the car, the seller's included.
   - **Encoding.** The genesis era is number 0, so `era` is never `omitempty`: it is a `*uint64` in the answer and in the grant. Otherwise era 0 is indistinguishable from a grant that carries none.
   - **dauth.** Each grant in the access token carries that `era`. A token names one vehicle (`internal/exchange/handler.go`), so every grant in it carries the same value. The `/authorize` answer is decoded leniently (`internal/exchange/orghost.go`), so a host that ships `era` first breaks no running dauth.
   - **dq.** dq reads the subject's control state (`GET /:did/control` on `DIRECTORY_URL`, the node's mirror once there is one, cached for at most 5 seconds). It refuses the token with 401 `token_stale` when the grant's `era` is behind `EraAt(now).Number`, or no era is in force (the DID is deactivated). A transfer, `dimo_revoke_since` and a tombstone all move or end the era (`internal/did/operation.go`, `ResolveControlState`), so the post-sale leak ends within mirror lag plus cache, about 10 seconds.
   - **Where in dq.** The check is HTTP middleware placed after the DPoP check (`app.go`), and a gRPC interceptor on the fetch port. It cannot live in a GraphQL directive: grant failures there come back as errors inside a 200, and `token_stale` must be a 401 that tells the client to exchange again. A dauth token names one vehicle, so this is one control read per request, even when a query aliases several subjects. On the gRPC port, a call without a token skips every check unless `FETCH_GRPC_REQUIRE_JWT` is on; turn it on wherever era-bound tokens are served. dq reads `era` through dauth's `pkg/tokenclaims`, which it pins, so dq bumps that dependency.
   - **A grant ahead of dq's cache.** A grant whose `era` is ahead of dq's cached state means dq's cache is behind the host's. dq re-reads control state once, bypassing the cache, and refuses only if the grant is still not current. Without this, the buyer's first token after a sale is refused until dq's cache expires, and exchanging again does not help, because every new token carries the same era.
   - **The host's cache.** The host caches control state for `CONTROL_CACHE_TTL` (30 seconds by default, `internal/orghost/resolver.go`). For up to that long after a sale it still answers the old era, and dq refuses whatever dauth mints from it. That fails closed and needs no change. The buyer's exchanges can fail for the same 30 seconds, as they do today.
   - **No answer.** dq serves no live abilities: its schema has no mutations or subscriptions, and latest-value reads are history checks made at the current time. "Serve history" would therefore serve everything, and reopen the post-sale leak for as long as the registry is down. Instead, when dq cannot read control state, because its mirror is stale and the central registry does not answer, it clips each grant's windows at the last time it did read that vehicle's state and found the grant current. It serves what is left and refuses the rest with 503 `control_unavailable`. With no earlier read of that vehicle, it refuses the request (decision 44). It counts and alerts on every such request.
   - **Size.** Small in each of three repositories. The only new dependency is dq reading the registry, which §20 already plans for every node service. dq has no registry client today; it imports only did-directory's `pkg/dpop`, and `pkg/client` serves.
3. **Live tokens last 5 minutes (decision 43, revised).** This is dauth's `EXCHANGE_LIVE_TTL` (default 15 minutes, `internal/exchange/config.go`). dauth sets the lifetime per token, not per grant: a token with any live ability gets the live lifetime, so a token mixing live and history abilities drops to 5 minutes as well. It bounds return, pickup and departure to 5 minutes once a service executes live abilities. None does yet, so setting it now only puts the bound in place before one ships. The cost is one more `/exchange` and `/authorize` per live session every 5 minutes. Measure the p99 of both before and after.
4. **Design spec corrections** (§2, §6.2). Done.

**Rollout.** The host ships first; its new `era` field is additive. dauth ships next, adding `era` to grants and the 5-minute live lifetime. dq bumps dauth's `pkg/tokenclaims` and enforces last. dq refuses grants without `era` only from 2 hours after the last dauth replica ships, once the longest-lived old token has expired. That is a deploy order, not a compatibility path (decision 17).

**Observability.** dq: `token_stale_total`, plus the latency and failures of control-state reads. dauth: exchanges per minute, split live and history. Host: `/authorize` p99. Alert on every `control_unavailable`.

**Tests.** In the demo's sale step, the insurer's pre-sale token is refused with `token_stale` on its next query, and so is the seller's pre-sale controller token. Neither waits for expiry. The buyer's first token after the sale is served, even with dq's cache still holding the seller's era. With the directory stopped, dq serves a grant's windows up to its last read and refuses the rest with `control_unavailable`. In `internal/orghost`, the `/authorize` answer carries the era at host clock, including across a `revoke-since`, era 0 included, and none for a deactivated DID.

### 3.3 Phase 2: build on a trigger

The designs in §4–§8 stay as written and are built only when their trigger fires.

| Item | Build when | Design |
|---|---|---|
| Pushed revocation by token id | A customer or regulator needs revocation of something other than control (a tombstoned grant, a role, custody) faster than 5 minutes for live abilities or 2 hours for history. Or 5-minute live tokens push exchange load past budget. | §4 |
| NATS feeds | `ORG_COVERAGE` is built (§5). The other two streams come with §4. | §5 |
| Acceptance | Legal requires countersignature, and the booking apps can collect a signature at booking. Turning it on before then parks every booking grant that carries `terms`. | §6 |
| Inbox | The first consumer lien or other `revocableBy: either` grant with a lender goes live (decision 1). | §7 |
| Host moves | Self-hosting, or a second org host. | §8 |
| Party repository | A second org host. | §8 |

### 3.4 Decisions

Numbered after the design spec's decision 31. Phase 1 decisions move into its decision tables when they ship.

| # | Decision | Status | Why |
|---|---|---|---|
| 32 | **Revocation is pushed by token id.** dauth registers each token's `jti` at `/authorize`. The host publishes the `jti`s to revoke, and dq keeps a set of them. | Phase 2 | dq never evaluates anything (principle 5). Spaces revokes by `jti` in the same way. |
| 33 | **A registration holds everything its evaluation read.** | Phase 2 | Coverage depends on more than the chain. A member's role is not in `Coverage.Chain` (`useRole` adds nothing to it), and memberships, custody, exclusive holds and control all change coverage. |
| 34 | **Revoke only when coverage shrinks.** | Phase 2 | The booking SDK recommits every live grant on every sync. Revoking on any touch would end every renter's token at each sync. |
| 35 | **Control changes count.** | Replaced by 46 in Phase 1 | The era check closes the post-sale leak without the host following the registry. |
| 36 | **Feeds are NATS JetStream streams that receivers dial out to, never callbacks. NATS carries; it does not vouch.** What crosses a host is signed, and the receiver verifies it. | Phase 2. Revised 2026-12-03 from long-poll. | Every install already runs NATS (dimo-node runs JetStream for din), and the single binary embeds it, so one transport serves the cloud's pods and a node alike. A leaf node dials out, so NAT is no obstacle. Spaces uses callbacks to a public endpoint, and we deliberately do not. Signed commits on the stream keep the mirror's rule: verify, don't trust the pipe. |
| 37 | **Expiry stays the guarantee; push is the fast path.** | Phase 2 | A missed notice costs no more than the lifetime. |
| 38 | **An acceptance is a detached signature by the grantee, stored beside the grant, not a repository record.** | Phase 2, revised | Every repository write stays an act of its org, committed by a member through the write checks. A grantee-written record committed under the grantor's key would open a non-member write path into every repository. A detached signature is self-verifying, so it needs no commit. |
| 39 | **One acceptance per (grantor, grantee, terms).** | Phase 2 | A renter accepts the rental contract once. |
| 40 | **Notices are signed hints, accepted only from a sender with a relationship to the recipient.** | Phase 2, revised | The signature alone would let any registered org write to any inbox. |
| 41 | **A host move carries the signed log and the detached acceptances, nothing else.** | Phase 2 | This matches Atmosphere Groups, whose host-private state does not migrate. |
| 42 | **A commit verifies against the key in force when it was made.** | Phase 1 (#41). Blocked and unblocked 2026-12-03. | Every rotation of `#dimo_org` breaks proof verification today. `committedAt` is the signer's own word, so a stolen retired key can forge backdated commits. Those reach proofs only, and cover only the org's own eras, never a later owner's (§8, "Forgery"). A checkpoint under the new key closes it if that is ever not enough. Review, 2026-12-03: the first key covers commits made before it was published, each rotation has 5 minutes' grace either side, and a deactivated org anchors nothing. |
| 43 | **Live tokens last 5 minutes, history tokens 2 hours.** | Phase 1. Revised 2026-12-02 from 15 minutes, once push moved to Phase 2. | Spaces' answer: short expiry is the primary revocation mechanism. Commands are rare, so the extra exchanges are cheap. History keeps 2 hours: the era check covers the case that leaks another party's data. The residual is a revoked grantee reading its own former grant's windows for up to 2 hours (§3.1). |
| 44 | **When dq cannot read control state, it serves nothing past the last state it confirmed.** It clips each grant's windows at its last successful read, refuses the rest with 503 `control_unavailable`, and refuses a vehicle it never read. A stale revocation list in Phase 2 (`REVOCATION_MAX_LAG`, 60 seconds) falls back to expiry (decision 37). A service that executes live abilities refuses them while either is stale. | Phase 1. Revised 2026-12-03 from "refuse live, serve history". | Every dq read is history, latest values included, and an open-ended window is exactly what leaks after a sale. Serving history unchecked would reopen that leak for as long as the registry is down. Clipping at the last confirmed read keeps every answer one the registry backed. |
| 45 | **Party attributes are DIMO-signed records in one public repository that every host reads** (§8). | Phase 2. Revised 2026-12-02 from settled. | It only matters with a second host. Until then, proofs carry party attributes on the host's word, a known limitation. |
| 46 | **Each grant carries the vehicle's control era, and dq refuses a token whose era is no longer current.** | Phase 1 | It closes the post-sale leak in about 10 seconds with no new stateful service. A service that executes commands makes the same check when it is built. |
| 47 | **A control opening is private unless its controller marks it public (`"public": true` on the opening record). A private one goes on the stream redacted; a follower takes it whole from the org's host, as a feed reader, verifies it, and hands it to Apply withheld: a tombstone of its record key with no record or signature. A public one travels whole.** | Built (#42). Narrows decision 21. | Decision 21 keeps openings on the host, and a self-hosted host's feed goes to DIMO's hub. A redaction cannot be verified, since the CID covers the record it leaves out. A follower that moved past one on the next commit's prev alone would let the org's own host hide any commit, a revocation for instance, by calling it an opening. So private openings stay off the broadcast stream but reach the host's `FEED_READER_DIDS`. Keeping them from feed readers too would need commits signed over a header and a record digest; the commit format stays as it is (2026-12-03). The flag sits on the signed record, so it moves with the org's log; the commitment does not bind it. |
| 48 | **A feed message's ID is the commit's CID.** | Built (#42) | Org and seq would let any publisher take the ID of an org's next commit and have the genuine one dropped as a duplicate. Caught by the self-hosted test. |

---

## 4. Pushed revocation (Phase 2)

**Before building this, plan for:**
- **Fan-out.** A commit that claims exclusivity over a tag touches every vehicle in the tag. At 10,000 cars with live tokens outstanding, one commit re-evaluates thousands of registrations. It needs touches coalesced per registration and a per-commit budget, with a fallback that revokes without re-evaluating once the budget is spent.
- **Coupling.** Every exchange becomes a host write, so the host's write latency is added to every token minted.
- **Divergence.** "Coverage shrank" must shape grants exactly as dauth does: grouped by windows, restricted to the requested abilities and vehicle. Share golden vectors between did-directory and dauth, as `cmd/didvectors` does for the registry.
- **A cheaper middle step.** Revoke only on tombstones of records in the token's chain. That needs no read sets, but it misses roles and custody: 5-minute live tokens bound those, and history would keep up to 2 hours.

### 4.1 Registration

`POST /authorize` gains an optional `register: {jti, exp}`. When the answer is 200, the host stores a registration with these fields:

- `issuer`: the authenticated caller, which is already restricted to `ISSUER_DIDS`
- `jti` and `exp`
- the request: `uri`, or `anyGrant`, or neither for the controller path; and `caller`, `clientId`, `vehicle`, `abilities`
- the coverage the host answered
- the read set (§4.2)

The host refuses an `exp` later than now plus 2 hours 5 minutes (the longest token lifetime plus skew) with 400. A repeated `(issuer, jti)` gets 409. A registration is dropped at its `exp`.

### 4.2 What an evaluation reads, and what touches it

The recorder (`internal/orghost/proof.go`) wraps the resolver and records each call. Registration keeps one key per call:

| Resolver read | Key | Touched by |
|---|---|---|
| `Record(uri)` | `record <uri>` | any commit of that record key: an update or a tombstone |
| `Roles(org, member)` | `roles <org> <member>` | a commit of a `network.dimo.org.role` in `org` with `to` = `member` |
| `Memberships(tag, vehicle)` | `member <tag> <vehicle>` | a commit of a `network.dimo.org.tagMembership` for that tag and vehicle |
| `TagSize(tag)` | `tagsize <tag>` | a commit of any membership for that tag |
| `Custody(org, vehicle, holder)` | `custody <org> <vehicle>` | a commit of a `network.dimo.org.custody` in `org` for that vehicle |
| `Exclusives(vehicle)` | `exclusives <vehicle>` | a commit of any record that claims exclusivity (custody, or a delegation the store indexes under `dimo:exclusive`) over that vehicle. For one that covers a tag, that means every vehicle in the tag at commit time. |
| `Opening(vehicle, era, controller)` | `opening <vehicle>` | a commit of a `network.dimo.org.vehicleControl` for that vehicle |
| `ControlState(vehicle)` | not tracked | Control changes are the era check's job (decision 46). |
| `Party(did)` | `party <did>` | a commit of `network.dimo.party/<did>` in the party repository, as the host's copy receives it (§8) |

A test walks the `delegation.Resolver` interface and fails when a method has no row here, including the untracked one. It follows the same pattern as the test that fails when a record field has no place in the ODRL policy.

### 4.3 Re-evaluation

After each commit, and off the write path, the host finds the live registrations with a touched key and re-runs the evaluation each one registered (`Authorize`, `AuthorizeController`, or the `anyGrant` walk in `authorizeAny`) at the host clock. The host revokes a registration when:

- the evaluation now refuses, or
- a live ability in the registered coverage is no longer live (including one now suspended by a hold), or
- a historical ability's registered windows are no longer contained in its windows now.

Coverage that widens revokes nothing. A resolver error is retried for up to 60 seconds. After that the host revokes with code `unavailable`, so it fails closed: the client simply exchanges again.

**Control changes** are not this engine's job. dq's era check (decision 46) refuses those tokens. The host does not follow the registry.

### 4.4 The notice feed

The host publishes each notice on its `ORG_NOTICES` stream under `notices.<issuerSuffix>` (§5). Only the issuer's own NATS account may read its subject, so each issuer sees only its own lines. A line:

```json
{"seq": 41, "kind": "revoked", "jti": "9c1f…", "exp": "2026-12-02T17:00:00Z", "at": "2026-12-02T15:12:03Z", "code": "not_covered", "cause": "at://did:dimo:avis…/network.dimo.org.custody/b-123:2026-12-02T09:00:00Z"}
```

`code` reuses the `/authorize` codes and adds `unavailable` (§4.3) and `moved` (§8). `cause` names the commit that set off the re-evaluation. The stream keeps each line for 2 hours 10 minutes, past the `exp` of any token it names. A consumer whose position falls below the stream's first sequence must treat every live registration on this host as revoked.

### 4.5 dauth (in its repository)

- Access tokens already carry a random `jti` (a UUID v4) and an `iat` (`internal/exchange/handler.go`).
- `/exchange` sends `register: {jti, exp}` with every `/authorize` call. If the host refuses the registration, the exchange fails, so no unregistered token is minted (no compatibility, decision 17).
- dauth follows `notices.<issuerSuffix>` with a durable JetStream consumer, which holds its position across restarts and is shared by its replicas. It applies the first-sequence rule (§4.4).
- dauth publishes the node's revocation list on the node's `TOKEN_REVOCATIONS` stream, subject `revoked.<issuerSuffix>`. Each message is either `{jti, exp}` or an operator entry `{jkt, until}`. The operator entry is §11.2's emergency kill, the denylisting of affected `jkt` values. The stream keeps messages for 2 hours 10 minutes, so no entry outlives the tokens it can name.

### 4.6 dq (in its repository)

- dq reads `TOKEN_REVOCATIONS` from the start of the stream on boot, then follows it. It refuses a token whose `jti` or `cnf.jkt` is listed with 401 `token_revoked`, on HTTP and on the gRPC fetch port.
- When dq has not heard from the list within `REVOCATION_MAX_LAG` (60 seconds, decision 44), it falls back to expiry: it keeps serving, and counts and alerts. dq serves no live abilities; a service that does refuses them with 503 while the list is stale.

### 4.7 What this bounds

When the feeds are healthy, revocation lag is the commit, plus re-evaluation, plus two stream hops: seconds. For a missed notice it is the token's expiry, as today. These cases become tests:

| Event | Token revoked | Code |
|---|---|---|
| Return: the booking SDK tombstones the renter's grants | the renter's live unlock token | `revoked` |
| Pickup: custody claims exclusivity over the car | the telematics partner's command token | `exclusive_hold` |
| An insurer's grant is tombstoned (no sale) | the insurer's history token | `revoked` |
| A member leaves: their role is tombstoned | every token the member minted through that role | `unauthorized` |
| Booking re-sync with nothing changed | none | |

## 5. Feeds over NATS JetStream

`ORG_COVERAGE` is built (#42, 2026-12-03): the org host publishes, and `pkg/orgfeed` follows. The other two streams wait for §4.

Every service-to-service feed in this spec is a NATS JetStream stream, as the design spec's §11.2 planned for `ORG_COVERAGE`. The cloud runs a NATS cluster, and a single-binary install runs an embedded `nats-server` with JetStream. dimo-node already runs JetStream for din. Subjects and payloads are the same everywhere.

| Stream | Subjects | Publisher | Payload | Kept |
|---|---|---|---|---|
| `ORG_COVERAGE` | `coverage.<hostID>.<orgSuffix>.<collection>` | org host, after each commit | the commit as the org signed it, byte for byte as `GET /orgs/:org/commits` serves it; a control opening redacted to its place in the log | 7 days |
| `ORG_NOTICES` | `notices.<issuerSuffix>` | org host, after re-evaluation (§4.3) | a notice line (§4.4) | 2 hours 10 minutes |
| `TOKEN_REVOCATIONS` | `revoked.<issuerSuffix>` | dauth | `{jti, exp}` or `{jkt, until}` (§4.5) | 2 hours 10 minutes |

- **NATS carries; it does not vouch.** A follower (`orgfeed.Follower`) verifies each commit against the org's `#dimo_org` keys from the registry's audit log (decision 42) and applies commits in seq order, each naming the one before as prev. A gap, or history older than the stream keeps, is filled from the org's host (`GET /orgs/:org/commits?after=`, which the host's `FEED_READER_DIDS` may read whole for any org, and nothing else). The host's store, not the stream, is the source of truth. Two different commits signed by the org's key at one seq halt that org, as the registry mirror halts. Nothing a publisher without the org's key sends can apply, hide a commit or halt an org.
- **Openings are private unless marked public (decision 47).** A `vehicleControl` commit names the vehicle and carries the salt that opens its commitment. Unless the opening record says `"public": true`, the stream carries only its org, seq, prev, collection and CID. A redaction is only a hint that the seq exists. The follower takes that commit whole from the org's host, verifies it, and hands it to `Apply` withheld, as a tombstone of its record key with no record or signature. No follower's index holds a private opening, and an index drops a public one that was deleted or made private again. It never moves past a seq on less than the signed commit at that seq. A host that will not serve a commit whole stops its followers there, so nobody, the org's own host included, can hide a commit as an opening. A public opening travels whole, and followers need nothing from the host for it.
- **The message ID is the commit's CID (decision 48).** A republished commit is stored once. An ID of org and seq would let any publisher take the ID of an org's next commit with a forgery, and the stream would drop the genuine one as a duplicate.
- **Followers retry, within bounds.** Each org's messages go to a worker of their own, in arrival order, so a host that is slow or never answers holds up its own org only. A commit that does not verify may be one signed a moment after a rotation the follower's keys have not caught up with, so it is retried. Each retry waits twice as long as the last, from 5 seconds up to 15 minutes, and a message is given up on after 20 deliveries, about three hours. The org's next commit then fills it from the host. A redaction of a seq past the end of the host's log is refused after one look. A halt is kept with the follower's head, so a restart does not forget it.
- **The store is the outbox.** Each org's published seq says how far its log is on the stream. An append cues its org at once, and a sweep (`FEED_SWEEP_INTERVAL`, 30 seconds) catches whatever a cue missed: NATS down, a crash between append and publish, another replica's appends. Commits wait out an outage and nothing is lost.
- **Notices and revocations are revoke-only.** A forged one can only end a token early, so they carry no signature. Publish permissions per NATS account are enough: only a host's account publishes `notices.>` for its issuers, and only dauth's account publishes `revoked.>` on its node.
- **Within one install**, dauth's revocations reach dq on the local NATS with no hop through the hub.

**Three ways to reach the stream**, each tested against embedded `nats-server`:

| Install | NATS | Org host settings |
|---|---|---|
| DIMO's cloud, or a single binary | its own; the stream lives there | `NATS_URL` local, `FEED_CREATE_STREAM=true` |
| A node (dimo-node) | its own, with JetStream for din, joined to DIMO's hub as a leaf node that dials out | `NATS_URL` the node's NATS. Commits land once, in the hub's stream; the node keeps no copy. Followers on the node read it through the hub's JetStream domain (`NATS_JS_DOMAIN=hub`). |
| A self-hosted org host | none of its own | `NATS_URL` DIMO's hub (`tls://`), `NATS_CREDS` an account that may publish only `coverage.<hostID>.>` and subscribe only `_INBOX.>` for its acks. It cannot publish as another host or touch the stream. |

The host ID leads the subject so one account per host is enough, with no change as the host registers orgs. Anything a host publishes carries its ID, so junk is attributable to one account, which DIMO can rate-limit or revoke. Followers also bound what junk costs them. A refresh of an org's keys is honoured once per 10 seconds, and an org with no key is remembered as such for as long, so made-up orgs cost the registry one request each, not one per message.

**Backfill from a self-hosted host.** Whoever controls an org DID chooses its `#dimo_org_host`, and a follower on DIMO's hub calls it with its own token. `orgfeed.HostSource` therefore calls only https endpoints on public addresses, checked when the connection is dialled so DNS cannot rebind past the check. It uses no proxy and follows no redirect.

**Registry mirrors** keep polling `/export` once a second, as built (`internal/mirror`). A quiet `/export?after=head` is one index lookup a second per mirror. If that load ever shows, the registry publishes its operations on the identity firehose (`IDENTITY_OPS`) and mirrors follow it, verifying each operation as they do today.

**Inbox reads** stay on HTTP (`GET /inbox?after=`, §7). Its readers are DID holders' apps, not services on NATS.

## 6. Acceptance (decision 3, Phase 2)

An acceptance is a signed object that the grantor's host stores beside its grants. It is not a repository record (decision 38):

```json
{
  "type": "dimo.acceptance.v1",
  "grantor": "did:dimo:avis…",
  "grantee": "did:dimo:renter…",
  "terms": "sha256:9f2c…",
  "signedAt": "2026-12-02T15:00:00Z",
  "key": "#signing",
  "acceptedBy": "did:dimo:renter…",
  "sig": "<base64url r||s>"
}
```

`sig` covers this text, in the form `dimocli custody-proof` already uses:

```
DIMO terms acceptance v1
Grantor: <grantor DID>
Grantee: <grantee DID>
Terms: <terms>
At: <signedAt, RFC 3339 UTC>
```

- **Who signs.** A person or service grantee signs with its `#signing` key, the same key and signature form as a `/signin` challenge, so any client that can sign in can accept. An org grantee's acceptance is signed by its host with the org's `#dimo_org` key, for a member holding `org:admin` (`POST /orgs/:grantee/accept {grantor, terms}`). `acceptedBy` records that member.
- **Who submits.** The grantee posts it with `POST /orgs/:grantor/acceptances` and the `write` scope, with `grantee` equal to the caller. The host verifies `sig` against the named key as it stood at `signedAt` (from the registry), requires `signedAt` to be within the directory's ±5 minute skew of now, and stores the acceptance in its own table. The repository and its write checks are untouched: no non-member ever writes to a repository.
- **Uniqueness.** There is one acceptance per (grantor, grantee, terms), and it cannot be withdrawn, because an accepted contract is not undone by deleting a row. Ending the agreement means the grantor tombstones the grants.
- **Parking.** A delegation commit with non-empty `terms` and no live acceptance for (repository, `to`, `terms`) parks with reason `awaiting_acceptance`, and an `acceptance-requested` notice (§7) goes to `to`. When the acceptance is stored, every pending write whose only remaining reason was the acceptance commits, as an approval would make it. The grantee may read pending writes that name it with this reason. Any other pending write keeps the 404 rule.
- **Proofs.** A coverage proof whose chain holds a delegation with `terms` includes the acceptance, and `pkg/proof.Verify` checks its signature against the grantee's key history. It needs no commit, because the signature alone shows who accepted what. The evaluator does not check acceptance; it is a commit-time check, like approvals (decision 27).
- **Bookings.** The renter accepts the rental contract's hash once, at booking. Every grant the booking compiles with that hash then commits unattended. `dimocli accept --grantor --terms` drives this in the demo.
- **Switching it on.** Booking grants carry `terms` today (`pkg/agreement`), so turning acceptance on before the booking apps collect a signature parks every booking. Gate it per commit policy (for example `rental-booking`), not globally, and switch it on only when the apps ship the signing step.

## 7. Inbox (decision 1, §2's dissolve notice, Phase 2)

- **Where.** A DID document may name its inbox with a `dimo_inbox` service (type `DimoInbox`). If it does not, the inbox is the `dimo_org_host`. If there is none, it is `DEFAULT_INBOX_URL`, the DIMO-run host. `dimocli update --inbox` sets the service.
- **Write.** `POST /inbox/:did` takes a notice JWT signed by the sender org's `#dimo_org` key. Its header has `typ: dimo-notice+jwt`. Its claims are `iss` (the sender DID), `aud` (the recipient DID), `jti`, `iat`, `kind`, `subject` and an optional `via`. The signature is the authentication. The host verifies it against `iss`'s DID document, drops a repeated `jti`, and rate-limits per `iss`. It also requires a relationship (decision 40): `iss` must hold, on this host, a delegation or pending write naming the recipient, or be the `via` of one. Registering an org is cheap, so a valid signature alone would let anyone fill anyone's inbox. In v1 every write is local to the one host.
- **Read.** `GET /inbox?after=` serves the caller (`read` scope). `GET /orgs/:org/inbox` serves members holding `org:admin`. Lines carry the JWT as received, so the recipient can verify it again. Notices are kept 30 days.
- **Kinds, v1:**

| Kind | Sent when | To | Subject |
|---|---|---|---|
| `acceptance-requested` | a write parks with `awaiting_acceptance` | that write's `to` | `{org, pending id, terms}` |
| `revoked` | a delegation is tombstoned by anyone but its `to` | its `to`, and the `to` of every live descendant (the `/descendants` walk), with `via` set to the tombstoned record | the record's at-uri |

`revoked` is decision 1's lender notification and §2's dissolve notice. It tells a holder of synced data that the basis for it is gone. What the holder must then delete is the grant's retention `duty`, which code does not enforce. A notice is a hint: the recipient reads the record or pending write itself, and nothing in a notice grants or proves anything. Reaching the end of a validity window sends nothing in v1 (§12, open item 5).

## 8. Host moves (Phase 2, except the key schedule)

The key schedule below (decision 42) is Phase 1, with the forgery it allows accepted ("Forgery" below). The move procedure waits for self-hosting or a second org host.

| Moves | Stays (host-private) |
|---|---|
| the signed log (records, tombstones, committed approvals, openings) and the acceptances, which are self-verifying | pending writes, DPoP replay records, registrations and the notice feed, the inbox, register budgets, the commit key (sealed or KMS) |

Party attributes no longer belong to any host, so they do not move (decision 45, below).

1. The org names the new host as `#dimo_org_host` (`dimocli update --org-host`). From then on the old host refuses the org's writes with 409 `moved`, naming the new host. It keeps serving reads, the commit log, pending writes and proofs for 30 days. It also revokes every registration over the org with code `moved`, and dauth clients exchange again.
2. `dimocli move --did <org>` pulls the log and the acceptances from the old host (`org:admin`) and posts them to the new host as `POST /orgs/:org {import: true, log, acceptances}`, paged. The new host verifies the whole log against the key schedule (decision 42), mints a new key, stores the log as is, and returns the key. It answers 409 for an org it already holds.
3. The org publishes the new `#dimo_org` (`dimocli update --org-key`). The new host accepts writes once the DID names its key. Its first commit chains on the imported head.
4. Pending writes are not carried over. Their authors resubmit them from the old host's listing.

**Key schedule.** `repo.VerifyLog(did, log, keys)` takes `[]KeyPeriod{Key, From}` in place of today's single `key string`, built from the registry's `/:did/log/audit` for the org DID (`client.AuditLog`). `From` is the `createdAt` at which the registry accepted the operation that published the key. Each commit verifies against the key in force at its `committedAt`. The first key published is in force from the beginning, since a host signs an org's commits from the moment the org registers on it, before the org publishes the host's key. A deactivated org anchors nothing, as when resolving it answered 410. `Anchors.Keys` (`pkg/proof`) changes from one key per org to a schedule per org, which `DirectoryAnchors` builds from the audit log. `Proof.Keys`, the keys the host asserts in the bundle, stays one per org: the host cannot rotate an org's key, so it only ever signs with one.

**Rotation boundary.** `committedAt` is the host's clock and `From` the registry's, and the host switches keys only once the registry has accepted the update naming the new key. So each period is widened by 5 minutes (`repo.KeyGrace`, the registry's `MaxClockSkew`) at both ends, and a commit within 5 minutes of a rotation verifies against either key. The host must switch within those 5 minutes. `proof.DirectoryAnchors` builds the same schedule, which removes the limitation noted at `pkg/proof/anchors.go:28-30` for ordinary rotations too.

**Forgery.** `committedAt` is written by the signer. Whoever holds a retired key can sign a commit, date it inside that key's period, and it verifies. That is no longer only the host we already trust: after a compromise, it is the attacker who stole the key. The new key protects everything dated after the rotation, and nothing dated before it. Checked on 2026-12-03: a fork of the org's log at seq 3, signed with the old key after the rotation and dated before it, grants a stranger the car and passes `DirectoryAnchors` and `Verify`, which is what `dimocli verify-proof` runs. Dated after the rotation, it fails. The fork chains onto the genuine commits before it, so neither checking `prev` inside a bundle nor requiring timestamps to increase stops it.

**Accepted, 2026-12-03.** What the forgery buys is bounded by control, not by the key:

- It reaches proofs and `VerifyLog`, not access. `/authorize` reads the host's own store, which a forged commit never enters. A leaked old key can fabricate evidence that the org granted access, but it cannot obtain data.
- A grant it forges covers only the eras the org itself controlled. If the org sold the car on day 10, a forged day-2 grant covers January 1–10 and nothing of the buyer's, at any evaluation time (`TestRetiredKeyForgeryStopsAtControl`). The era check (decision 46) keeps the buyer's data out of reach whatever the seller's keys sign.
- What is left is fabricated evidence about the org's own data, made by whoever stole its key. The move's import in step 2 verifies against the schedule too. It reads the log from the old host, which already holds the key.

If that ever stops being enough, any of these closes it:

- **A checkpoint under the new key.** The host's first commit under the new key names the last commit the old key signed (seq and CID). An old-key commit verifies only if it chains up to that commit. A proof carries the chain, or an inclusion proof once the log is an MST. Whoever stole the old key cannot sign with the new one, so a fork never reaches the checkpoint. The checkpoint lives in the host's log, so the registry does not change. It is the log-head checkpoint of §20, "Deferred", taken at each rotation.
- **An anchored boundary.** The same boundary, named in the registry's rotation operation, where the org's controller signs it rather than the host. It changes the registry's operation format.
- **A compromise flag.** The rotation operation says whether the old key was compromised. If it was, nothing the old key signed verifies, as today. If it wasn't, the schedule applies, and the risk that remains is a later leak of a key retired as safe. It changes the registry's operation format.

**What does not change.** At-URIs name the DID, not the host, so nothing that references a moved org's records changes. Finding a record's host through `#dimo_org_host` is the cross-host resolution in plan §7, which is still not designed.

### Party attributes (decision 45, Phase 2)

This waits for a second org host. Until then, the one host's table is the only table, and proofs carrying host-asserted party attributes is a known limitation.

Today each host keeps a `parties` table, written by `ADMIN_DIDS` through `PUT /parties/:did` (plan decision E). A second host would hold a different table. Proofs carry the attributes as the host asserted them (`Proof.Parties`, `pkg/proof/proof.go:74`), with nothing behind them but the host's word.

- **Where.** One DIMO-controlled org DID per network, `PARTY_DID`, whose repository holds only `network.dimo.party` records keyed by the subject DID:

  ```json
  {"$type": "network.dimo.party", "did": "did:dimo:avis…", "kind": "org", "operator": true}
  ```

  A DID with no record gets today's defaults.
- **Who writes.** DIMO staff, as members of that org holding a role with a new ability, `party:write`. A write that sets `operator: true` needs a second approval, because operator status is what allows an irrevocable lien (decision 1). `PUT /parties/:did`, the `parties` table and `ADMIN_DIDS` are removed (no compatibility, decision 17). `GET /parties/:did` stays, answered from the host's copy.
- **Who reads.** Any signed-in caller may read the party repository's records and commit log; it is the one public repository. Every host follows its commits on `ORG_COVERAGE` (`coverage.<partySuffix>.>`, §5), verifies each commit, and keeps a copy that `Resolver.Party` reads. A party commit touches `party <did>` (§4.2), so a withdrawn operator status revokes the tokens that depended on it.
- **Proofs.** A proof carries each party record with its commit, and `pkg/proof.Verify` checks the commit against `PARTY_DID`'s `#dimo_org` key. Operator status in a proof becomes DIMO's signed word instead of the host's.
- **Privacy.** A public log lists every classified DID with its kind. The registry already lists every DID, and an org's document already shows `#dimo_org`, so the new public fact is mostly the operator flag, which is meant to be checkable.

## 9. dimo-node

**Phase 1 does not reach dimo-node yet.** dimo-node runs a pre-v2 dauth (the SACD exchange: `SIWE_ISSUER`, `CONTRACT_ADDRESS_SACD`) and a dq image that predates grants and DPoP, and it runs no org host. Without an org host, dauth has no `/exchange` and there is no `era` to carry. Phase 1 ships through each repository's own chart, in dev first. dauth's dev chart points at `org-host-dev`, while prod has no `ORG_HOST_URL`, so `/exchange` is off there.

| Service | Setting | Value |
|---|---|---|
| dq | `DIRECTORY_URL` | the central registry, until the node runs a mirror (§20) |
| dq | `CONTROL_CACHE_TTL` | `5s` |
| dq | `FETCH_GRPC_REQUIRE_JWT` | `true` |
| dauth | `EXCHANGE_LIVE_TTL` | `5m` |

Nothing restricts dq's outbound traffic, so reaching the registry needs no NetworkPolicy. dimo-node takes these settings when it moves dq and dauth to v2 and runs an org host.

**Phase 2.** §20 has each node run a registry mirror and an org host, and dimo-node deploys neither yet. When it does and the triggers fire:

| Service | Setting | Value |
|---|---|---|
| dq | `DIRECTORY_URL` | the node's mirror |
| org host | `PARTY_DID` | the network's party org (§8); replaces `ADMIN_DIDS` |
| org host, dauth, dq | `NATS_URL` | the node's NATS (`nats://nats-<env>:4222`, the release din already uses) |
| org host | `FEED_HOST_ID`, `FEED_READER_DIDS` | the node's host ID on the hub; the node's dauth and dq DIDs |
| dq | `REVOCATION_MAX_LAG` | `60s` |
| NATS | leaf node | the hub, with the node's account credentials and its own JetStream domain (§5) |

## 10. Not taken

- **Spaces as storage**, for the org repository or for co-authored records. Its commits cannot be verified by a third party, and a did:dimo cannot be an authority. Revisit co-authored records if parties come to hold atproto identities.
- **`managedspace` as a hook for our evaluator.** It answers per account for a whole space.
- **Callback notify endpoints.** Receivers dial out to NATS instead (decision 36).
- **Long-poll HTTP feeds.** The first draft of this spec used `?after=&wait=` on every feed. NATS already runs on every install and does the same job, so it was dropped on 2026-12-03.
- **LtHash set digests.** An order-independent digest of a record set is cheap to keep. Nothing needs one until the coverage index exists; worth noting for then.
- **RFC 9421 message signatures in place of DPoP.** There is no reason to switch.

## 11. Sequence

**Phase 1.** Each step ends with something runnable.

1. **Design spec corrections** (§2, §6.2). Done with this spec.
2. **Key schedule** in `pkg/repo` and `pkg/proof` (decision 42), #41. The era step below does not depend on it.
3. **`era` in the `/authorize` answer** (host). Test: the answer carries the era at the host clock, including after a `revoke-since`.
4. **dauth:** `era` on each grant, and 5-minute live tokens. **dq:** the era check, the no-answer rule and its metrics, in their repositories, deployed in the §3.2 rollout order.
5. **`scripts/demo.sh`:** after the sale, the insurer's pre-sale token and the seller's controller token are both refused with `token_stale` on their next query.

**Phase 2**, each item on its trigger (§3.3): the NATS streams and leaf-node setup; registrations, re-evaluation and the notice stream, then dauth's and dq's consumers; acceptance; inbox; party repository; host moves. The tests listed in §4.7, §6, §7 and §8 come with each item.

## 12. Open

1. ~~**Historical token lifetime.**~~ **Settled 2026-12-02 (decision 43):** history keeps 2 hours. Live abilities were revised the same day to 5 minutes, once push moved to Phase 2.
2. ~~**dq's staleness rule.**~~ **Settled 2026-12-02 (decision 44), revised 2026-12-03:** without control state, dq serves nothing past its last confirmed read. A revocation list older than `REVOCATION_MAX_LAG` (60 seconds) falls back to expiry. The first version failed open for all history, which is everything dq serves.
3. ~~**Party attributes across hosts.**~~ **Settled 2026-12-02 (decision 45):** DIMO-signed records in one public party repository that every host follows (§8). Revised the same day to Phase 2: build it with the second host.
4. **Cross-host chains.** The host that answers `/authorize` would register with every host whose records the chain read. This depends on plan §7.
5. **Notices on validity end.** Should the host send `expired`? v1 sends nothing.
6. **Org acceptance ability.** Is `org:admin` right, or does it need a new `terms:accept`?
7. **Withdrawing an acceptance.** v1 does not allow it.
8. **The residual we accept.** After a grant is revoked without a sale, its history token keeps reading the grant's windows for up to 2 hours (§3.1). Ask the first fleet customers whether that is acceptable. A "no" is the trigger for §4.
9. **dq's control reads at fleet scale.** Phase 1 does one cached control read per subject. That is fine one car at a time, which is all v1 serves (decision 15). The deferred fleet query will need a batch read, or the era carried on the coverage reference.
10. **NATS accounts across operators.** Who issues the NATS account and credentials for a node or a self-hosted org host, and how they are revoked. The answer should follow how nodes are admitted to the network.

## Sources

- https://atproto.com/blog/the-spaces-public-beta-is-now-live
- https://atproto.com/specs/space
- https://atproto.com/guides/spaces, https://atproto.com/guides/spaces-data, https://atproto.com/guides/space-sync, https://atproto.com/guides/permission-requests
- https://atproto.com/blog/space-sync
- https://github.com/bluesky-social/proposals/tree/main/0016-permissioned-data
- https://www.atmospheregroups.org/spec/
