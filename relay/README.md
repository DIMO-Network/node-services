# node-relay

DIMO's relay. It sends the data of vehicles whose controllers chose a customer's node to that node.

DIS writes every vehicle's decoded signals and events to two Kafka topics. For each node with a connected vehicle, node-relay runs one consumer group (`node-relay.<node id>`), keeps the records of the vehicles routed there, signs each event as the relay's DID and posts it to the node's din over mTLS. It gets and renews its client certificate for each node by itself (`did-directory/pkg/relaycert`).

## Which vehicles go to a node

Two things have to agree, and the controller's grant to the relay has to be live:

- **A link**, in this service's database: the vehicle's controller showed that node's connect code (`PUT /v1/vehicles/{tokenId}`). It also ties the vehicle's NFT token id to its `did:dimo`.
- **The address** in the vehicle's DID document: the service `dimo_storage`, of type `DimoStorageNode`, with endpoint `https://<the node's hostname>` and nothing else.

`links.Sendable` is the one place that decides. When either of the two changes, sending stops within 3 seconds, as long as the relay, its database and the directory answer. The relay reads documents and never writes them, and it never dials an address it finds in one: it compares it with the hostnames node-control lists.

**When the driver takes back only the grant**, an honest node says so within about a minute, and the car is left out. A node is its customer's machine, though, and may take everything without asking. So the relay asks the org host itself, about each connected vehicle every 5 minutes: whatever the node does, sending stops within about 6 minutes, or 11 for a car that was connected a moment before. When there is a grant again within a day, sending goes on by itself in as much time, and nobody has to connect again.

Nothing recorded before all of this was true is ever sent, also when the device uploads it later, nor what was recorded while the relay knew of no grant.

**The first 2 seconds or so can be missing**, at every start: when a vehicle is connected, moves to another node, or is stopped and started again. The relay looks at the directory once a second and counts from when it sees the address, by its own clock. The time that the directory has for the change would be a little earlier, but if its clock were behind, something from before the choice would be sent. Then each pod reads the links once a second, and passes over for good what a vehicle sent until it knows of it. (A node's first vehicle loses only the first part: the node's delivery begins after that, and goes back to where the choice counts from.) At a move, the old node may still get those seconds. It takes longer when the relay, its database or the directory is away. What still waited for the old node when a vehicle leaves goes to neither.

## API

Two credentials:

- `Authorization: DPoP <identity token>` with a `DPoP` proof: from DIMO's dauth, for this API's base URL. Its `sub` is the vehicle's controller.
- `X-Dimo-Session`: a DIMO session issued to the dex client `node-relay` and to no other app. Its wallet owns the vehicle's NFT. To connect, it has to be at most an hour old and to have been asked for with the identity token's DID as its `nonce` (dex copies that into the token). So a session that leaked connects nothing: it names its owner's DID, whose key the thief doesn't have. Without such a session `PUT` answers 401 `sign-in-again`. Reading and disconnecting take any session of this client.

| Route | Credentials | Answers |
|---|---|---|
| `GET /v1/nodes/{id}` with the connect code in the header `X-Dimo-Connect-Code` | none | 200 `{nodeId, hostname, relayDid, address}`; 404 for a wrong code or no such node; 400 `code-in-address` for a code in the query, as addresses are logged on the way and the code is a secret |
| `GET /v1/vehicles` | either, scope `read` | 200, the caller's connections |
| `PUT /v1/vehicles/{tokenId}` `{nodeId, code, vehicleDid}` | both, scope `write` | 200 with `address`, the exact endpoint to publish; 404 `unknown-node`; 403 `not-owner`; 409 `no-grant`, `did-taken`, `node-full`; 401 `sign-in-again`; 503 when a check can't be made |
| `DELETE /v1/vehicles/{tokenId}` | either, scope `write` | 204; 404 for a vehicle the caller hasn't connected |

`PUT` needs a live `telemetry:write` grant to the relay's DID, written by the controller itself. A grant passed on by somebody else doesn't count, since it doesn't show who controls the vehicle.

Connecting takes three steps, in this order: the grant, `PUT`, the address in the document. Until the last one the state is `waiting-address` and nothing is public. States: `sending`, `waiting-address`, `elsewhere` (the address names another node), and `stopped` with `owner-changed`, `no-grant`, `node-gone` or `vehicle-deleted`. Only `no-grant` can end without connecting again: for a day a new grant is enough.

Request bodies are at most 4 KiB, and one that is compressed is refused with 415. A caller gets 60 writes a minute from each pod.

## Checks

One pod at a time, holding a lock in Postgres, does these for all:

| Check | How often | What it stops |
|---|---|---|
| The directory's `/export` feed | 1 s, and 5 s after one that failed | an address that changed, a deleted vehicle |
| Every linked vehicle's document | 1 h | whatever the feed missed |
| The owner of every linked NFT, at identity-api | 10 min | a vehicle that was sold or burned. When it knows nothing of over half of them, or names another owner (10 or more together), it is behind, as while it reads the chain again: none is stopped, and the check counts as failed |
| The grant of every linked vehicle, at the org host | 5 min, evenly spread: 5 questions a second, more over 1,500 vehicles, and 20 a second after a time without the relay | a vehicle whose controller took the grant back: at once, and for good once the org host says so again 24 hours or more after it first did. No answer says nothing. When the org host finds none for over half of those asked about together (10 or more), it may have lost its records, and isn't believed. It is all the same when it still has the grant and says that it was revoked or has run out, or when most vehicles of all other controllers have theirs, as when one fleet leaves. When both together leave it unsure of over half of all vehicles, and of over half without any one controller's, the check counts as failed. Else it stops those alone whose grant was last seen over an hour ago, until it is seen again |
| node-control's list | 30 s, each pod | a node off the list for a day becomes `node-gone`, and its consumer group is deleted. Not when the list is empty, or has an entry for it that makes no sense |

**node-control's last answer is kept in the database** (`node_list`: ids and hostnames, never a connect code). A pod that node-control hasn't answered yet goes by it until it is 72 hours old, so the pods can be replaced while node-control is down. No vehicle can be connected meanwhile, and no node becomes `node-gone`. `DELETE FROM node_list` takes it away: a pod that goes by it notices within 30 seconds, and one that node-control has answered keeps its own copy until it restarts.

If no owner pass, no address check, or no check of the grants has completed for 60 minutes, or a pod couldn't read the links for 5, it stops sending altogether. Nothing is skipped meanwhile: Kafka keeps the data for 72 hours. A pod that starts sends nothing until it has seen all three less than 15 minutes old, so after a time without the relay they come before the first event. For 1,500 vehicles the grants take a bit over a minute then.

**One vehicle that the org host can't answer about** is sent for one to two hours more, and then stops until there is an answer (`grant_ok_at`). A time in which nobody could be asked doesn't count, as nothing is sent in it either: of every pass that comes over half an hour after the one before, half an hour counts. So it can be three and a half hours when all passes come that late, and a vehicle that goes unanswered once after each of two such times in a row stops, and what Kafka kept for it from the second is skipped. Its driver can cause that with too many records of their own, and nobody else's data may stop for it. The log says how many there are.

**What the node says about grants stops nothing for good.** Its "no grant" only leaves the car out for 5 minutes. Whether there is one is the org host's word alone (`refused_since`).

**The 10 minutes hold while identity-api keeps up with the chain.** It answers from what it has read, so when that stands still every check completes, and a vehicle that is sold goes on sending to the node of who sold it. `NodeRelayOwnersBehind` fires when its consumer has left events unread for over 30 minutes; then the relay is to be stopped until identity-api has caught up.

**While identity-api is behind it may name a former owner.** `PUT` asks it about up to 99 connected vehicles as well, and answers 503 when it doesn't know most of them. That sees the first part of reading the chain again. What it doesn't see: a relay with fewer than 10 vehicles, and the later part, when every vehicle is known but some with a former owner. Then somebody who sold a car can connect it with a DID of their own, until identity-api has caught up and the next check of the owners is done.

**A stop for a changed owner is final:** the driver connects the car anew. Late in reading the chain again identity-api names former owners of fewer than half of the vehicles, and those are stopped. So before identity-api is rebuilt or put on an older backup, scale the relay to zero, and start it again once identity-api has caught up: within 72 hours nothing is lost.

When all vehicles of one wallet move to one other, and no other changed since the last check, only those are stopped. When over half of all vehicles, and ten or more, really changed hands or were burned in any other way, the check fails, and all sending stops after an hour. It ends when enough of them are connected again or disconnected, or when an operator has compared them with the chain and stopped their connections (runbook, `NodeRelayCheckBlind`).

## What happens to an event

- **At least once.** An offset is committed only once every event before it is dealt with. A resend has the same id. What was sent is committed at once, and records of other nodes' vehicles at most once a second, since every node's group passes over all of them.
- **After a restart much may be sent again.** While one car waits, the offset stays before its first event, for up to 72 hours. A pod that starts then, or takes the partition over, sends all that the partition's other cars sent since once more, at 250 events a second, and what is new comes after that: 48 hours at 5 events a second take about an hour. din drops an id it saw in the last 2 minutes and dq removes the others when it reads, but vt doesn't: webhook conditions are looked at again for the old readings. So look at `node_relay_waiting_vehicles` before a rollout.
- **Refusals.** din says which events of a request it refused (`internal/ingest`). One that is too old is dropped. A car that the node finds no grant for is left out for 5 minutes, or until it is connected again or the relay has seen a new grant. Any other refused event waits, its car's later ones behind it, and the other cars' go on. What waits is in memory, up to 2,000 events or 8 MiB a node. What is over that stays in Kafka and is read again when there is room, so no number of cars that wait keeps another car's data back. (A car that can't be checked just when ten others hold all of that memory waits along with them, for 6 hours at most, and loses nothing.) It waits for at most 72 hours, as long as Kafka keeps it. While the node takes others' (it did in the last 10 minutes), one car has at most a tenth of that memory, and cars that wait for over 6 hours share half of it: over that their oldest events are dropped. What is dropped is counted in `node_relay_events_total` and logged with the reason. A car that waits for 2 minutes while others' data is taken is in the log, with the node's code, and in `node_relay_waiting_vehicles`.
- **A node that is down**, or that refuses the relay itself, only stops its own group.

**Add no reason to wait or to drop.** What waits in memory, what is left in Kafka and what is read again (`internal/deliver/waiting.go`) are as much as can be kept right together. If something else has to wait, let Kafka hold more and the memory less. Any change there needs the long run of `TestWorker_Random`: `RELAY_TEST_ROUNDS=13 go test ./relay/internal/deliver -run Random`, and of `TestWorker_ChangesOfOwnership`, with 48.

**"Not known" is never "no".** `ByToken` answering false has records passed over for good, so it says that only when the controller chose otherwise.

## Settings

Environment variables; `internal/app/settings.go` lists them all. The relay refuses to start without a well-formed `RELAY_DID`, so a placeholder doesn't get anywhere. `SIGNING_KEY` is the P-256 key of the DID's `#signing`. The DID's rotation key doesn't belong here.

Port 8080 is the API. Port 8888 has `/live`, `/ready` (Postgres answers and the links were read; never a node) and `/metrics`.

## Deployment

`charts/node-relay`, as `node-relay-dev` in namespace `dev` and `node-relay-prod` in `prod` of DIMO's cluster. `charts/node-relay/tests/check.sh` renders and checks both. The chart refuses to render while a value is a placeholder.

Once for each environment, by hand:

1. **The DID.** First `export DIRECTORY_URL=<the directory of that environment>`: without it dimocli asks `http://localhost:8080`. Then `dimocli create` on the machine of whoever keeps its rotation key, which stays there. Then make the signing key, `openssl ecparam -name prime256v1 -genkey -noout -out relay.pem`, and publish its public half: `dimocli update --did <relay DID> --signing-key "$(dimocli pubkey --pem relay.pem)"`. Put the DID into `RELAY_DID`, and delete `relay.pem` once it is in the secret.
2. **The secret** `<namespace>/node-relay` in Secrets Manager, one JSON object:

   | Property | Value |
   |---|---|
   | `db/url` | `postgres://<user>:<password>@<host>:5432/node_relay?sslmode=require` |
   | `did/signing-key` | the signing key, P-256, in PEM |

3. **The database** `node_relay` and its user. The relay makes its own tables.
4. **DIMO's dauth** has to issue tokens for `BASE_URL` (its allowed audiences), and dex has to know the client `node-relay`.

After a new signing key, set `podAnnotations.node-relay/restore` to the time: the pods restart with a fresh copy of the secret.

In prod the topics keep 72 hours (dis, `charts/dis`), in dev 2. A node that is down for longer loses the oldest data.

**The pods' memory limit, 512 MiB, is for 8 connected nodes.** Each takes up to 40 MiB while it is down and 55 while it catches up, and after an outage of the org host or of the relay all of them do that at once. Each pod has a delivery for every node. So before the ninth, raise `resources.limits.memory` by 55 MiB for each more; the chart sets `GOMEMLIMIT` to 90% of it, so a few more only make the relay slower: up to 12 nodes caught up within 512 MiB in every test, 14 not always. `NodeRelayTooManyNodes` says when a pod has more nodes than its limit is for, and `NodeRelayMemory` when it is near the limit.

## Tests

`go test -race ./relay/...` needs no containers. `relay/e2e`, a module of its own, connects a vehicle against this repository's real services, step-ca and din's lake, and starts the program itself. Tests of the database run only with `TEST_DATABASE_URL` set to a Postgres server on which they may create databases. In CI they fail without it.
