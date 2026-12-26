# vt

## Overview

The DIMO vt is being developed to deliver real-time vehicle notifications via webhooks. It aims to provide scalable and flexible event handling using Kafka.

## How To

Most actions are done via make commands. use `make help` to see all available commands.

```bash
make help
Specify a subcommand:
  build                build the binary
  run                  run the binary
  clean                clean the binary
  install              install the binary
  tidy                 tidy the go mod
  test                 run tests
  lint                 run linter
  docker               build docker image
  tools-golangci-lint  install golangci-lint
  add-migration        Generate migration file specify name with name=your_migration_name
  generate             run all file generation for the project
  generate-swagger     generate swagger documentation
  generate-go          run go generate
  ...
```

To create a db:

`$ docker compose up -d`

Add a migrations:
`$ make add-migration name=<migration_name>`

Migrate DB to latest:
`$ go run cmd/vt/main.go -migrate="only"`

To regenerate models:
`$ make generate-sqlboiler`

# Running locally

- in your postgres: `create database vt with owner dimo;` make sure you have user `dimo` setup in your local db.
- check to see if kafka is installed locally `brew services list`
- install kafka with brew services
- list all topics: `/opt/homebrew/opt/kafka/bin/kafka-topics --list --bootstrap-server localhost:9092`
- Create a topic:
- `/opt/homebrew/opt/kafka/bin/kafka-topics --create --topic topics.signals --bootstrap-server localhost:9092 --partitions 1 --replication-factor 1`
- Make sure to check .env to have the correct KAFKA_BROKERS and DEVICE_SIGNALS_TOPIC name

## Probes

Both are public, so neither says more than its status. What fails is in the log.

| Path | For | Answers |
|---|---|---|
| `/ping` | liveness | `200` while the process serves. A restart mends neither Postgres nor NATS, so it doesn't look at them |
| `/health` | readiness | `200` when Postgres answers, NATS is connected and every stream has a leader, or `503` |

## API Documentation

The vt provides webhook functionality for real-time vehicle telemetry notifications. Webhooks can be triggered by vehicle signals (like speed) or events (like harsh braking).

### Authentication and access

A webhook belongs to a DID. To call the API, sign in at dauth as that DID, naming vt's public URL (`PUBLIC_URL`) as the audience, with scope `read` to list and `write` to change anything. Present the identity token under the DPoP scheme, with a proof for each request:

```
Authorization: DPoP <identity token>
DPoP: <proof for this method and URL, from the key the token is bound to>
```

A bearer token, a token signed in for another service, and a data token from dauth's `/exchange` are all refused.

What a webhook is sent is decided by the org host (`ORG_HOST_URL`), the same authority dauth asks before issuing a data token. vt asks it, as its own DID (`VT_DID`), what the webhook's owner may read of the vehicle:

| Data | Abilities the owner needs |
| --- | --- |
| A signal | Those listed for it by `GET /v1/webhooks/signals`: `telemetry:read`, `location:precise` or `location:approximate` |
| An event | `telemetry:read` and `location:precise` |

- **Subscribing** a vehicle needs a grant that covers the webhook's data now; otherwise the request is refused with 403.
- **Each delivery** needs a grant that covers the reading's own timestamp. A reading from outside the grant's window is skipped. Without one, nothing is sent and nothing changes: not the webhook, and not its list of vehicles. So the list doesn't say which vehicles its owner may still read.
- **A grant that ends doesn't end the subscription.** If the owner of the webhook gets a grant again, calls come again within 5 minutes (`REFUSAL_CACHE_TTL`), for data that the new grant covers. The same goes for each new booking of a vehicle. Once somebody's exclusive hold over the vehicle ends it takes 10 seconds. To end it for good, unsubscribe the vehicle or delete the webhook.
- **A reading's age doesn't matter.** After an outage of the node, webhooks come for the readings it missed too, up to 72 hours old when DIMO's relay sends them. The payload's `time` is when the webhook was made: go by `timestamp` in `data.signal` or `data.event`.
- vt tells the org host which questions a reading is the reason for, and the host keeps what it remembers of those apart. So nobody can tell from how fast vt, dauth or the host answers that a condition was met.
- An answer from the org host is reused for `GRANT_CACHE_TTL` (default 1m), so a revoked grant can keep delivering for that long. A call that waited over 10 seconds (`NATS_DISPATCHER_RECHECK_AFTER`) for a slow endpoint is checked again before it is sent, and isn't sent if the grant is gone, the webhook was switched off or deleted, or the vehicle was unsubscribed.
- If the org host or dauth cannot be reached, nothing is delivered; the reading is delivered again after 30 seconds and then after longer and longer waits, `NATS_MAX_DELIVER` deliveries in all (default 5, about ten minutes), and then kept in the dead-letter stream. The same goes for a 5xx, a 429 or a timeout. Readings waiting for an org host that fails may take half of `NATS_MAX_ACK_PENDING` (default 5000), so they cannot hold up the others; more go to the dead-letter stream at once, from where `triggers-dlq replay` sends them again. On a node where an outage of a minute already means thousands of readings, raise it. It must be at least 8 x (`NATS_FETCH_BATCH` + `MAX_IN_FLIGHT`), or vt refuses to start.
- When the org host limits vt (429) or is busy (503 with the code `busy`), vt asks nothing for as long as its `Retry-After` says (1 to 60 seconds). Readings that need an answer meanwhile are delivered again up to a minute later, so **being limited means some webhooks are late, by a minute or more**; readings whose grant is remembered are not. After a cold start every active vehicle is asked about at once: at the org host's default of 70 a second for a node, two replicas are done with 1,000 vehicles in about half a minute. Each vt replica asks for itself, and so does each of din's when a relay sends the vehicles' events, all of them out of that one rate: it keeps up with 1,000 active vehicles, with two replicas of each. With more, readings stay late until the rate is raised. The table in `did-directory/docs/README.md` (Capacity) says to what. With half of `NATS_MAX_ACK_PENDING` waiting, vt stops taking new readings to catch up, for two minutes at most. A node still limited after that has more vehicles than its rate allows (`NODE_RATE_LIMIT_RPS` on the org host), and what cannot wait goes to the dead-letter stream.
- When a question gets no answer in 5 seconds and the org host said nothing to any other meanwhile, vt takes the org host to be hanging and asks nothing for 10 seconds.

Vehicles are named by DID, exactly as the telemetry names them in the CloudEvent `subject`.

Webhooks registered under a developer licence, before owners were DIDs, are kept in the database under an owner of the form `legacy:0x…`. No one can sign in as that owner, so they are not listed and do not fire.

### Webhook Registration

To register a webhook, make a POST request to `/v1/webhooks` with the following payload:

```json
{
  "service": "signals",
  "metricName": "vss.speed",
  "condition": "value > 55",
  "coolDownPeriod": 30,
  "description": "Alert when vehicle speed exceeds 55 mph",
  "displayName": "Speed Alert",
  "targetURL": "https://example.com/webhook",
  "status": "enabled",
  "verificationToken": "your-verification-token"
}
```

#### Required Fields

- `service`: The subsystem producing the metric:
  - `"signals"` — metricName uses schema prefix, e.g. `"vss.speed"`
  - `"events"` — metricName is the full event name, e.g. `"behavior.harshBraking"`
- `metricName`: The signal/event name to monitor (e.g., `"vss.speed"`, `"behavior.harshBraking"`)
- `condition`: A CEL expression that determines when the webhook fires
- `coolDownPeriod`: Minimum seconds between successive webhook calls
- `targetURL`: HTTPS endpoint that will receive webhook notifications. It must be reachable on the public internet: URLs whose host is, or resolves to, a loopback, private (RFC 1918), carrier-grade NAT, link-local (including `169.254.169.254`), unique-local IPv6 or other reserved address are rejected with `400`, as are URLs with credentials (`user:pass@`). The same rule is enforced on every delivery at connect time, so a hostname later re-pointed at an internal address fails delivery. Redirects are not followed, neither at registration nor on delivery: register the final URL.
- `verificationToken`: Token your endpoint must return during verification

#### Optional Fields

- `description`: Human-friendly explanation of the webhook's purpose
- `displayName`: User-friendly name for the webhook (must be unique per developer) if not provided, it will be set the to the Id of the webhook.
- `status`: Initial webhook state ("enabled" or "disabled", defaults to enabled)

#### Limits

One owner may have 1,000 webhooks on a node (`MAX_WEBHOOKS_PER_OWNER`), and 100,000 vehicles subscribed to them, all together (`MAX_SUBSCRIPTIONS_PER_OWNER`). A condition may have 2,048 bytes (`MAX_CONDITION_BYTES`), and those of all of an owner's webhooks 262,144 together (`MAX_CONDITION_BYTES_PER_OWNER`). `targetURL` and `description` may have 2,048 as well, and `displayName` and `metricName` 256. A request over a limit is refused with `400`, and what is there already stays. Of a list of vehicles, those that still fit are subscribed, and the answer names the others.

### CEL Conditions

CEL (Common Expression Language) conditions determine when webhooks fire. The API validates conditions during webhook creation and provides different variables based on the service type.

#### Signal Conditions (signals)

For signal webhooks, these variables are available in CEL expressions:

- `value`: Generic value field will either be a number or a string depending on the signal definition
- `source`: Signal source identifier
- `previousValue`: Previous signal value as a number or a string depending on the signal definition
- `previousSource`: Previous signal source

For location-type signals, additional variables are available:

- `value.latitude`: Current latitude coordinate
- `value.longitude`: Current longitude coordinate
- `value.hdop`: Current Horizontal Dilution of Precision
- `previousValue.latitude`: Previous latitude coordinate
- `previousValue.longitude`: Previous longitude coordinate
- `previousValue.hdop`: Previous Horizontal Dilution of Precision

**Examples:**

```javascript
// Simple threshold
"value > 55";

// Range check
"value >= 10.0 && value <= 50.0";

// Change detection
"valueNumber != previousValueNumber";

// Combine conditions
"valueNumber > 20 && valueNumber != previousValue";

// String conditions
"valueString == 'active'";

// String contains check
"valueString.contains('emergency')";

// Location-based conditions
"value.latitude > 40.0 && value.longitude < -70.0";

// GPS accuracy check
"value.hdop < 5.0";
```

#### Geographic Distance Function

The `geoDistance` function is available for location-based conditions and calculates the distance in kilometers between two geographic coordinates using the Haversine formula.

**Syntax:**

```javascript
geoDistance(lat1, lon1, lat2, lon2);
```

**Parameters:**

- `lat1`: First location's latitude (decimal degrees)
- `lon1`: First location's longitude (decimal degrees)
- `lat2`: Second location's latitude (decimal degrees)
- `lon2`: Second location's longitude (decimal degrees)

**Returns:** Distance in kilometers as a floating-point number

**Examples:**

```javascript
// Check if vehicle is within 10km of a specific location
"geoDistance(value.latitude, value.longitude, 40.7128, -74.0060) < 10.0";

// Detect significant movement from previous location
"geoDistance(value.latitude, value.longitude, previousValue.latitude, previousValue.longitude) > 5.0";

// Geofencing with accuracy check
"geoDistance(value.latitude, value.longitude, 37.7749, -122.4194) <= 1.0 && value.hdop < 5.0";

// Distance range check (between 50km and 100km from a point)
"geoDistance(value.latitude, value.longitude, 51.5074, -0.1278) >= 50.0 && geoDistance(value.latitude, value.longitude, 51.5074, -0.1278) <= 100.0";
```

The previous value is the one of the last webhook sent to you (the DID that owns the webhook) for that signal and vehicle, by any of your webhooks. What other owners' webhooks send doesn't change it. After a grant that ended and came again it is still what you were sent before. It is forgotten after 7 days, and a condition then sees zero or empty values, as before the first one.

#### Event Conditions (events)

For event webhooks, these variables are available:

- `name`: Event name
- `source`: Event source identifier
- `durationNs`: Event duration in nanoseconds
- `metadata`: Event metadata as string
- `previousName`: Previous event name
- `previousSource`: Previous event source
- `previousDurationNs`: Previous event duration
- `previousMetadata`: Previous event metadata

The previous event is the last one that this webhook sent for the vehicle. It is forgotten after 7 days as well.

**Examples:**

```javascript
// Specific event type
"name == 'HarshBraking'";

// Duration threshold
"durationNs > 1000000000";

// Metadata contains
"metadata.contains('emergency')";

// Complex conditions
"name == 'HarshBraking' && source == '0x1234567890abcdef1234567890abcdef12345678' && durationNs > 500";
```

#### CEL Expression Guidelines

1. **Return Boolean**: All conditions must evaluate to true/false
2. **Validation**: Conditions are validated when creating/updating webhooks
3. **Cost**: An evaluation may take 1,000 of CEL's cost units. Comparisons take a few; loops over lists in lists and searches in texts of several KB take many. A condition that needs more from the start is refused with `400`. One that needs more for a certain reading counts as not met for it. Only the operator sees that, in vt's log and in `vt_condition_over_cost_total`. A webhook that vt can't use because its condition was made before this limit is `failed`: send a new condition with `"status": "enabled"`
4. **Cross-Type Comparisons**: Numeric comparisons work across int/float types

### Display Name Behavior

Display names provide user-friendly identification for webhooks and have specific behavior:

#### Uniqueness

- Display names must be unique per owner
- The uniqueness constraint is case-insensitive

#### Automatic Assignment

- If no display name is provided, the webhook ID is used as the display name
- This ensures every webhook has a display name

### Available Signals

To get a list of available signals for the `metricName` field, make a GET request to `/v1/webhooks/signals`. This returns signal definitions including:

- Signal name (for use in metricName)
- Description of what the signal represents
- Unit of measurement
- Data type (determines which CEL variables to use)

### Webhook Verification

Before accepting a webhook registration, the API verifies your endpoint:

1. Sends a POST request to your targetURL with `{"verification": "test"}`
2. Expects a 200 response containing your verification token
3. Registration fails if verification doesn't succeed within 10 seconds

### Updating a Webhook

`PUT /v1/webhooks/{webhookId}` changes only the fields you send (`condition`, `coolDownPeriod`, `targetURL`, `status`, `description`, `displayName`), and vt goes by them a few seconds later. A webhook can only be read, updated, deleted or (un)subscribed by its owner; anyone else gets `404`.

Changing `targetURL` requires `verificationToken`. The new URL must pass the same URL rules and the same verification as registration before the change is saved; if it does not, the request fails with `400` and the webhook keeps its current URL. Sending the current `targetURL` unchanged, or not sending it, needs no token.

```json
{
  "targetURL": "https://example.com/new-webhook",
  "verificationToken": "your-verification-token"
}
```

### Subscribing a Tag

A webhook can take a tag as its subject in place of vehicles one by one. A tag is a named group of vehicles that an org keeps, and the org gives you one grant (a delegation) over it. Vehicles that join the tag are then covered without a new subscription, and vehicles that leave it stop.

| Request | Body | Answer |
| --- | --- | --- |
| `POST /v1/webhooks/{webhookId}/subscribe/tag` | `{"tag": "at://<org DID>/network.dimo.org.tag/<slug>", "grant": "at://<org DID>/network.dimo.delegation/<record key>"}` | `201`, or `200` when the webhook has the tag already (the grant you send replaces the one it had) |
| `DELETE /v1/webhooks/{webhookId}/unsubscribe/tag` | `{"tag": "at://..."}` | `200` |
| `GET /v1/webhooks/{webhookId}/tags` | | `[{"tag": "at://...", "grant": "at://...", "createdAt": "..."}]` |

- **Subscribing** needs the grant to give you, over the tag, every ability the webhook's data takes (see above); otherwise the request is refused with `403`. No vehicle is asked about then.
- **Each delivery** is checked under that grant alone, for the reading's own timestamp. Another grant you hold over a vehicle that is not in the tag sends you nothing through the tag's webhook.
- **A vehicle that joins the tag** gets its first webhook within a minute (`TAG_MEMBERS_REFRESH`), plus what the org host takes to see the change. vt asks the org host for the tag's vehicles that often.
- **A vehicle that leaves the tag** stops within `GRANT_CACHE_TTL` (default 1m), which is how long vt reuses the org host's answer for it. After that only readings from before it left are sent, for about five minutes, so that those still on their way arrive.
- **A grant that is revoked** stops the tag's webhook within `GRANT_CACHE_TTL`. The subscription stays: when the org gives the grant again under the same record, calls come again within `TAG_MEMBERS_REFRESH`, or within `REFUSAL_CACHE_TTL` (default 5m) for a vehicle whose reading was refused meanwhile. The same goes for a vehicle that leaves the tag and joins it again. With a new record, subscribe again with it.
- A vehicle that is subscribed to the webhook itself and is also in its tag gets one call, as its own subscription.
- A call that came through a tag names it in `data.tag`.
- `DELETE /v1/webhooks/{webhookId}/unsubscribe/all` and deleting the webhook remove its tags too. `GET /v1/webhooks/{webhookId}` and `GET /v1/webhooks/vehicles/{assetDID}` list only the vehicles subscribed one by one.
- A webhook may be subscribed to 20 tags. The vehicles of a tag do not count towards `MAX_SUBSCRIPTIONS_PER_OWNER`.

### When Deliveries Fail

A delivery succeeds when your endpoint answers with a 2xx status within 20 seconds. Otherwise:

| The endpoint | What vt does |
|---|---|
| answers 5xx, 408 or 425, or can't be reached | tries twice more within a second, then counts one failed delivery |
| takes too long | tries once more, up to 35 seconds after it began, then counts one failed delivery |
| answers another 4xx, or a redirect | counts one failed delivery |
| answers 429 | drops the call, and doesn't count it |
| gave no answer five times in a row, tries included | makes no call to that URL for 30 seconds: drops yours, and doesn't count them |

After those 30 seconds vt sends one call, once. Your other calls to that URL wait for what becomes of it, while those to your other URLs go on. With any answer the waiting ones are all sent; without one that call counts as failed, the waiting ones are dropped, and the next 30 seconds begin. Another owner's webhooks with the same URL have no part in this, and each vt replica goes by its own calls.

**A call that failed is not sent again later.** The next reading that meets the condition makes a new one.

**A call can also be lost without a failure.** Calls that wait for your endpoint are in vt's memory. When vt is updated or stopped it sends them first, for as long as it is given (two minutes on a node that nodectl deployed). When it crashes, or its machine does, those that waited or were under way are gone, and nothing says so. The faster your endpoint answers, the fewer they are. And a car's event with more than about 1 MB of data calls no webhook at all. The node's query service has all of these readings: an app that may not miss any asks there too, for the time since it last did.

**An endpoint should answer fast, and do its work afterwards.** An owner whose webhooks are the only ones with calls can have 32 under way and 4,096 more waiting, in each vt replica (`NATS_DISPATCHER_WORKERS`, `NATS_DISPATCHER_QUEUE_SIZE`). Owners who have many at the same moment share the places, about 2,340 waiting for each of two and 530 for each of ten, so a slow endpoint holds up the webhooks of its own owner and nobody else's. An endpoint that answers in 100 ms takes about 320 calls a second from a replica: when very many readings come at once, as after an outage, a good endpoint can be too slow as well. For a reading over that, vt makes no call at first. What happens then is decided for the message that the reading came in, which may have readings of several signals:

- If it called another owner's webhook too, the call is dropped, and `vt_dispatcher_over_share_dropped_total` counts it: delivered again, the message could call the others twice.
- If not, the message is delivered to vt again after 30 seconds and then after longer and longer waits, as when the org host can't be reached. It ends in the dead-letter stream if there is still no place after `NATS_MAX_DELIVER` deliveries, or at once when half of `NATS_MAX_ACK_PENDING` (2,500 messages by default) are waiting that way.

Neither counts as a failed delivery, so `GET /v1/webhooks` shows nothing of it. vt doesn't send what is in the dead-letter stream by itself: whoever runs the node can (`triggers-dlq replay`), for 7 days by default.

**With a cooldown there is one call at a time for a vehicle.** The cooldown begins when a call is delivered, and while one is under way or waiting no other is made for that webhook and vehicle: readings that meet the condition meanwhile are not sent later, also when the call then fails. So with an endpoint that takes longer than the cooldown, calls come as fast as it answers. For every reading that meets the condition, use a cooldown of 0. Each vt replica looks at its own calls, so with two of them two calls can go out at the same time.

**After several failed deliveries in a row the webhook is switched off:** its `status` becomes `failed`. How many is `MAX_WEBHOOK_FAILURE_COUNT`, 5 on a node that nodectl deployed, and 1 if it isn't set. For up to 5 minutes vt still tries a reading now and then, and one that gets through switches the webhook on again. After that nothing is sent until its owner does it:

```json
PUT /v1/webhooks/{webhookId}
{"status": "enabled"}
```

What the vehicles sent while it was off is not delivered afterwards: read it from the node's query service. **vt tells nobody that a webhook is off.** `GET /v1/webhooks` shows the `status` and `failureCount` of each of yours, so an app that depends on its webhooks asks for them regularly. A `PUT` without `status` changes what it names, but leaves a webhook that is off as it is. Calls that still went by the webhook as it was before a change, as some do for a few seconds after it, don't count when they fail.

### Checking the Signature

The answer to a registration has a `signingSecret`, and is the only one that shows it. vt signs every delivery with it:

- `X-DIMO-Timestamp`: when it was sent, in Unix seconds
- `X-DIMO-Signature`: HMAC-SHA256 in hex, over the timestamp, a `.` and the body as it came. The key is the text of the secret as it is, not the bytes that its hex digits stand for.
- `X-DIMO-Signature-Version`: `v1`

```python
import hashlib, hmac, time

def is_from_vt(secret, headers, body):  # body: the bytes as they came, before any JSON parsing
    sent = headers.get("X-DIMO-Timestamp", "")
    want = hmac.new(secret.encode(), sent.encode() + b"." + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want.encode(), headers.get("X-DIMO-Signature", "").encode()):
        return False
    return abs(time.time() - int(sent)) < 300  # an old call that somebody sends again
```

Refuse a call that doesn't pass, and one without these headers. The request that verifies your endpoint at registration isn't signed, since you have no secret yet.

`POST /v1/webhooks/{webhookId}/rotate-secret` makes a new secret and answers with it. Calls may be signed with the old one for a few seconds more, so accept both for a minute.

### Webhook Payload

A call can come twice, for example after vt restarts. Both have the same `id`: keep the ones you have seen for a day, and drop a second one. (`data.webhookId` is the webhook, the same in each of its calls.)

When a webhook is triggered, a [CloudEvent](github.com/DIMO-Network/cloudevent?tab=readme-ov-file#example-cloudevent-json) is sent to the targetURL.
The subject of the vehicle is the [DID](https://github.com/DIMO-Network/cloudevent?tab=readme-ov-file#decentralized-identifier-did-formats) of the vehicle that triggered the webhook.

Example of a signal webhook payload:

```json
{
  "id": "5f1d7a90c3b24e8896f2a4c01b7de359", // The same each time this reading is sent to this webhook
  "source": "vt",
  "specversion": "1.0", // Version of the spec always 1.0
  "subject": "did:dimo:7f3c9a51d2e84b06", // DID of the vehicle
  "time": "2025-08-13T10:15:07.630545Z", // Timestamp of the cloudevent was created
  "type": "dimo.trigger", // Type of the cloudevent always dimo.trigger when sent from a webhook
  "datacontenttype": "application/json", // Content type of the data always application/json
  "dataversion": "signals/v1.0", // Versioning for the data field in the payload.
  "data": {
    "service": "signals", // Service that sent the signal
    "metricName": "vss.speed", // Name of the signal/event
    "webhookId": "1fab16e0-3a51-4118-bc3a-6b6d2fecfe13", // UUID of the webhook
    "webhookName": "Speed Alert", // Display    Name of the webhook
    "assetDID": "did:dimo:7f3c9a51d2e84b06", // DID of the vehicle
    "condition": "valueNumber \u003e 20", // Condition that was used to trigger the webhook escaped for json
    "tag": "at://did:web:org.example/network.dimo.org.tag/night-shift", // Only when the vehicle is covered through a tag the webhook is subscribed to
    "signal": {
      "name": "speed", // Name of the signal
      "unit": "km/h", // Unit of the signal
      "timestamp": "2025-08-13T10:15:04.610342Z", // Timestamp of the signal was captured
      "source": "0xF26421509Efe92861a587482100c6d728aBf1CD0", // 0xAddress of the connection that produced the signal
      "producer": "did:dimo:5b1e0c77a9f24d13", // DID of the device that produced the signal
      "valueType": "float64", // data type of the value field either float64 or string
      "value": 25 // Value of the signal
    }
  }
}
```
