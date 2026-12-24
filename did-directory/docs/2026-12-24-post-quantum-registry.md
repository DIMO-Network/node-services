# Operating the post-quantum registry

This is for whoever runs the DID registry (`did-directory`) or a mirror of it, on call included. It says what each procedure is for, which commands to run in which order, what they print, and what to check afterwards.

If something is wrong right now, start with the table below.

| What you see or suspect | Go to |
|---|---|
| Somebody can forge classical signatures, or it looks like it | [Freeze](#freeze-stop-classical-signatures-now). It takes seconds and needs nobody's approval. |
| `registry apply` (the sync Job) failed | [When the Job fails](#when-the-job-fails) |
| The registry answers 503 to writes, or is not ready | [When the registry takes no writes](#when-the-registry-takes-no-writes) |
| The database was restored from a backup | [After a restore](#after-a-restore) |
| The receipt key may have leaked | [A stolen receipt key](#a-stolen-receipt-key) |
| Nobody can unwrap the receipt key any more | [A lost receipt key](#a-lost-receipt-key) |
| A root key may have leaked, or is gone | [A stolen root key](#a-stolen-root-key), [A lost root key](#a-lost-root-key) |
| A mirror answers 503, or its log says `MIRROR HALTED` | [When a mirror refuses reads](#when-a-mirror-refuses-reads) |

## What there is to operate

The registry keeps one log. Most of its records are operations: somebody created or changed a DID. Each record has a number, its **seq**, and a time, `createdAt`, and the registry signs both in a **receipt**. A mirror copies the log and checks every signature in it.

A few records are **registry entries**. They belong to no DID. They change the rules for the records after them: which key signs receipts, which keys may sign entries, and from when on classical signatures no longer count. Entries are numbered from 1, and each holds the hash of the one before, so none can be left out or moved.

| Word | What it is |
|---|---|
| Classical signature | One by a P-256 or secp256k1 key. A large quantum computer could forge it. |
| Sunset (`pqSunset`) | The time after which the registry refuses classical signatures. None is set until an entry sets one. Once it has passed, it can never be cleared or postponed. |
| Root key | An ML-DSA-87 key in AWS KMS that signs registry entries and nothing else. There are two, each in an AWS account of its own. |
| Receipt key | An ML-DSA-65 key that the registry's pods hold in memory and sign every record with. It is stored only wrapped by KMS. |
| Pin | A root key that a registry or a mirror trusts because its configuration says so (`REGISTRY_ROOT_KEYS`). |
| The list | The signed entries in the chart's values, `registryEntries`. Entries are only ever added at its end. |
| The Job | `did-directory registry apply`, run before every deployment of the registry. It stores the listed entries that the database does not hold yet. |
| Freeze | A switch in the registry's database that makes it refuse classical signatures. It can be lifted. |

Most entries take the signature of one root. A change of the root keys and a `receiptRecovery` take both. A signed entry does nothing by itself: somebody has to be able to run the Job. No HTTP route takes an entry.

That leaves one risk you should know. Whoever has **one stolen root key and can also run `registry apply`** with the registry's settings can set a sunset that has already passed, and nothing can undo that. So treat the right to change the registry's chart, or to start a Job with its credentials, as you treat a root key.

## The commands

`did-directory registry <command>`. In the image the program is called `directory`, so in a pod it is:

```
kubectl exec deploy/did-directory -- directory registry status
```

| Command | What it does | What it needs |
|---|---|---|
| `status` | Shows what the database holds and what is in force. Changes nothing. | `DATABASE_URL`, `REGISTRY_NETWORK`, `REGISTRY_ROOT_KEYS` |
| `freeze --reason "..."`, `unfreeze` | Sets and lifts the freeze. | `DATABASE_URL` and nothing else |
| `sign` | Signs the next entry and prints it. | `REGISTRY_NETWORK`, `REGISTRY_ROOT_KEYS`, the list as a file, a root key |
| `apply` | Stores the listed entries that the database does not hold. | everything a pod of the registry has |
| `key` | Prints the `did:key` of a root key or of the receipt key. | the key |
| `init` | Makes the keys and the first entry of a local or test registry. Refuses `prod`. | nothing |

They read the same environment variables and settings file as the server, so in a pod they need no flags for that. They exit with 0 when they did what you asked, with 1 when they refused or failed, and with 2 when the command line is wrong.

Keys are thousands of characters long. Wherever a person has to compare them, the commands show a **fingerprint** such as `7a1c-2f08-35e6-5d09-0328`. It is the start of the SHA-256 of the `did:key`, so you can compute it yourself, without the dashes: `printf %s "$KEY" | shasum -a 256 | cut -c1-20`.

### Practice first

Every procedure here can be tried on a registry of your own. You need a Postgres database and the program:

```sh
did-directory registry init --network local --dir practice
cd practice
export REGISTRY_NETWORK=local REGISTRY_ROOT_KEYS_FILE=$PWD/roots.json
export REGISTRY_ENTRIES_FILE=$PWD/entries.json RECEIPT_KEY_SEED_FILE=$PWD/receipt.seed
export DATABASE_URL=postgres://...
did-directory registry apply
did-directory -settings /dev/null
```

`init` writes both root keys, the receipt key, the pins and entry 1 to files. In the procedures, put `--seed-file root-1.seed` where they say `--kms-key "$ROOT1"`, and a file with `openssl rand -hex 32` in it where they make a receipt key with KMS. `docker compose up` in `did-directory/` starts such a registry without any manual step.

## Settings

A registry:

| Setting | Value |
|---|---|
| `DATABASE_URL` | The registry's Postgres database. |
| `REGISTRY_NETWORK` | `prod`, or the name of the network, such as `const1`. It is part of every DID made there. |
| `REGISTRY_ROOT_KEYS`, or `REGISTRY_ROOT_KEYS_FILE` | The pins, a JSON list: `[{"key": "did:key:z...", "fromN": 1}, ...]`. |
| `REGISTRY_ENTRIES_FILE` | A file with the list of signed entries, as JSON. The registry takes writes only while its database holds every entry in it, and none under an empty list. |
| `RECEIPT_KEY_KMS_CIPHERTEXT` | The receipt key, wrapped by KMS, in base64. KMS unwraps it when the process starts. |
| `RECEIPT_KEY_SEED_FILE` | Instead of the one above, on networks other than `prod`: a file with the key's 32-byte seed in hex. |
| `TRUSTED_PROXIES` | The addresses of the ingress. Without it all clients behind the ingress count as one, and share one rate limit. |

A mirror takes `UPSTREAM_URL`, `REGISTRY_NETWORK`, the same pins, its own `DATABASE_URL`, and neither entries nor a receipt key. [Running mirrors](#running-mirrors) has the rest.

## First start

There is no upgrade from a registry of the earlier format. A database that holds records from before receipts makes the process stop with "the operations table holds records of the format before receipts and registry entries". Such a network is [reset](#resetting-a-network). This section starts a log from nothing.

**1. Make the two root keys**, each in an AWS account of its own that runs nothing else. Whoever controls one account must not control the other.

```
aws kms create-key --key-spec ML_DSA_87 --key-usage SIGN_VERIFY --description "did:dimo prod registry root 1"
```

The people who sign need `kms:GetPublicKey` and `kms:Sign` on their key. Nobody else needs anything on it.

**2. Make the receipt key** in the registry's account. The wrapping key is an ordinary symmetric KMS key, and only the registry's role may call `kms:Decrypt` with it. This command returns the key only in wrapped form, so nobody sees it:

```
aws kms generate-data-key-without-plaintext --key-id alias/did-directory-receipt --number-of-bytes 32 \
  --query CiphertextBlob --output text
```

The output is the value of `RECEIPT_KEY_KMS_CIPHERTEXT`.

The `aws` commands on this page were checked against the reference of the AWS CLI and have not been run. Try them on a test network first.

**3. Write down the public keys.** For the root keys, with access to each:

```sh
KEY1=$(did-directory registry key --kms-key "$ROOT1")
KEY2=$(did-directory registry key --kms-key "$ROOT2")
```

```text
root key, ML-DSA-87, fingerprint 440c-74fb-ed9f-4b99-2cab
root key, ML-DSA-87, fingerprint de82-84ae-2029-b952-ff23
```

For the receipt key the command has to run with the registry's role, because it asks KMS to unwrap the key. Run it once in a pod with the registry's service account and `RECEIPT_KEY_KMS_CIPHERTEXT` set:

```sh
RECEIPT=$(did-directory registry key)
```

```text
receipt key, ML-DSA-65, fingerprint 7a1c-2f08-35e6-5d09-0328
```

**4. Write the pins.** They go into the registry's settings and into those of every mirror.

```sh
jq -n --arg a "$KEY1" --arg b "$KEY2" '[{key: $a, fromN: 1}, {key: $b, fromN: 1}]' > roots.json
```

**5. Sign entry 1**, which authorizes the receipt key. The list is still empty:

```sh
export REGISTRY_ROOT_KEYS_FILE=$PWD/roots.json
echo '[]' > entries.json
did-directory registry sign --entries entries.json --kind receiptKey --key "$RECEIPT" --kms-key "$ROOT1" > signed.json
jq --slurpfile e signed.json '. + $e' entries.json > new.json && mv new.json entries.json
```

`REGISTRY_NETWORK` has to be set to the network's name here too. What `sign` shows and asks is described under [Signing an entry](#signing-an-entry).

**6. Deploy** with the pins, the wrapped receipt key and the list. The Job stores entry 1:

```text
entry 1 (receiptKey) stored at seq 1, createdAt 2026-12-24T22:35:30.594650Z
```

Until then a pod answers 503, on `/health` and on `/ready`, with `the registry's entries are not all in place`.

**7. Check.** `GET /health` of the registry answers 200:

```text
{"classicalFrozen":false,"entryN":1,"network":"local","pqSunset":null,"seq":1,"status":"ok"}
```

## What the chart must render

There is no chart for `did-directory` in this repository. Whoever writes one needs this:

- **The list as a file.** `registryEntries` in the values, rendered with `toJson` into a ConfigMap and mounted; `REGISTRY_ENTRIES_FILE` is its path. The keys of the JSON may come in any order.
- **The Job.** `directory registry apply` as an ArgoCD `PreSync` hook, with the same `DATABASE_URL`, network, pins, list and receipt key as the pods, and the same service account, which may call `kms:Decrypt`. It writes to the database directly and needs no running pod. A hook runs before the sync changes anything else, so give it a ConfigMap of its own, as a `PreSync` hook in an earlier wave. Otherwise it reads the list of the last deployment.
- **A restart when the list, the pins or the receipt key change.** A pod reads them when it starts. A checksum of them in the pod's annotations does it.
- **Probes.** Readiness on `GET /ready`, every 1 to 2 seconds. Liveness on `GET /ping`. Do not use `/health` for readiness: on a mirror it keeps answering 200, with the reason in its body, while the mirror refuses every read. When all mirrors behind a Service refuse reads, the Service is empty and dauth gets no answer. dauth takes that as "not known", never as "no sunset".
- **Memory.** At least 1.5 GiB for a mirror. Checking the longest log that the registry allows takes about 0.5 GiB, and a mirror may check several logs at a time.
- **One upstream for each mirror.** See [Running mirrors](#running-mirrors).
- **Two AWS accounts for the root keys**, apart from the one that the registry runs in.

## Signing an entry

Every change of keys or of the sunset goes through these steps. The procedures after this section only name what differs.

**1. Get the list** as a file, from the chart's values. The registry serves the entries that it holds, so you can also get it there, and the two must be the same:

```sh
curl -s "$REGISTRY/registry/entries" | jq '[.[] | {entry, sigs}]' > entries.json
```

**2. Sign.** You need the network's name and the pins, from the registry's settings, and your root key. The number of the entry and the hash of the one before come from the file.

```sh
did-directory registry sign --entries entries.json --kind pqSunset --value 2029-06-30T00:00:00Z --kms-key "$ROOT1" > signed.json
```

Before it signs, it shows on the terminal what the entry says, which root signs it, and what is in force before and after:

```text
Registry of the network local. entries.json ends at entry 1

entry 2
  kind       pqSunset: sets a sunset
  prev       QwB8n-nPaiDMVrkUsBsEhY9ilhdvPOeHrbVj1CTVOwY
  value      2029-06-30T00:00:00Z
  key        none
  lastSeq    none
  signs now  root 9ce6-dd2f-88f7-64aa-f7a1  (ML-DSA-87, did:key:z5fhGiiJ...KDar8EvzoJKC)

In force before it
  pqSunset         none
  receipt keys     6e01-fbe8-4804-eeac-66ef
  checkpoint keys  none
  root keys        9ce6-dd2f-88f7-64aa-f7a1  c1c9-6464-23f4-3763-f4ba
In force after it (* changes)
* pqSunset         2029-06-30T00:00:00Z
  receipt keys     6e01-fbe8-4804-eeac-66ef
  checkpoint keys  none
  root keys        9ce6-dd2f-88f7-64aa-f7a1  c1c9-6464-23f4-3763-f4ba

NOTE: this sunset is permanent from 2029-06-30T00:00:00Z on. Only an entry that is applied before then, and not
only signed, can clear it or postpone it.
NOT CHECKED, because DATABASE_URL is not set:
  - that the database holds the listed entries and no other, and when they were applied
registry apply checks all of it, and refuses an entry that is wrong.
Sign entry 2 with this root? Type yes to go on:
```

Compare the fingerprints of the keys with the ones you were told by another way than the message that asked you to sign. Then type `yes`. Only the signed entry goes to `signed.json`. Without a terminal the command refuses, unless you add `--yes`.

The part that starts with NOT CHECKED is normal. You are not expected to have access to the registry's database. If you do, set `DATABASE_URL`, and `sign` checks the entry against the real log.

**3. If the entry takes two roots** (`rootKey`, `receiptRecovery`), the output says so. Send `signed.json` and the list to the holder of the other root, who sees the same picture and adds a signature:

```
did-directory registry sign --entries entries.json --cosign signed.json --kms-key "$ROOT2" > both.json
```

Go on with `both.json`.

**4. Add the entry to the end of the list**, commit, and sync. In the chart the output is one more item of `registryEntries`: a line of JSON is valid YAML. In a file:

```sh
jq --slurpfile e signed.json '. + $e' entries.json > new.json && mv new.json entries.json
```

Never remove an entry from the list, and never change one. If you do, the Job fails.

**5. Check.** The Job's log has a line such as `entry 2 (pqSunset) stored at seq 3, createdAt ...`. `/health` of the registry shows the new `entryN`. `registry status` shows all of it:

```text
network                  local
log ends at              seq 9
database clock           2026-12-24T22:36:37Z
pqSunset                 2029-06-30T00:00:00Z
freeze                   none
entries                  4 stored, the same as in the list
this process signs with  1734-05d5-d5d2-3476-3e1e, which entry 2 authorized
this process             takes writes

ENTRY  SEQ  CREATED AT                   KIND        HASH                                         WHAT IT DOES
1      1    2026-12-24T22:36:36.395522Z  receiptKey  dZVztsPuLJQYutenSoDlg9rVGrIzZlTUCdbeC9bfxho  authorizes 1526-2c4e-97d2-9695-1ed0
2      5    2026-12-24T22:36:36.791292Z  receiptKey  gHwq8RrS2zATAbhxUWvGZlEq945Sp2cX5srtePxqzdQ  authorizes 1734-05d5-d5d2-3476-3e1e
3      7    2026-12-24T22:36:37.069167Z  receiptKey  fvtWghkKP5P7JETHj6KEqgBcCVklxbsZAyFY2nRZDxs  retires 1526-2c4e-97d2-9695-1ed0 at seq 5
4      8    2026-12-24T22:36:37.137768Z  pqSunset    WxdvcyFO1_llCLvRWoBN5EulsqsqPce8R1CLQ2Y7yR8  sunset 2029-06-30T00:00:00Z

RECEIPT KEY               AUTHORIZED BY  VALIDITY           LAST SEQ IT SIGNED
1526-2c4e-97d2-9695-1ed0  entry 1        valid up to seq 5  5
1734-05d5-d5d2-3476-3e1e  entry 2        in force           9

ROOT KEYS THAT MAY SIGN ENTRY 5
5249-5a57-43fc-1dc2-06df
1176-c98b-c544-2b91-aaf0
```

Seqs may skip numbers. That is not a sign of a lost record.

### When the Job fails

The Job stops at the first entry that it cannot store. The ones before it stay stored. Its last lines name the entry and mostly say what to do. Running it again is always safe: it skips what the database holds.

| The Job says | What happened | What to do |
|---|---|---|
| `entry N of the list is not the one the database holds` | An entry in the list was changed. | Put the original back. `/registry/entries` has it. |
| `the database holds entry N, and the list ends at M` | An entry was removed from the list, or an old version of the chart was synced. | Put it back. |
| `the receipt key is not in force` | The Job has a receipt key that cannot sign this entry's receipt. Usually the entry that adds a key and the switch to that key were deployed together. | Run the Job with the key that it names. See [Rotating the receipt key](#rotating-the-receipt-key). |
| `lastSeq is X, but the key signed up to seq Y` | A pod stored a record with the old key after you read its last seq. | Check that no pod signs with it any more, and sign the entry again. Replace it in the list: it was never stored. |
| `run registry apply --after-restore` | The entry was signed for a longer log than this one. | [After a restore](#after-a-restore) if there was one. If not, the `lastSeq` was mistyped: sign the entry again. |
| `it was signed for a log that ends at X` | A record came after a `receiptRecovery` was signed, and made it void. | [A lost receipt key](#a-lost-receipt-key), again, with a new key. |
| `a sunset that has passed cannot be loosened` | The entry clears or postpones a sunset that passed before the entry was applied. | Take the entry out of the list and sign those after it again. The sunset stays. |
| `do not fit this process's settings` | The pins or the network are not those that this log was started with, or `DATABASE_URL` leads to another registry. | Compare them with the last deployment. |

## Rotating the receipt key

You do this as a routine, and as soon as somebody may have seen the key. The new key has to be authorized before a pod uses it, and the old one retired after the last pod has stopped using it. So it takes **three deployments, in this order**. A step done too early stops writes with a 503. It never damages the log.

**1. Make the new key** as in [First start](#first-start), step 2, and get its `did:key` with `registry key` (step 3). Sign the entry that authorizes it:

```sh
did-directory registry sign --entries entries.json --kind receiptKey --key "$NEWKEY" --kms-key "$ROOT1" > signed.json
```

Add it to the list and sync. **Do not change `RECEIPT_KEY_KMS_CIPHERTEXT` yet.** If you do, the Job stops:

```text
registry apply: entry 2 (receiptKey) was not stored: the receipt key is not in force at the next seq: entry 2 at seq 4
This process signs with the receipt key 2ba8-bfc0-caf6-0a75-6a2d. The receipt of entry 2 must be by 7a1c-2f08-35e6-5d09-0328: run registry apply with that key.
```

**2. Switch the pods.** Change `RECEIPT_KEY_KMS_CIPHERTEXT` to the new key and sync. During the rollout both keys are in force, so old and new pods write side by side. Wait until the rollout is complete and no old pod is left.

**3. Retire the old key.** Read the last seq that it signed:

```sh
did-directory registry status
```

```text
RECEIPT KEY               AUTHORIZED BY  VALIDITY  LAST SEQ IT SIGNED
7a1c-2f08-35e6-5d09-0328  entry 1        in force  5
2ba8-bfc0-caf6-0a75-6a2d  entry 2        in force  6
```

Take the old key's `did:key` from the entry that authorized it, here entry 1, and its last seq, here 5:

```sh
OLDKEY=$(jq -r '.[] | select(.entry.n == 1) | .entry.key' entries.json)
did-directory registry sign --entries entries.json --kind receiptKey --key "$OLDKEY" --last-seq 5 --kms-key "$ROOT1" > signed.json
```

Add it to the list and sync.

**4. Check** with `registry status` that the old key is `valid up to seq 5`. Every record that it signed up to there stays valid. A pod that still runs with it answers 503 with `the receipt key is not in force at the next seq`.

**5. Keep the old wrapped key**, and the KMS key that wraps it, for as long as you have backups of the database from before the retirement. After a restore from one of those you need it again. It is still a secret: whoever has it can vouch for false records up to its last seq, to a mirror that they can also cut off from the registry.

A key can never come back. Always make a new one.

### A stolen receipt key

The key cannot change a DID. What a thief can do is stand between one mirror and the registry, and show that mirror records that the registry never stored. So act quickly, but in the same order as above.

1. Rotate the key, all three deployments, right away. The pods switch in the second, and the third ends the stolen key.
2. For the third, take the last seq from the registry's own database (`registry status`), never from a mirror.
3. Watch the mirrors. One that took a false record notices when the honest log contradicts it: it refuses reads, and halts. Empty its database and restart it, and it copies the log again.

Until signed checkpoints exist, a mirror whose connection the thief controls can be kept from seeing the retirement. If you suspect that, compare `seq` and `entryN` on `/health` of the registry with `mirror.seq` on `/health` of the mirror over a connection that you trust.

### A lost receipt key

The key is lost when no running or stored copy can be used any more: the wrapped value is gone, or the KMS key that unwraps it was deleted. No key can then sign the receipt of a new entry, so an ordinary entry cannot help. A `receiptRecovery` does. It takes both roots.

**1. Stop every pod of the registry**, and keep them stopped until step 5. Scale the deployment to 0 and wait until the pods are gone. This matters: a single record stored after the entry was signed makes it void. Reads go on through the mirrors, which soon refuse them, too, as they cannot reach the registry (after `MIRROR_MAX_LAG`).

**2. Make a new receipt key** and get its `did:key`, as in [First start](#first-start), steps 2 and 3.

**3. Read where the log ends**, from a pod that has the registry's settings and runs only this command:

```sh
did-directory registry status
```

```text
log ends at              seq 4
```

**4. Sign**, first one root, then the other. The entry holds the time of signing and the end of the log. The command fills in the time by itself, and it takes the end from `--head-seq`, or from the database if `DATABASE_URL` is set. Check that your clock is right.

```sh
did-directory registry sign --entries entries.json --kind receiptRecovery --key "$NEWKEY" --head-seq 4 --kms-key "$ROOT1" > signed.json
did-directory registry sign --entries entries.json --cosign signed.json --kms-key "$ROOT2" > both.json
```

**5. Deploy in one step:** the entry at the end of the list, the new `RECEIPT_KEY_KMS_CIPHERTEXT`, and the old number of replicas. The Job stores the entry, and then the pods start.

```text
entry 2 (receiptRecovery) stored at seq 7, createdAt 2026-12-24T22:36:06.921286Z
```

**6. Check** `/health`, and `registry status`: every earlier receipt key is `valid up to seq 4`, and the new one is in force.

If a pod was still running and stored something, the Job says so:

```text
registry apply: entry 2 (receiptRecovery) was not stored: invalid registry entry: it was signed for a log that ends at 3, this one ends at 4 and its own seq is 5
A record was stored after this recovery was signed, and made it void. Stop every pod of the registry, sign a receiptRecovery
again with a new key, and destroy the key of this one.
```

Then start again at step 1, **with another new key**. The void entry with both signatures still exists, and whoever holds its key could use the two together against a mirror. So destroy that key: remove its wrapped value everywhere.

## Root keys

The registry and every mirror hold the pins, and each pin is a root key with a window of entry numbers: it may sign entries `fromN` to `toN`. Without `toN` the window is open. A window that is closed also names the hash of entry `toN`, as `hashAtToN`. That fixes the history up to there: a log with another entry in that place is refused.

A root can also come and go by entries in the log. Then nobody has to change a pin. Which way applies depends on whether you still have both roots.

- **Both roots can still sign** (a planned change, or a stolen key that you still have): use entries.
- **Only one can**, or none: change the pins.

A registry takes no writes, and a mirror serves nothing, until its log has reached every `toN` in its pins.

### Replacing a root key

This is for a planned change. It takes two entries, and each takes two roots.

**1. Make the new root key** and read its `did:key`:

```sh
KEY3=$(did-directory registry key --kms-key "$ROOT3")
```

**2. Add it**, signed by both roots in force:

```sh
did-directory registry sign --entries entries.json --kind rootKey --key "$KEY3" --kms-key "$ROOT1" > signed.json
did-directory registry sign --entries entries.json --cosign signed.json --kms-key "$ROOT2" > both.json
```

Add `both.json` to the list, sync, and check that `registry status` lists three root keys.

**3. Retire the old one.** `--last-seq` is the end of the log, as `registry status` shows it (`log ends at`), here 3. The new root can give the second signature.

```sh
did-directory registry sign --entries entries.json --kind rootKey --key "$KEY2" --last-seq 3 --kms-key "$ROOT1" > signed.json
did-directory registry sign --entries entries.json --cosign signed.json --kms-key "$ROOT3" > both.json
```

Add it to the list, sync, and check that `registry status` lists the two roots you want:

```text
ROOT KEYS THAT MAY SIGN ENTRY 4
a5c8-8341-50f7-3842-a029
c531-8a8e-b026-2691-4dbe
```

At least two roots must stay in force, so add first and retire second.

### A stolen root key

The thief alone can change nothing in the registry (see [what there is to operate](#what-there-is-to-operate) for the exception), and cannot change the roots with one key. But a thief who controls the connection of a **new** mirror could show it a made-up log from entry 1 on. New pins prevent that.

**1.** Follow [Replacing a root key](#replacing-a-root-key) at once. The key was stolen, not lost, so it can still give its signature for its own end.

**2. Close the stolen root's pin at the entry that retired it.** An example, where root 2 was stolen:

| Entry | What it does | Signed by |
|---|---|---|
| 1 | authorizes the receipt key | root 1 |
| 2 | adds root 3 | roots 1 and 2 |
| 3 | retires root 2 | roots 1 and 3 |

Entry 3 retires it, so `toN` is 3, and `hashAtToN` is the hash of entry 3, from the HASH column of `registry status`:

```sh
jq --arg stolen "$KEY2" --arg hash "cBt9QnCAHvVByplc2cCsGVV2HZSWWfsBHsIgGkcsLMA" \
  'map(if .key == $stolen then . + {toN: 3, hashAtToN: $hash} else . end)' roots.json > new-roots.json
```

```text
root 1: {"key": "did:key:z...", "fromN": 1}
root 2: {"key": "did:key:z...", "fromN": 1, "toN": 3, "hashAtToN": "cBt9QnCAHvVByplc2cCsGVV2HZSWWfsBHsIgGkcsLMA"}
```

Root 3 needs no pin, because entry 2 added it.

**`toN` must be the entry that retires the root, not the one before.** With `toN` 2 in this example, root 2 is already out when entry 3 retires it. A mirror with such a pin halts on the honest log: `invalid registry entry: the rootKey it retires is not in force`.

**3. Ship the new pins** to the registry and to every mirror, and tell everybody who runs one. A mirror that runs already goes on with the old pins. It is the ones that start from nothing that need the new ones.

### A lost root key

With one signature the log cannot change its roots. So the change is made in the pins of everybody who checks the log. Do it soon: with one root left, losing that one too is worse, and no `receiptRecovery` is possible in the meantime.

**1. Make the new root key** and read its `did:key`.

**2. Find the last entry of the log**, whoever signed it, with `registry status`. In this example it is entry 2. Do not sign or apply anything until step 4 is done.

```text
ENTRY  SEQ  CREATED AT                   KIND        HASH                                         WHAT IT DOES
1      1    2026-12-24T22:36:14.664177Z  receiptKey  o4OXKHTykTj6LxMPAiP31xfGqSPlpntvwT-dbiTM_lE  authorizes c6cd-18e4-faf0-050b-c1c3
2      3    2026-12-24T22:36:14.868874Z  pqSunset    8LUwiVZEGKLR-IAjTHPazuBDakBlPd-Ib-nr6aL8I9g  sunset 2029-06-30T00:00:00Z
```

**3. Write the new pins.** The lost root ends at entry 2, and the new root begins at entry 3, the very next one. A gap between them would leave honest entries with too few roots.

```sh
jq --arg lost "$KEY2" --arg new "$KEY3" --arg hash "8LUwiVZEGKLR-IAjTHPazuBDakBlPd-Ib-nr6aL8I9g" \
  'map(if .key == $lost then . + {toN: 2, hashAtToN: $hash} else . end) + [{key: $new, fromN: 3}]' roots.json > new-roots.json
```

```text
root 1: {"key": "did:key:z...", "fromN": 1}
root 2: {"key": "did:key:z...", "fromN": 1, "toN": 2, "hashAtToN": "8LUwiVZEGKLR-IAjTHPazuBDakBlPd-Ib-nr6aL8I9g"}
root 3: {"key": "did:key:z...", "fromN": 3}
```

**4. Ship them** to every mirror and to the registry, before the new root signs anything. A mirror with the old pins halts at the first entry that the new root signs, with `no root in force at entry 3`. It has taken nothing wrong by then: give it the new pins and restart it, and it goes on.

**5. Check** that `registry status` lists the two roots, now under `ROOT KEYS THAT MAY SIGN ENTRY 3`.

If both roots are lost, do the same for both: close both pins at the last entry, and pin two new roots from the next one on.

## Freeze: stop classical signatures now

**When:** there is a believable sign that somebody can forge classical signatures. For example, an owner shows that an operation on their DID is not theirs although its signature is valid, or somebody demonstrates a forgery.

**What it does:** every pod of the registry refuses classical signatures from the next write on, with a 503. Post-quantum signatures and registry entries go on, and reads are not touched. It leaves no trace in the log, and mirrors do not see it. If it was a false alarm you lift it, and all it cost is the writes that were refused meanwhile. So you do not need anybody's approval.

**1. Freeze.** It needs the registry's `DATABASE_URL` and nothing else. It works in a pod whose other settings are wrong, too.

```sh
did-directory registry freeze --reason "forged signature on did:dimo:example, see incident 42"
```

```text
Frozen. Every pod on this database refuses classical signatures from the next write on (ErrClassicalFrozen, 503).
Check that /health of the registry says "classicalFrozen": true. To lift it: registry unfreeze
The log of this database ends at seq 5
```

If it warns that `UPSTREAM_URL` is set, you are in a mirror, and nothing was stopped. Run it in a pod of the registry.

**2. Check** `/health` of the registry, and that the `seq` there is about the one the command printed. If they are far apart, `DATABASE_URL` was another database.

```text
{"classicalFrozen":true,"entryN":3,"network":"local","pqSunset":null,"seq":5,"status":"ok"}
```

**3. Wake up** the person who decides about the sunset, and whoever holds a root key. The rest can wait for them.

To see later whether and why a registry is frozen, use `registry status`. To lift a false alarm:

```sh
did-directory registry unfreeze
```

```text
Lifted the freeze that was set 2026-12-24T22:35:45Z: forged signature on did:dimo:example, see incident 42
The registry takes classical signatures again, unless a sunset has passed.
```

A freeze is a row in the database. It does not come along when a mirror is promoted, and a restore brings back what the backup had. Set it again after either.

### From the freeze to the sunset

If the danger is real, the freeze is followed by a sunset, which mirrors see and which cannot be undone. **The registry's owner decides this, not on-call.**

**1. Sign a sunset at the current time:**

```sh
did-directory registry sign --entries entries.json --kind pqSunset --value "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --kms-key "$ROOT1" > signed.json
```

It warns before it asks:

```text
WARNING: this is permanent. 2026-12-24T22:35:45Z has passed. Once the entry is applied, the registry refuses every
classical signature, and nothing can clear the sunset or postpone it: no entry, no restore, no promotion.
```

**2. Add it to the list and sync.** From the moment the Job has stored it, every pod refuses classical signatures, old pods too, because each write reads the sunset from the database.

**3. Check** that `/health` of the registry shows the time as `pqSunset`, and then the same on each mirror. They get it at their next poll.

**4. Lift the freeze** with `registry unfreeze`. The sunset now refuses what the freeze refused, with a 400 and `classical signatures ended at the sunset`. Lifting it matters: a new DID that is made with a classical key and commits to a post-quantum one is refused by the freeze and allowed after the sunset.

**5. Announce it**, with instructions for owners whose DID has a commitment to a post-quantum key: they go on by revealing that key. DIDs without one, and without a controller that has one, cannot change any more.

### Announcing a sunset

This is the ordinary way, without an emergency.

1. The registry's owner picks the time: at least 12 months ahead, and no later than 2029-12-31.
2. Publish it on the status page, in the developer documentation and in the notes for node operators.
3. Sign the `pqSunset` entry with that `--value`, add it to the list, and sync. Mirrors receive it in the log.
4. Until that time an entry can still move the sunset (`--value`) or clear it (`--clear`). It has to be **applied** before the old time, not only signed.
5. When the time comes, nothing is deployed. Check that the registry refuses a classical operation on a test DID, and that it takes one with a post-quantum signature.

## After a restore

A database that was restored from a backup has lost its last records, and maybe its last registry entries. If an entry is missing, the registry notices that its list holds more than its database, and takes no writes:

```text
{"error":"the registry's entries are not all in place"}
```

That protects a sunset: nobody can use a restore to get around it.

**1. Freeze again** if the registry was frozen, since the backup may not have the freeze.

**2. Look** at what is missing. The lines that matter:

```sh
did-directory registry status
```

```text
log ends at              seq 2
entries                  1 stored; entry 2 is listed and not stored: run registry apply
this process signs with  1734-05d5-d5d2-3476-3e1e, which is not in force
```

**3. Run the Job**, by syncing, or `registry apply` in a pod with the registry's settings. If only sunset entries are missing, or no key was retired in them, that is all.

**4. If it names another receipt key**, the backup is from before a rotation. The entry that authorized the new key needs a receipt by the old one:

```text
registry apply: entry 2 (receiptKey) was not stored: the receipt key is not in force at the next seq: entry 2 at seq 3
This process signs with the receipt key 1734-05d5-d5d2-3476-3e1e. The receipt of entry 2 must be by 1526-2c4e-97d2-9695-1ed0: run registry apply with that key.
```

Run `registry apply` once with the old `RECEIPT_KEY_KMS_CIPHERTEXT`, which you kept for this. It stores the entry and stops at the next one that needs the new key:

```text
entry 2 (receiptKey) stored at seq 4, createdAt 2026-12-24T22:36:39.302642Z
registry apply: entry 3 (receiptKey) was not stored: invalid registry entry: lastSeq is 5, but the key signed up to seq 4 and the entry's own seq is 5
It was signed for a log that had reached seq 5, and this one ends at seq 4. If the database was restored from a backup and
lost records, run registry apply --after-restore. If it was not, the lastSeq is wrong: sign the entry again.
```

**5. If it names `--after-restore`**, the entry retires a key at a seq that the shorter log has not reached. Run it with the current receipt key. It shows how far it would move the numbering, and asks:

```sh
did-directory registry apply --after-restore
```

```text
entry 3 (receiptKey) was signed for a log that had reached seq 5, and this one ends at seq 4.
The sequence moves from seq 4 to seq 5, which skips 1, and the entry goes to seq 6.
If this database was not restored from a backup, a lastSeq is wrong: answer no, and sign that entry again.
Move the sequence? Type yes to go on: yes
entry 3 (receiptKey) stored at seq 6, createdAt 2026-12-24T22:36:39.378926Z
entry 4 (pqSunset) stored at seq 7, createdAt 2026-12-24T22:36:39.381745Z
```

The jump should be about as many records as the backup lost. If it is far more, answer `no` and look for a mistyped `lastSeq`. In a Job, where nobody can answer, first run it without `--yes` and read what it prints, then run it with `--yes`. Take both flags out again afterwards.

**6. If an entry is refused because the sunset that it clears or postpones has passed**, nothing can change that. Take that entry out of the list, sign the ones after it again, and announce that the earlier sunset holds.

**7. Check** that `registry status` says `the same as in the list` and `takes writes`, and that `pqSunset` on `/health` is the time that was announced.

**8. Reset the mirrors that were ahead.** A mirror that holds records from after the backup refuses reads (its `/health` says `"stale": true`), and halts after a few seconds. Empty its database and restart it. The same goes for one that stays stale with `the upstream shows no record at seq N, the last one of this mirror's store` in its log: the numbering jumped over its last record. That one does not halt by itself.

**9. The lost records are gone.** Owners have to submit again what they changed after the backup. A mirror that was ahead still has those records. If it held everything, promoting it loses less than a restore does.

**If the old receipt key is gone**, step 4 cannot be done. Sign a `receiptRecovery` ([a lost receipt key](#a-lost-receipt-key)) in the place of the first entry that needs it: cut the list off before that entry, sign the recovery with a new key, and sign the entries after it that you still want again. Keys that those entries added need no second entry if the recovery's key replaces them. Mirrors that hold the old entries have to be reset.

### Promoting a mirror

A mirror's database holds the whole log, entries and receipts included, so it can become the registry's:

1. Check on `/health` of the mirror that it is not stale, not paused and not halted, and that its `seq` is the registry's last known one.
2. Stop the old registry for good. Two registries that write make two histories.
3. Deploy the registry with the mirror's `DATABASE_URL`, its own list, pins and receipt key, and without `UPSTREAM_URL`. The Job prints `The database holds every entry of the list (N): nothing to apply`.
4. Set the freeze again if there was one, and check `/health` as after a restore.

### After the clock was wrong

The registry compares the database's clock with that of the pod. If they differ by more than a second it refuses writes with a 503 and `the database clock and this process's differ`, and stores nothing. Fix the clock, and it goes on.

If **both** clocks were ahead, records with a future time got into the log. The registry then logs `The log runs ahead of the database's clock`. It keeps writing, each record a microsecond after the last, until real time has caught up. Meanwhile:

- Transfers and moves are refused with a 400 that says that `effectiveAt` is wrong. Nothing is wrong with the operation: it was signed at the real time, and the log is more than five minutes ahead of it. Wait, or tell the owner to try again later.
- Mirrors pause at the first record that is more than five minutes ahead of their own clock, and refuse reads. They go on by themselves when that time comes.

If the log runs ahead by hours, you can restore the database to the moment **before the first bad record**. Mirrors that paused have not taken that record, so they need no reset.

## Resetting a network

A network has to be reset when its log is from before this format, and it can be reset when its history does not matter. `const1` is reset once, together with the upgrade. A reset makes every DID of the network invalid. Users create new ones.

1. Make **new root keys and a new receipt key**. Never use the old ones: the entries of the old log would be valid in the new one.
2. In one coordinated deployment:
   - Empty the database of the registry, of every mirror, the org host's repositories, and the test data in dq that belongs to DIDs.
   - Set `REGISTRY_NETWORK` and the new pins on the registry and on every mirror.
   - Upgrade the directory, the mirrors, the org host, dauth and din together. Older versions of them cannot read the new log.
3. Go on with [First start](#first-start), from entry 1.

If you forget one: a mirror or registry whose database still has the old log does not start, and says `the stored registry entries do not fit this process's settings`, or, with a database of the old format, that it `holds records of the format before receipts`.

**Order of later upgrades.** Once a network has started, changes that add something to the format are deployed to the mirrors first, then to the registry, then to clients. An old mirror that meets a field that it does not know halts. That is on purpose.

**Transfers.** A transfer that leaves the seller any of the car's custody keys is now refused, with `a transfer must replace every rotation key`. A client that used to keep one has to be changed before the upgrade.

## Running mirrors

| Setting | Value |
|---|---|
| `UPSTREAM_URL` | Where the mirror copies the log from: the registry, or another mirror. |
| `MIRROR_POLL_INTERVAL` | How often it asks for new records. Default 1 s. |
| `MIRROR_MAX_LAG` | How long it may go without confirming that it has everything, before it refuses reads. Default 5 s. |

- **Keep `MIRROR_POLL_INTERVAL` under a third of `MIRROR_MAX_LAG`.** A poll that brings nothing for a third of the lag is dropped and tried again. With a longer interval, one lost connection is enough to make the mirror refuse reads for a moment.
- **Point a mirror at one upstream**, or at replicas that share one database. If it is a load balancer in front of mirrors that each have their own database, one of them is often a poll behind the other. Each time the mirror lands there it refuses reads until the upstream has caught up, and it halts if that lasts for `MIRROR_MAX_LAG`.
- **In a chain of mirrors**, the upstream one must not have a longer `MIRROR_MAX_LAG` than the ones that follow it. A DID that was made a moment ago can be a 503 at the end of the chain for one poll.
- **Set `TRUSTED_PROXIES`** to the addresses of the ingress. Limits count by client. Without it everybody behind the ingress is one client.

A mirror checks a DID that it does not hold yet by asking the registry for its whole log and replaying it. That costs work, so it is limited: a client may have 2 such checks running, and start 10 a second. More than that is a 429. This has a few effects that look like faults:

- Behind an ingress without `TRUSTED_PROXIES`, all clients share those 2 places.
- A mirror that follows another mirror is **one** client there, for all its readers together. So is dauth at the mirror that it asks. If somebody floods dauth with made-up DIDs, a DID that was created in the last second can get a 429 until the mirror's next poll.
- A DID whose log takes more than 5 seconds to check, or that needs more than 32 MiB together with its controllers' logs, is a 503 on a mirror that does not hold it yet. The mirror logs `Read refused for its size` for the second case. Once the mirror has copied the log, it answers.
- If the registry says that a DID does not exist, the mirror passes that on as a 404. It cannot check it, because nothing is signed about what does not exist. Signed checkpoints will change that.

### When a mirror refuses reads

Look at `/health`. It answers 200 as long as the process works, and says in its body how the mirror is doing. `/ready` answers 503 with the reason.

| `/health` or the log | What it means | What to do |
|---|---|---|
| `"stale": true`, and the log says `Mirror sync failed` | It cannot reach the upstream, or the upstream shows less than before. | Check the upstream and the network. If the registry was restored, see [After a restore](#after-a-restore), step 8. It goes on by itself. |
| `"pausedSince"` | The next record is more than five minutes ahead of this machine's clock. | Check this machine's clock, then the registry's ([After the clock was wrong](#after-the-clock-was-wrong)). It goes on by itself. |
| `"halted"`, reason `no root in force at entry N` | The mirror's pins are out of date. | Get the current pins from DIMO, over a channel that you trust. Set them and restart. |
| `"halted"`, reason `the rootKey it retires is not in force` | A pin's `toN` is one entry too early. | Correct the pin ([A stolen root key](#a-stolen-root-key)) and restart. |
| `"halted"`, reason `the upstream has another record at seq N` or `the upstream's head seq ... has been below` | The registry's log was restored or reset after the mirror copied it. | Ask DIMO whether that is so. If it is, empty the mirror's database and restart. |
| `"halted"`, any other reason | The upstream sent a record that the rules do not allow. | Do not reset it yet. Tell DIMO: it may be an attack, and the mirror's database and log are evidence. |

A halted mirror does not start again by itself, and a restart does not help as long as the cause is there.

## When the registry takes no writes

`POST` answers 503 with one of these, and the registry's log gives the details. Nothing was stored, and a client may try again later. For the first two, `/health` and `/ready` answer 503 with the same words. A freeze and a wrong clock do not take the pod out of service.

| Reason | What it means | What to do |
|---|---|---|
| `the registry's entries are not all in place` | The database lacks an entry of the list, or has not reached a pin's `toN`, or the list is empty. The log says which. | Run the Job. If that does not help, compare `registry status` with the pins. |
| `the receipt key is not in force at the next seq` | The pod has a receipt key that was not authorized yet, or was retired. | [Rotating the receipt key](#rotating-the-receipt-key): a step was skipped, or done too early. |
| `the registry takes no classical signature while it is frozen` | Somebody froze the registry. The pod is ready, and post-quantum writes go on. | `registry status` shows when and why. |
| `the database clock and this process's differ` | One of the two clocks is wrong. | [After the clock was wrong](#after-the-clock-was-wrong). |
| The pod does not start: `the stored registry entries do not fit this process's settings` | The pins or the network are wrong, or the database is. | Compare them with the last deployment. |

**Reading `/health` of a registry:** `pqSunset` is a time, `null` for "there is none", or `"unknown"`. If `entryN` or `classicalFrozen` is missing, it is **not known** right now, usually because all database connections are busy. It does not mean zero or false. A mirror reports `"unknown"` as its sunset while it is stale, catching up or halted.

## What is not guaranteed yet

These hold until signed checkpoints exist (chapter 5 of the program):

- A mirror cannot tell that its upstream holds back the newest records. It believes that it is up to date, and serves the older state.
- Two mirrors that are shown two different histories by a compromised registry do not notice.
- After a sunset, a mirror refuses forged classical history only while every receipt key that was valid before the sunset is secret, retired ones included. That is one more reason to guard the old ones, and to destroy them when no backup needs them any more.

## For integrators

The contracts for consumers of the registry (dauth, the org host, din, the SDK) are not written yet. They will be added here.
