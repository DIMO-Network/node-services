# Operating the post-quantum registry

This is for whoever runs the DID registry (`did-directory`) or a mirror of it, on call included. It says what each procedure is for, which commands to run in which order, what they print, and what to check afterwards.

If you write a client, a service or a verifier that uses the registry, go to [For integrators](#for-integrators).

If something is wrong right now, start with the table below.

| What you see or suspect | Go to |
|---|---|
| Somebody can forge classical signatures, or it looks like it | [Freeze](#freeze-stop-classical-signatures-now). It takes seconds and needs nobody's approval: `kubectl -n NAMESPACE exec deploy/did-directory -- directory registry freeze --reason "why"` |
| `registry apply` (the sync Job) failed | [When the Job fails](#when-the-job-fails) |
| The registry answers 503 to writes or on `/health`, or a pod of it does not become ready | [When the registry takes no writes](#when-the-registry-takes-no-writes) |
| The registry's database is lost or damaged, or was restored from a backup | [When the database is lost](#when-the-database-is-lost), **before** you restore anything or empty a mirror |
| The log has an entry that none of you made, or no pod's receipt key is in force and nobody rotated it | [A stolen root key that was used](#a-stolen-root-key-that-was-used) |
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

That leaves one risk you should know. Whoever has **one stolen root key and can also run `registry apply`** with the registry's settings can do two things alone:

- Set a sunset that has already passed. Nothing can undo that.
- Authorize a receipt key of their own and retire yours. Your pods then take no writes, and theirs would. Both roots together can undo that: [A stolen root key that was used](#a-stolen-root-key-that-was-used).

So treat the right to change the registry's chart, to start a Job with its credentials, or to write to its database, as you treat a root key.

## The commands

`did-directory registry <command>`. In the image the program is called `directory`, so in a pod it is:

```
kubectl -n NAMESPACE exec deploy/did-directory -- directory registry status
```

| Command | What it does | What it needs |
|---|---|---|
| `status` | Shows what the database holds and what is in force. Changes nothing. | `DATABASE_URL`, `REGISTRY_NETWORK`, `REGISTRY_ROOT_KEYS` |
| `freeze --reason "..."`, `unfreeze` | Sets and lifts the freeze. | `DATABASE_URL` and nothing else |
| `sign` | Signs the next entry and prints it. | `REGISTRY_NETWORK`, `REGISTRY_ROOT_KEYS`, the list as a file, a root key |
| `apply` | Stores the listed entries that the database does not hold. | everything a pod of the registry has |
| `key` | Prints the `did:key` of a root key or of the receipt key. | the key |
| `init` | Makes the keys and the first entry of a local or test registry. Refuses `prod`. | nothing |

The examples on this page say `did-directory registry ...`, as on your own computer. In the image it is always `directory registry ...`. `NAMESPACE`, `MIRROR` and other words in capitals stand for names of your cluster.

The commands read the same environment variables and settings file as the server, so in a pod they need no flags for that. They exit with 0 when they did what you asked, with 1 when they refused or failed, and with 2 when the command line is wrong.

Keys are thousands of characters long. Wherever a person has to compare them, the commands show a **fingerprint** such as `7a1c-2f08-35e6-5d09-0328`. It is the start of the SHA-256 of the `did:key`, so you can compute it yourself, without the dashes: `printf %s "$KEY" | shasum -a 256 | cut -c1-20`.

### A pod for one command

`kubectl exec` needs a pod that runs. Some procedures want a command to run while all of the registry's pods are stopped, or with another setting than theirs. And a server whose settings are wrong exits at once, so there may be no container to enter. The image has no shell, so you cannot change a setting inside it either.

For all of that you start a pod that runs one command and ends. **Fill in these two manifests today, keep them next to the chart, and try the first one with `registry status`.** The night when you need them is too late to look up the names of secrets. The values come from the pod template of the registry's deployment (`kubectl -n NAMESPACE get deploy did-directory -o yaml`).

`once.yaml`, for any command:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: did-directory-once
  namespace: NAMESPACE
  labels:
    app: did-directory-once        # not the labels of the deployment: its Service would send requests here
spec:
  restartPolicy: Never
  serviceAccountName: SERVICE_ACCOUNT   # the registry's own, which may call kms:Decrypt
  automountServiceAccountToken: false   # nothing here calls Kubernetes, and IRSA adds a token of its own
  containers:
    - name: once
      image: IMAGE                 # the registry's, with the same tag
      args: ["registry", "status"] # the command
      stdin: true                  # for a command that asks something
      tty: true
      env:
        - name: DATABASE_URL
          valueFrom: {secretKeyRef: {name: SECRET, key: KEY}}
        - name: REGISTRY_NETWORK
          valueFrom: {configMapKeyRef: {name: CONFIGMAP, key: KEY}}
        - name: REGISTRY_ROOT_KEYS
          valueFrom: {configMapKeyRef: {name: CONFIGMAP, key: KEY}}
        - name: REGISTRY_ENTRIES_FILE
          value: /registry/entries.json
        - name: RECEIPT_KEY_KMS_CIPHERTEXT
          valueFrom: {secretKeyRef: {name: SECRET, key: KEY}}
      volumeMounts:
        - {name: entries, mountPath: /registry, readOnly: true}
  volumes:
    - name: entries
      configMap:
        name: CONFIGMAP_OF_THE_LIST
        items: [{key: KEY, path: entries.json}]
```

```
kubectl create -f once.yaml
kubectl -n NAMESPACE get pod did-directory-once -w     # until it says Completed or Error, then Ctrl-C
kubectl -n NAMESPACE logs did-directory-once
kubectl -n NAMESPACE delete pod did-directory-once
```

- **If `create` says `AlreadyExists`**, a pod of an earlier run is still there, and its log is that run's. Delete it, and create it again. `kubectl apply` would change nothing and not tell you.
- **Another command** goes into `args`, one word for each item: `["registry", "apply", "--after-restore"]`.
- **Another setting**: put `value: '...'` in the place of `valueFrom`, for example the old value of `RECEIPT_KEY_KMS_CIPHERTEXT`. For new pins, `jq -c . new-roots.json` prints them in one line. They hold double quotes, so the quotes around them have to be single ones: `value: '[{"key":"did:key:z...","fromN":1}]'`.
- **Another database** needs a secret, never a `value`: everybody who may look at pods would read its password. A mirror's has one already. For a backup that was just restored, write `url=postgres://...` into a file, make the secret with `kubectl -n NAMESPACE create secret generic did-directory-restored --from-env-file=FILE`, and name that one, with the key `url`. Delete the file as soon as the secret is made, since it holds the database's password. Delete the secret when you no longer need the pod.
- **What else the deployment gives its pods**, this one needs too: a settings file under `/config`, for example, or `AWS_REGION`.
- **A command that asks something** waits for you. Read what it says with `kubectl logs`, then `kubectl -n NAMESPACE attach -it did-directory-once`, type `yes` and press Enter.
- **If a network policy guards the database**, it has to let this pod in too, by a label of its own.

`freeze.yaml`, for the freeze alone. It needs only the database, so it works when everything else is wrong:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: did-directory-freeze
  namespace: NAMESPACE
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  containers:
    - name: freeze
      image: IMAGE
      args: ["registry", "freeze", "--reason", "on call, see the incident channel"]
      env:
        - name: DATABASE_URL
          valueFrom: {secretKeyRef: {name: SECRET, key: KEY}}
```

**What has been tested.** Every command of the program on this page was run on a local registry, with key files in the place of KMS. The two manifests were filled in and run with `podman kube play` on one computer, and the question of `--after-restore` was answered through `attach`. **Nothing here has been run on a cluster**: not the `kubectl` lines, and not the service account, the secrets and the network policies of yours that the manifests name. The `aws` commands were only checked against the reference of the AWS CLI. Try all of these on a test network first.

### Emptying a database

A mirror whose log is not the registry's any more does not repair that by itself. The procedures then tell you to empty its database. **Never do this to the registry's database**, except when you [reset the network](#resetting-a-network). And never do it to a mirror while it is still open whether that mirror has records that the registry lost ([When the database is lost](#when-the-database-is-lost)).

**1. Stop the mirror**: turn off auto-sync, `kubectl -n NAMESPACE scale deploy/MIRROR --replicas=0`, and wait until its pods are gone. A running mirror copies its log back within seconds, or fails at every poll because its tables are gone.

**2. Keep a copy**, unless you know exactly why the mirror stopped. After an attack it is the only evidence:

```sh
pg_dump "$DATABASE_URL" > mirror-before-it-was-emptied.sql
```

**3. Empty it**, with the mirror's `DATABASE_URL`:

```sh
psql "$DATABASE_URL" -c 'DROP TABLE IF EXISTS operations, registry_entries, registry_freeze'
```

**4. Start it again.** It makes the tables, copies the whole log, and refuses reads until it has all of it. Check on its `/health` that `mirror.seq` is the registry's `seq` and that there is no `halted`.

A mirror without a database (`ALLOW_MEMORY_STORE`) holds nothing after a restart, so for it a restart is all of this.

### din's place in the log

When the owner of a car deletes it for good (a *hard delete*), din erases what it has stored of that car. It learns of it from the registry's log, and it keeps the seq up to which it has read in the database of its catalog. After a reset or a restore that seq belongs to a log that is gone. din would go on from there, and miss every hard delete in the new log up to that seq. It says nothing about it, and once the new log is longer than the old one was, nothing shows it any more. So both procedures have a step in which you make din read the log from its start.

Stop **every** process of din first, `din maintain` included: that is the one that reads the log, and it would write its old place back. Then, with the database of din's catalog:

```sh
psql "$DUCKLAKE_CATALOG_DSN" -c 'DELETE FROM din_erase_cursor'
```

```text
DELETE 1
```

- `DELETE 0` is all right too: din had no place yet. If it says that `din_erase_cursor` does not exist, this din erases nothing (`ERASE_DIRECTORY_URL` is not set), and there is nothing to do.
- **Leave `din_erasures` alone.** It holds the deletes that din has recorded. din skips those when it reads them again, and goes on with the ones that it has not finished.
- Start din again only when the directory in its `ERASE_DIRECTORY_URL` has the new log. From a mirror that still has the old one it would take its old place again.
- A din whose catalog is a file has the table in the DuckDB file next to it, `$DUCKLAKE_CATALOG_DSN.progress.db`.
- Every din that follows this registry needs this, those of other operators too. Tell them.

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
| `MAX_OPERATIONS_PER_DID` | How many operations one DID can have. Default 1000. If you raise it, raise it on every mirror first ([Running mirrors](#running-mirrors)). |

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

**3. Write down the public keys.** For the root keys, with access to each:

```sh
KEY1=$(did-directory registry key --kms-key "$ROOT1")
KEY2=$(did-directory registry key --kms-key "$ROOT2")
```

```text
root key, ML-DSA-87, fingerprint 440c-74fb-ed9f-4b99-2cab
root key, ML-DSA-87, fingerprint de82-84ae-2029-b952-ff23
```

For the receipt key the command has to run with the registry's role, because it asks KMS to unwrap the key. Run it in [a pod for one command](#a-pod-for-one-command), with `args: ["registry", "key"]` and the new value of `RECEIPT_KEY_KMS_CIPHERTEXT`. That is all the command needs. On a new network, where the secrets and ConfigMaps do not exist yet, take the other settings and the volume out, or the pod never starts. The key is in the pod's log:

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

**6. Deploy** with the pins, the wrapped receipt key and the list. Before the very first sync, the service account and the secrets that the Job uses must exist already ([why](#what-the-chart-must-render)). The Job stores entry 1:

```text
entry 1 (receiptKey) stored at seq 1, createdAt 2026-12-24T22:35:30.594650Z
```

Until then a pod answers 503, on `/health` and on `/ready`, with `the registry's entries are not all in place`. A pod of the registry is not ready before it has been able to write once, so it gets no requests until then.

**7. Check.** `GET /health` of the registry answers 200:

```text
{"classicalFrozen":false,"entryN":1,"network":"local","pqSunset":null,"seq":1,"status":"ok"}
```

## What the chart must render

There is no chart for `did-directory` in this repository. Whoever writes one needs this:

- **The list as a file.** `registryEntries` in the values, rendered with `toJson` into a ConfigMap and mounted; `REGISTRY_ENTRIES_FILE` is its path. The keys of the JSON may come in any order.
- **The Job.** `directory registry apply` as an ArgoCD `PreSync` hook, with the same `DATABASE_URL`, network, pins, list and receipt key as the pods, and the same service account, which may call `kms:Decrypt`. It writes to the database directly and needs no running pod. A hook runs before the sync changes anything else, so give it a ConfigMap of its own, as a `PreSync` hook in an earlier wave. Otherwise it reads the list of the last deployment.
- **What the Job needs, before the first sync.** On the first sync of a new network nothing of the chart exists yet when the hook runs. A Job whose service account or secrets come with the same sync never starts, and the sync waits for it. Create them beforehand, outside of this chart. Do not make them hooks: ArgoCD deletes a hook and makes it again at each sync, and the running pods use them.
- **A restart when the list, the pins or the receipt key change.** A pod reads them when it starts. A checksum of them in the pod's annotations does it.
- **Probes.** Readiness on `GET /ready`, every 1 to 2 seconds. Liveness on `GET /ping`. Do not use `/health` for either. On a mirror it keeps answering 200, with the reason in its body, while the mirror refuses every read. On the registry it answers 503 while writes are refused, and a registry that is taken out of service for that stops all its mirrors, and so all reads. When all mirrors behind a Service refuse reads, the Service is empty and dauth gets no answer. dauth takes that as "not known", never as "no sunset".
- **What `/ready` means on the registry.** A pod becomes ready when it is able to write for the first time. So a rollout with wrong settings stops, and the old pods stay in service. Give the deployment the strategy `RollingUpdate` with `maxUnavailable: 0`, or some of them go all the same. Once a pod has been ready, `/ready` answers 503 only while the database does not answer. A pod that can no longer write goes on serving reads, and the mirrors go on copying the log.
- **An alert on `/health`** of every pod of the registry, for any answer but 200. When writes are refused, no pod goes out of service, so besides the log nothing else shows it.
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
  signs now  root 9ce6-dd2f-88f7-64aa-f7a1  (ML-DSA-87, did:key:z5fhGiiJ...8EvzoJKC)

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

**Read what is marked WARNING.** It is there when the entry cannot be taken back: a sunset that has passed or is less than 24 hours away, a key that is retired, a change of the root keys, and a `receiptRecovery`, in particular one that is not dated now.

The part that starts with NOT CHECKED is normal. You are not expected to have access to the registry's database. If you do, set `DATABASE_URL`, and `sign` checks the entry against the real log.

**3. If the entry takes two roots** (`rootKey`, `receiptRecovery`), the output says so. Send `signed.json` and the list to the holder of the other root, who sees the same picture and the same warnings, and adds a signature:

```
did-directory registry sign --entries entries.json --cosign signed.json --kms-key "$ROOT2" > both.json
```

Go on with `both.json`.

**4. Add the entry to the end of the list**, commit, and sync. In the chart the output is one more item of `registryEntries`: a line of JSON is valid YAML. In a file:

```sh
jq --slurpfile e signed.json '. + $e' entries.json > new.json && mv new.json entries.json
```

Never remove an entry from the list, and never change one, unless a procedure on this page says so. If you do, the Job fails.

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

CHECKPOINT KEY  AUTHORIZED BY  VALIDITY
none

ROOT KEYS THAT MAY SIGN ENTRY 5
5249-5a57-43fc-1dc2-06df
1176-c98b-c544-2b91-aaf0
```

Seqs may skip numbers. That is not a sign of a lost record.

### When the Job fails

The Job stops at the first entry that it cannot store. The ones before it stay stored. Its last lines name the entry and mostly say what to do. Running it again is always safe: it skips what the database holds.

| The Job says | What happened | What to do |
|---|---|---|
| `entry N of the list is not the one the database holds` | An entry in the list was changed. Or somebody else applied one of their own under that number. | Look at the entry with `registry status`. If one of you made it, put the original back: `/registry/entries` has it. If nobody did: [A stolen root key that was used](#a-stolen-root-key-that-was-used). |
| `the database holds entry N, and the list ends at M` | An entry was removed from the list, or an old version of the chart was synced. Or somebody else applied it. | The same: put it back if it is yours. |
| `the receipt key is not in force` | The Job has a receipt key that cannot sign this entry's receipt. Usually the entry that adds a key and the switch to that key were deployed together. | Run the Job with the key that it names. See [Rotating the receipt key](#rotating-the-receipt-key). If it names a key that none of you made: [A stolen root key that was used](#a-stolen-root-key-that-was-used). |
| `lastSeq is X, but the key signed up to seq Y` | A pod stored a record with the old key after you read its last seq. | Check that no pod signs with it any more, and sign the entry again. Replace it in the list: it was never stored. |
| `run registry apply --after-restore` | The entry was signed for a longer log than this one. | [When the database is lost](#when-the-database-is-lost), step 9, if it was restored. If not, the `lastSeq` was mistyped: sign the entry again. |
| `it was signed for a log that ends at X` | A record came after a `receiptRecovery` was signed, and made it void. | [A lost receipt key](#a-lost-receipt-key), again, with a new key. |
| `a sunset that has passed cannot be loosened` | The entry clears or postpones a sunset that passed before the entry was applied. | Take the entry out of the list and sign those after it again. The sunset stays. |
| `do not fit this process's settings` | The pins or the network are not those that this log was started with, or `DATABASE_URL` leads to another registry. | Compare them with the last deployment. |

## Rotating the receipt key

You do this as a routine, and as soon as somebody may have seen the key. The new key has to be authorized before a pod uses it, and the old one retired after the last pod has stopped using it. So it takes **three deployments, in this order**. A step done too early stops writes with a 503. It never damages the log, and it does not stop reads, unless you restart pods while it lasts ([why](#when-the-registry-takes-no-writes)).

**1. Make the new key** as in [First start](#first-start), step 2, and get its `did:key` with `registry key` (step 3). Sign the entry that authorizes it:

```sh
did-directory registry sign --entries entries.json --kind receiptKey --key "$NEWKEY" --kms-key "$ROOT1" > signed.json
```

Add it to the list and sync. **Do not change `RECEIPT_KEY_KMS_CIPHERTEXT` yet.** If you do, the Job stops:

```text
registry apply: entry 2 (receiptKey) was not stored: the receipt key is not in
    | force at the next seq: entry 2 at seq 4
This process signs with the receipt key 2ba8-bfc0-caf6-0a75-6a2d. The receipt
of entry 2 must be by 7a1c-2f08-35e6-5d09-0328: run registry apply with that
key.
```

**2. Switch the pods.** Change `RECEIPT_KEY_KMS_CIPHERTEXT` to the new key and sync. During the rollout both keys are in force, so old and new pods write side by side. A pod with a key that no entry has authorized never becomes ready, and the old pods stay. Wait until the rollout is complete and no old pod is left.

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

**4. Check** with `registry status` that the old key is `valid up to seq 5`. Every record that it signed up to there stays valid. A pod that still runs with it answers each write, and `/health`, with a 503 and `the receipt key is not in force at the next seq`. It stays ready, for reads, so it goes on getting writes that it has to refuse. Ask `/health` of every pod, and delete one that says so. The pod in its place starts with the new key and can write.

**5. Keep the old wrapped key**, and the KMS key that wraps it, for as long as you have backups of the database from before the retirement. After a restore from one of those you need it again. It is still a secret: whoever has it can vouch for false records up to its last seq, to a mirror that they can also cut off from the registry.

A key can never come back. Always make a new one.

### A stolen receipt key

The key cannot change a DID. What a thief can do is stand between one mirror and the registry, and show that mirror records that the registry never stored. So act quickly, but in this order.

1. **Close the way it leaked**, or the new key leaks the same way. If somebody could call `kms:Decrypt` with the wrapping key (CloudTrail shows who did), or could act as the registry's role, take that right away first. If you are not sure who has it, make a new wrapping key that nobody but the registry's role may use, and wrap the new receipt key with that one. If somebody got into a pod or into the namespace, close that first.
2. **Rotate the key**, all three deployments as above, right away. The pods switch in the second, and the third ends the stolen key. If the third gets ahead of the second, the pods that still have the old key refuse writes and go on serving reads. Do not restart them by hand. Finish the second: the new pods can write at once.
3. For the third, take the last seq from the registry's own database (`registry status`), never from a mirror.
4. **Watch the mirrors.** One that took a false record notices when the honest log contradicts it: it refuses reads, and halts. [Empty its database](#emptying-a-database), but keep the copy that step 2 there makes. The false record is in it, with a receipt that only the thief can have signed.

Until signed checkpoints exist, a mirror whose connection the thief controls can be kept from seeing the retirement. If you suspect that, compare `seq` and `entryN` on `/health` of the registry with `mirror.seq` on `/health` of the mirror over a connection that you trust.

### A lost receipt key

The key is lost when no running or stored copy can be used any more: the wrapped value is gone, or the KMS key that unwraps it was deleted. No key can then sign the receipt of a new entry, so an ordinary entry cannot help. A `receiptRecovery` does. It takes both roots.

**1. Stop every pod of the registry**, and keep them stopped until step 5. This matters: a single record stored after the entry was signed makes it void. Do not do it with a sync: the Job runs first, and without a receipt key it fails, even if it has nothing to store. Turn off auto-sync of the ArgoCD application, or it starts the pods again. Then:

```
kubectl -n NAMESPACE scale deploy/did-directory --replicas=0
kubectl -n NAMESPACE get pods -w        # until none of them is left
```

The mirrors refuse reads soon after, when they have not reached the registry for `MIRROR_MAX_LAG`. So nobody can read or write until step 5. Have the holders of both roots ready before you begin.

**2. Make a new receipt key** and get its `did:key`, as in [First start](#first-start), steps 2 and 3.

**3. Read where the log ends**, in [a pod for one command](#a-pod-for-one-command):

```sh
did-directory registry status
```

```text
log ends at              seq 4
```

It may also complain that it cannot unwrap the receipt key, and exit with 1. That is what you expect here.

**4. Sign**, first one root, then the other. The entry holds the time of signing and the end of the log. The command fills in the time by itself, and it takes the end from `--head-seq`, or from the database if `DATABASE_URL` is set. Check that your clock is right.

```sh
did-directory registry sign --entries entries.json --kind receiptRecovery --key "$NEWKEY" --head-seq 4 --kms-key "$ROOT1" > signed.json
did-directory registry sign --entries entries.json --cosign signed.json --kms-key "$ROOT2" > both.json
```

**The second signer is the only check on the date.** Nothing else notices one that is too early, and it would let whoever gets hold of the new receipt key pass off forged records as older than they are, from before a sunset for example. If the date is more than five minutes old, or still to come, the command says so:

```text
WARNING: it is dated 2026-12-24T23:21:49Z, which is 1h0m0s before now (2026-12-25T00:21:49Z). A date that is too early is
dangerous: whoever gets hold of the new receipt key could show a mirror this entry, and forged records after it, as
being that old, from before a sunset for example. Sign only if the holder of the other root tells you that they
signed it then, and no sunset has passed since. Otherwise answer no, and have the entry made again.
```

**5. Deploy in one step:** the entry at the end of the list, the new `RECEIPT_KEY_KMS_CIPHERTEXT`, and the old number of replicas. Sync by hand. The Job stores the entry, and then the pods start. Turn auto-sync on again.

```text
entry 2 (receiptRecovery) stored at seq 7, createdAt 2026-12-24T22:36:06.921286Z
```

**6. Check** `/health`, and `registry status`: every earlier receipt key is `valid up to seq 4`, and the new one is in force.

If a pod was still running and stored something, the Job says so:

```text
registry apply: entry 2 (receiptRecovery) was not stored: invalid registry
    | entry: it was signed for a log that ends at 3, this one ends at 4 and its
    | own seq is 5
A record was stored after this recovery was signed, and made it void. Stop
every pod of the registry, sign a receiptRecovery again with a new key, and
destroy the key of this one.
```

Then start again at step 1, **with another new key**. The void entry with both signatures still exists, and whoever holds its key could use the two together against a mirror. So destroy that key: remove its wrapped value everywhere.

## Root keys

The registry and every mirror hold the pins, and each pin is a root key with a window of entry numbers: it may sign entries `fromN` to `toN`. Without `toN` the window is open. A window that is closed also names the hash of entry `toN`, as `hashAtToN`. That fixes the history up to there: a log with another entry in that place is refused.

A root can also come and go by entries in the log. Then nobody has to change a pin. Which way applies depends on whether you still have both roots.

- **Both roots can still sign** (a planned change, or a stolen key that you still have): use entries.
- **Only one can**, or none: change the pins.

A registry takes no writes, and a mirror serves nothing, until its log has reached every `toN` in its pins.

### Closing a pin

Two procedures below close the window of a root. For both you need two files: `roots.json`, the pins as the registry has them now (`REGISTRY_ROOT_KEYS`), and `entries.json`, the list. A root that came by an entry of the log has no pin whose window you could close: it needs one of its own, from the entry after the one that added it. This does the right thing for both, and fails when there is nothing to close. Save it next to the pins:

```sh
cat > close-pin.jq <<'EOF'
# Closes the window of the root $key at entry $n, whose hash is $hash. $list is the list of entries.
def added: [$list[0][].entry | select(.kind == "rootKey" and .key == $key and .lastSeq == null).n][0];
if any(.key == $key and .toN != null) then error("the pin of this key is closed already")
elif any(.key == $key) then map(if .key == $key then . + {toN: $n, hashAtToN: $hash} else . end)
elif added then . + [{key: $key, fromN: ([added + 1, $n] | min), toN: $n, hashAtToN: $hash}]
else error("neither a pin nor an entry has this key") end
EOF
```

You need the `did:key` of the root. If its KMS key does not answer any more, take it from the pins and the list. This prints all of them with their fingerprints, which `registry status` shows too:

```sh
{ jq -r '.[].key' roots.json; jq -r '.[].entry | select(.kind == "rootKey" and .lastSeq == null).key' entries.json; } |
  while read -r key; do echo "$(printf %s "$key" | shasum -a 256 | cut -c1-20) $key"; done
```

```text
c5318a8eb02626914dbe did:key:z5fh...
7f0360a16b0c4cc2c9f1 did:key:z5fh...
a5c8834150f73842a029 did:key:z5fh...
```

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

**First see whether the thief has used it.** `registry status` lists every entry. If there is one that none of you made, the thief can run `registry apply` too: go to [A stolen root key that was used](#a-stolen-root-key-that-was-used), which leads back here.

If there is none, the thief can change nothing in the registry with the key alone, and cannot change the roots. But a thief who controls the connection of a **new** mirror could show it a made-up log from entry 1 on. New pins prevent that.

**1.** Follow [Replacing a root key](#replacing-a-root-key) at once. The key was stolen, not lost, so it can still give its signature for its own end.

**2. Close the stolen root's pin at the entry that retired it.** An example, where root 2 was stolen:

| Entry | What it does | Signed by |
|---|---|---|
| 1 | authorizes the receipt key | root 1 |
| 2 | adds root 3 | roots 1 and 2 |
| 3 | retires root 2 | roots 1 and 3 |

Entry 3 retires it, so `n` is 3, and `hash` is the hash of entry 3, from the HASH column of `registry status`. `entries.json` is the whole list, these entries included:

```sh
jq --slurpfile list entries.json --arg key "$KEY2" --argjson n 3 --arg hash "cBt9QnCAHvVByplc2cCsGVV2HZSWWfsBHsIgGkcsLMA" \
  -f close-pin.jq roots.json > new-roots.json
```

**3. Check the result, twice.** First that the window of this root is closed:

```sh
jq -e --arg key "$KEY2" 'any(.key == $key and .toN != null)' new-roots.json
jq -r '.[] | "...\(.key[-12:])  entries \(.fromN) to \(.toN // "any")  \(.hashAtToN // "")"' new-roots.json
```

```text
true
...M7nvSf7GDDdE  entries 1 to any
...FM1PjmLuYQK1  entries 1 to 3  cBt9QnCAHvVByplc2cCsGVV2HZSWWfsBHsIgGkcsLMA
```

Root 3 needs no pin, because entry 2 added it. If root 3 is stolen one day, it is replaced in the same way, say by entry 4, which adds root 4, and entry 5, which retires root 3. The same command with `n` 5 then gives root 3 a pin of its own:

```text
...M7nvSf7GDDdE  entries 1 to any
...FM1PjmLuYQK1  entries 1 to any
...KDDg91hAdUCW  entries 3 to 5  MWR_vguiwpIyLxYh4RB2Ride0iABbgU_RK8MPLB--wI
```

Then that it is closed at the right entry, which the first check does not tell you. Run `registry status` with the new pins in [a pod for one command](#a-pod-for-one-command). It must say this, and list the two roots that you want:

```text
this process             takes writes
```

With `do not fit this process's settings`, `n` or `hash` is wrong: `n` is the entry that retires the root, not the one before. With `pinned up to an entry after 3`, `n` is past the end of the log. **Do not ship such pins.** With the first kind a mirror does not start again, and with the second it refuses every read.

**4. Ship the new pins** to the registry and to every mirror, and tell everybody who runs one. A mirror that runs already goes on with the old pins. It is the ones that start from nothing that need the new ones.

### A stolen root key that was used

**What you see.** The registry's pods answer every write, and `/health`, with a 503 and `the receipt key is not in force at the next seq`, and nobody rotated the key. Reads still work. The Job says `the database holds entry N, and the list ends at M`. And `registry status` lists entries that none of you made:

```text
ENTRY  SEQ  CREATED AT                   KIND        HASH                                         WHAT IT DOES
1      1    2026-12-24T23:00:09.007200Z  receiptKey  uQF_BDbkNmoO-syStjytoWWCyGnO6LAQjk4Ds4WC1Bc  authorizes eb84-8068-c30d-73a1-5ca1
2      3    2026-12-24T23:00:10.905266Z  receiptKey  UmgEAf7KtwCo53JRzYE3V3nY7z3CuZlxXGcu2PpM2xE  authorizes 9c8c-479c-edcb-2e7b-3b5d
3      4    2026-12-24T23:00:10.988065Z  receiptKey  LKKWooRPFKXplIjSBmTkVMHiWyqk6yYHAOdrrJeJYVk  retires eb84-8068-c30d-73a1-5ca1 at seq 3
```

**What it means.** Somebody has one of the root keys and can run `registry apply` with the registry's database. They authorized a receipt key of their own and retired yours. [Rotating the receipt key](#rotating-the-receipt-key) cannot help: every ordinary entry needs a receipt by the key in force, and that is the thief's. A `receiptRecovery` does not need one. It takes both roots, and the thief has one.

If one of the entries is a sunset that has passed, that part is permanent. Tell the registry's owner, the person at DIMO who decides about the sunset, and go on.

**1. Close the way in.** Take away the rights to the chart, to the Job and to the namespace from everybody who does not need them tonight. Delete every pod and Job that nobody recognises: one that is left picks up the new password when it restarts. Then change the password of the database, and end the connections that are open, which a new password does not do. Put the new one into the registry's secret and restart its pods: they start, and still take no writes. **From this restart until the end of step 3 nobody can read either.** A pod that starts while writes are refused does not become ready, and the mirrors refuse reads soon after. Shutting the thief out is worth that, so do not wait. But call the holders of both roots before you do it. As long as the thief can write to the database, one more record of theirs makes each recovery void. The thief's first entry has a receipt by your key, so they had the use of it: do step 1 of [A stolen receipt key](#a-stolen-receipt-key), too, before you make a new one.

**2. Get the whole list, the thief's entries included**, while a pod still runs. They are part of the log now, and the list has to hold them. After the restart no Service leads to the pods, because they are not ready, so ask one directly (`kubectl -n NAMESPACE port-forward deploy/did-directory 8080:8080`, then `REGISTRY=http://localhost:8080`), or a mirror. This also checks that your own entries are still the first ones in it:

```sh
curl -s "$REGISTRY/registry/entries" | jq '[.[] | {entry, sigs}]' > full.json
jq -e --slurpfile ours entries.json '.[:($ours[0] | length)] == $ours[0]' full.json && mv full.json entries.json
```

If it prints `false`, one of your entries never got into the log, because the thief's took its number. Keep your list under another name, go on with `full.json` as `entries.json`, and sign what is missing again when you are through with all of this.

**3. Recover the receipt key**: [A lost receipt key](#a-lost-receipt-key), all six steps, with this list. Its step 5 puts the thief's entries and the recovery into the chart. The stolen root signs, too. Its holder still has it, and its signature counts until the root is retired.

**4. Only then replace the stolen root and close its pin**: [A stolen root key](#a-stolen-root-key), steps 1 to 4. The other way round is impossible. A change of the roots is an ordinary entry, so before the recovery its receipt would have to be by the thief's key. And the pin has to stay open up to the entry that retires the root, which comes after the recovery.

**5. Go through the thief's entries one by one.** The recovery ends their receipt keys and nothing else. A sunset that they cleared or postponed has to be set again. A checkpoint key of theirs has to be retired (`--kind checkpointKey --key ... --last-seq ...`, with the end of the log).

**6. Look at what was stored in between.** `registry status` shows the last seq that the thief's key signed. The thief cannot forge an operation of a DID. But for the records from their first entry to that seq, they chose which operations got in, and the order and time of them. Compare them with what owners say they sent.

**If the stolen root cannot sign any more**, because the thief had its KMS key deleted for example, a recovery with it is impossible. Then the pins come first:

1. Do steps 1 and 2 above, and then stop the registry's pods.
2. Make new pins as for [a lost root key](#a-lost-root-key), steps 1 to 4: the stolen root ends at the last entry of the log, the thief's included, and a new root begins at the next. In the last check, `registry status` cannot say `takes writes` yet. It has to list the two roots, not the stolen one, and say `takes no writes: the receipt key is not in force at the next seq`. With the right pins it can also say `no receipt key is set`, when the pod cannot unwrap the old receipt key, or `another entry 2 is stored than the one listed`, when the pod still reads the chart's old list. Anything about a pin or a root means that the new pins are wrong. Ship them to every mirror. In the registry's chart, change them without a sync.
3. Sign the recovery with the root that you have left and the new one, with the new pins in `REGISTRY_ROOT_KEYS_FILE`, and deploy it together with the new pins. The stolen root is out already. Go on with steps 5 and 6.

### A lost root key

With one signature the log cannot change its roots. So the change is made in the pins of everybody who checks the log. Do it soon: with one root left, losing that one too is worse, and no `receiptRecovery` is possible in the meantime.

**1. Make the new root key** and read its `did:key`. Find the `did:key` of the lost one as in [Closing a pin](#closing-a-pin).

**2. Find the last entry of the log**, whoever signed it, with `registry status`. In this example it is entry 2. The list must end there, too: if it has an entry more, sync first. Do not sign or apply anything until step 5 is done.

```text
ENTRY  SEQ  CREATED AT                   KIND        HASH                                         WHAT IT DOES
1      1    2026-12-24T22:36:14.664177Z  receiptKey  o4OXKHTykTj6LxMPAiP31xfGqSPlpntvwT-dbiTM_lE  authorizes c6cd-18e4-faf0-050b-c1c3
2      3    2026-12-24T22:36:14.868874Z  pqSunset    8LUwiVZEGKLR-IAjTHPazuBDakBlPd-Ib-nr6aL8I9g  sunset 2029-06-30T00:00:00Z
```

**3. Write the new pins.** The lost root ends at entry 2, and the new root begins at entry 3, the very next one. A gap between them would leave honest entries with too few roots.

```sh
jq --slurpfile list entries.json --arg key "$KEY2" --argjson n 2 --arg hash "8LUwiVZEGKLR-IAjTHPazuBDakBlPd-Ib-nr6aL8I9g" \
  -f close-pin.jq roots.json > closed.json &&
jq --arg new "$KEY3" --argjson n 2 '. + [{key: $new, fromN: ($n + 1)}]' closed.json > new-roots.json
```

**4. Check the result, twice**:

```sh
jq -r '.[] | "...\(.key[-12:])  entries \(.fromN) to \(.toN // "any")  \(.hashAtToN // "")"' new-roots.json
```

```text
...M7nvSf7GDDdE  entries 1 to any
...FM1PjmLuYQK1  entries 1 to 2  8LUwiVZEGKLR-IAjTHPazuBDakBlPd-Ib-nr6aL8I9g
...VUwH4Lf2YgGe  entries 3 to any
```

If an entry had added the lost root, it was not in your old pins, and has a line of its own here. Then run `registry status` with the new pins, as for [a stolen root key](#a-stolen-root-key), step 3. Ship nothing unless it says `takes writes` and lists two roots, and not the lost one:

```text
this process             takes writes

ROOT KEYS THAT MAY SIGN ENTRY 3
c531-8a8e-b026-2691-4dbe
a5c8-8341-50f7-3842-a029
```

If it lists three, the lost root is still in force. If it lists the lost one, you closed another.

**5. Ship them** to every mirror and to the registry, before the new root signs anything. A mirror with the old pins halts at the first entry that the new root signs, with `no root in force at entry 3`. It has taken nothing wrong by then: give it the new pins and restart it, and it goes on.

**If both roots are lost**, close both at the last entry, one after the other, and pin two new ones from the next:

```sh
H="8LUwiVZEGKLR-IAjTHPazuBDakBlPd-Ib-nr6aL8I9g"
jq --slurpfile list entries.json --arg key "$KEY1" --argjson n 2 --arg hash "$H" -f close-pin.jq roots.json > closed1.json &&
jq --slurpfile list entries.json --arg key "$KEY2" --argjson n 2 --arg hash "$H" -f close-pin.jq closed1.json > closed2.json &&
jq --arg a "$KEY3" --arg b "$KEY4" --argjson n 2 '. + [{key: $a, fromN: ($n + 1)}, {key: $b, fromN: ($n + 1)}]' closed2.json > new-roots.json
```

## Freeze: stop classical signatures now

**When:** there is a believable sign that somebody can forge classical signatures. For example, an owner shows that an operation on their DID is not theirs although its signature is valid, or somebody demonstrates a forgery.

**What it does:** every pod of the registry refuses classical signatures from the next write on, with a 503. Post-quantum signatures and registry entries go on, and reads are not touched. It leaves no trace in the log, and mirrors do not see it. If it was a false alarm you lift it, and all it cost is the writes that were refused meanwhile. So you do not need anybody's approval.

**1. Freeze.** On the cluster, with your own reason:

```
kubectl -n NAMESPACE exec deploy/did-directory -- directory registry freeze --reason "forged signature on did:dimo:example, see incident 42"
```

If that fails because no pod of the registry runs, start the pod that only freezes, and read what it says:

```
kubectl create -f freeze.yaml     # AlreadyExists: that pod is an old one, and so is its "Frozen". Do the last line, then this again
kubectl -n NAMESPACE get pod did-directory-freeze -w   # until it says Completed or Error, then Ctrl-C
kubectl -n NAMESPACE logs did-directory-freeze
kubectl -n NAMESPACE delete pod did-directory-freeze
```

Its manifest is under [A pod for one command](#a-pod-for-one-command). Without that at hand, anything that can run the program and reach the database will do. The command needs the registry's `DATABASE_URL` and no other setting:

```sh
did-directory registry freeze --reason "forged signature on did:dimo:example, see incident 42"
```

```text
Frozen. Every pod on this database refuses classical signatures from the next write on (ErrClassicalFrozen, 503).
Check that /health of the registry says "classicalFrozen": true. To lift it: registry unfreeze
The log of this database ends at seq 5
```

If it warns that `UPSTREAM_URL` is set, you are in a mirror, and nothing was stopped. Run it in a pod of the registry.

If the command fails, it says that the registry may not be frozen. Run it again: that never does harm. Once it says `Frozen`, it is.

**2. Check** `/health` of the registry, and that the `seq` there is about the one the command printed. If they are far apart, `DATABASE_URL` was another database.

```text
{"classicalFrozen":true,"entryN":3,"network":"local","pqSunset":null,"seq":5,"status":"ok"}
```

**3. Wake up** the registry's owner, who decides about the sunset, and whoever holds a root key. The rest can wait for them.

To see later whether and why a registry is frozen, use `registry status`. To lift a false alarm:

```sh
did-directory registry unfreeze
```

```text
Lifted the freeze that was set 2026-12-24T22:35:45Z: forged signature on did:dimo:example, see incident 42
The registry takes classical signatures again, unless a sunset has passed.
```

A freeze is a row in the registry's database. It does not come along when a mirror is promoted, and a restore brings back what the backup had. Set it again after either.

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

**3. Check** that `/health` of the registry shows the time as `pqSunset`, and then the same on each mirror. They get it at their next poll. That it is shown does not mean that it has passed: see the next step.

**4. Lift the freeze, but only once the sunset has passed by the database's clock.** The time that you signed came from your computer. If its clock is ahead, the sunset is still to come, and between the freeze and the sunset the registry would take forged signatures again. `registry status` shows both times:

```sh
did-directory registry status
```

```text
database clock           2026-12-24T22:36:12Z
pqSunset                 2026-12-24T22:35:45Z
```

If `pqSunset` is there and is the earlier one, run `registry unfreeze`. If it is the later one, wait. The sunset now refuses what the freeze refused, with a 400 and `classical signatures ended at the sunset`. Lifting it matters: a new DID that is made with a classical key and commits to a post-quantum one is refused by the freeze and allowed after the sunset.

**5. Announce it**, with instructions for owners whose DID has a commitment to a post-quantum key: they go on by revealing that key. DIDs without one, and without a controller that has one, cannot change any more.

### Announcing a sunset

This is the ordinary way, without an emergency.

1. The registry's owner picks the time: at least 12 months ahead, and no later than 2029-12-31.
2. Publish it on the status page, in the developer documentation and in the notes for node operators.
3. Sign the `pqSunset` entry with that `--value`, add it to the list, and sync. Mirrors receive it in the log.
4. Until that time an entry can still move the sunset (`--value`) or clear it (`--clear`). It has to be **applied** before the old time, not only signed.
5. When the time comes, nothing is deployed. Check that the registry refuses a classical operation on a test DID, and that it takes one with a post-quantum signature.

## When the database is lost

This is for a registry whose database is gone or damaged, or was restored from a backup. If somebody restored one already, read this before the registry takes another write.

There are two ways to go on. A **backup** lacks everything that was stored after it was made. A **mirror's database** lacks what the registry stored after the mirror's last poll: a second or two if it was in step, more if it was behind. It holds the whole log, entries and receipts included, so it can become the registry's: the mirror is *promoted*. **Decide between the two first.** Once the mirrors are emptied the second way is gone, and every record that a restored registry takes is one more that a promotion would lose.

**1. Stop the registry**, as in [A lost receipt key](#a-lost-receipt-key), step 1. Do not touch the mirrors: do not restart, empty or upgrade any. They refuse reads soon, and some may halt. That does nothing to what is in their databases.

**2. See how far each database reaches.** For the backup, restore it into a new database, so that nothing overwrites the damaged one. Then run `registry status` on it in [a pod for one command](#a-pod-for-one-command), which needs a secret with its URL. Do the same with the old database if it can be read at all: it shows how far the registry got. For each mirror that you run, ask in its own pod:

```
kubectl -n NAMESPACE exec deploy/MIRROR -- directory registry status
```

The line that counts is this one. Here the backup ends at 3 and the mirror at 6:

```text
log ends at              seq 3
```

```text
log ends at     seq 6
```

**3. Decide.** Take the mirror whose log ends at the highest seq, if that is higher than the backup's and all of this is true:

- You run the mirror yourself, and nobody has stolen the receipt key. Otherwise it may hold records that the registry never stored.
- Its `/health` shows no `halted`, or one with a reason that comes from the registry's own loss: `the upstream has another record at seq N`, or `the upstream's head seq ... has been below`. With any other reason it met a record that breaks the rules: leave it alone, and find out why. That it says `"stale": true` does not matter. Every mirror does when the registry is gone.
- `registry status` on the mirror's database **with the registry's settings** fits. Run it in a pod for one command, with the mirror's `DATABASE_URL` and everything else as the registry has it:

```text
log ends at              seq 6
pqSunset                 2029-06-30T00:00:00Z
freeze                   none
entries                  2 stored, the same as in the list
this process signs with  a997-d0cc-503f-45ef-feb4, which entry 1 authorized
this process             takes writes
```

`entry N is listed and not stored` is all right as well: the mirror did not get the last entry, and step 7 stores it. `do not fit this process's settings`, or `the database holds entry N, and the list ends at M`, is not.

If no mirror passes, take the backup. That is also the case when the mirrors have no database (`ALLOW_MEMORY_STORE`).

If the restored registry has taken writes already, its database has records that no mirror's has, and the other way round. You can keep only one of the two. Compare how many each has after the seq where the backup ended.

**4. Find out what is lost, and only then set it up.** Every record after the end of the log that you keep is lost, although the registry had accepted it. Here that log ends at seq 3. (If a restored registry has taken writes since, count from where the backup ended.) Ask the old database, if it can be read, and any other one that you give up:

```sh
psql "$OLD_DATABASE_URL" -Atc 'SELECT DISTINCT did FROM operations WHERE seq > 3'
```

If the old one cannot be read, or only a part of it, no list is complete: a damaged database leaves records out without saying so, and a mirror names only what it had copied. Then look up when the last record that you keep was stored. The writes from then until the loss are the ones in doubt:

```sh
psql "$DATABASE_URL" -Atc 'SELECT max(created_at) FROM operations WHERE seq <= 3'
```

Keep the answers for step 14. Now put the `DATABASE_URL` of the database that you chose into the registry's secret.

- *A backup:* nothing else changes.
- *A mirror's:* first stop that mirror for good, because a database has one owner. The registry keeps its own list, pins and receipt key, and has no `UPSTREAM_URL`. The mirror needs a new, empty database before you start it again.

Nothing may ever write to the old database again. Two registries that write make two histories.

**5. Set the freeze right.** A mirror's database has no freeze, and a backup has the one of its day. If the registry was frozen, [freeze](#freeze-stop-classical-signatures-now) the new database now, before the registry runs. If the backup brought back a freeze that was lifted since, lift it again in step 11.

**6. Look at what is missing**, with `registry status` in a pod for one command:

```sh
did-directory registry status
```

```text
log ends at              seq 2
entries                  1 stored; entry 2 is listed and not stored: run registry apply
this process signs with  1734-05d5-d5d2-3476-3e1e, which is not in force
```

If entries are missing, the registry takes no writes until they are stored again:

```text
{"error":"the registry's entries are not all in place"}
```

That protects a sunset: nobody can use a restore to get around it.

**7. Sync**, by hand, with the old number of replicas. The Job runs first and stores what is missing, and then the pods start. If only sunset entries are missing, or none, that is all: go on with step 11. If the Job fails, no pod starts, and its last lines tell you which of the next steps you need.

**8. If it names another receipt key**, the backup is from before a rotation. The entry that authorized the new key needs a receipt by the old one:

```text
registry apply: entry 2 (receiptKey) was not stored: the receipt key is not in
    | force at the next seq: entry 2 at seq 3
This process signs with the receipt key 1734-05d5-d5d2-3476-3e1e. The receipt
of entry 2 must be by 1526-2c4e-97d2-9695-1ed0: run registry apply with that
key.
```

Run `["registry", "apply"]` in a pod for one command, with the old value of `RECEIPT_KEY_KMS_CIPHERTEXT`, which you kept for this. It stores the entry and stops at the next one that needs the new key:

```text
entry 2 (receiptKey) stored at seq 4, createdAt 2026-12-24T22:36:39.302642Z
registry apply: entry 3 (receiptKey) was not stored: invalid registry entry:
    | lastSeq is 5, but the key signed up to seq 4 and the entry's own seq is 5
It was signed for a log that had reached seq 5, and this one ends at seq 4. If
the database was restored from a backup and lost records, run registry apply
--after-restore. If it was not, the lastSeq is wrong: sign the entry again.
```

Then sync again, with the current key. If the old key is gone, see [below](#if-the-old-receipt-key-is-gone).

**9. If it names `--after-restore`**, the entry retires a key at a seq that the shorter log has not reached. Run it with the current receipt key:

```sh
did-directory registry apply --after-restore
```

It shows how far it would move the numbering, and asks, so it needs a terminal. No pod of the registry runs now, so do it in a pod for one command, with `args: ["registry", "apply", "--after-restore"]`: read the question with `kubectl logs`, and answer it with `kubectl attach -it`. Where a pod does run, `kubectl exec -it` works too. Without `-it` there is no terminal, and the command refuses:

```text
entry 3 (receiptKey) was signed for a log that had reached seq 5,
and this one ends at seq 4. The sequence moves from seq 4 to seq 5,
which skips 1, and the entry goes to seq 6.
If this database was not restored from a backup, a lastSeq is wrong: answer no, and sign that entry again.
Move the sequence? Type yes to go on: yes
entry 3 (receiptKey) stored at seq 6, createdAt 2026-12-24T22:36:39.378926Z
entry 4 (pqSunset) stored at seq 7, createdAt 2026-12-24T22:36:39.381745Z
```

The jump should be about as many records as the backup lost. If it is far more, answer `no` and look for a mistyped `lastSeq`. If you cannot get a terminal, run it once as it is, read the numbers, and run it again with `--yes`. When it is through, sync again.

**10. If an entry is refused because the sunset that it clears or postpones has passed**, nothing can change that. Take that entry out of the list, sign the ones after it again, sync, and announce that the earlier sunset holds.

**11. Check** that `registry status` says `the same as in the list` and `takes writes`, that `pqSunset` on `/health` is the time that was announced, and that `classicalFrozen` is what it should be. Turn auto-sync on again.

**12. Now the mirrors.** Restart each one that halted. One that holds nothing but what the registry has goes on by itself. That is every other mirror after a promotion of the one that was furthest. One that holds a record that the registry lacks does not. Its log says `the upstream's head seq N is below the M that it has shown`, and after `MIRROR_MAX_LAG` it halts again. Or, if the registry's log is longer by now, it halts with `the upstream has another record at seq N`, or stays `"stale": true` with `the upstream shows no record at seq N`. If the old database could not be read, or was damaged, run the first query of step 4 on this mirror's. Then [empty it](#emptying-a-database) and start it again.

**13. Then din.** Its place in the log is that of the log before the loss, so it would silently miss the hard deletes that come next ([why](#dins-place-in-the-log)). When the mirrors are right, stop every process of din, `din maintain` included, run this, and start din again:

```sh
psql "$DUCKLAKE_CATALOG_DSN" -c 'DELETE FROM din_erase_cursor'
```

**14. Tell the owners.** The lost records are gone. The owners of the DIDs that you found have to submit again what they changed. If the old database could not be read, or was damaged, you may not have found them all: announce the time from the last record that you kept until the loss, and that every change made in it has to be checked.

### If the old receipt key is gone

Then step 8 above cannot be done, and the first entry that needs that key can never be stored again. A `receiptRecovery` takes its place, and every entry after it has to be signed again. The registry's pods are stopped already. In this example, entry 2 authorized the receipt key that is in force now:

**1. Cut the list off** before that entry, and keep the old one:

```sh
cp entries.json entries.old.json
jq '[.[] | select(.entry.n < 2)]' entries.old.json > entries.json
```

If a pin is closed (`toN`) at entry 2 or later, its hash is that of an entry which is gone, and `sign` refuses any other in its place. Take `toN` and `hashAtToN` out of that pin for now, in your `roots.json` and in the registry's settings. If the entry that added the root is cut off as well, take out the whole pin.

**2. Sign the recovery**, as in [A lost receipt key](#a-lost-receipt-key), steps 2 to 4, with a new receipt key. `--head-seq` is the end of the restored log. It takes two roots that were in force at the cut: `registry status` on the restored database lists them. Add it to the list.

One of those two may be a root that you replaced since, and whose key is gone. Then treat it as [a lost root key](#a-lost-root-key) in the restored log, before you sign: its pin ends at the last entry of that log, and a root that you still have is pinned from the next entry on. The recovery is then signed by the root that is left and the new one.

**3. Sign the sunset again.** See what the old list had after the cut:

```sh
SUNSET=$(jq -r '[.[].entry | select(.n >= 2 and .kind == "pqSunset")] | if . == [] then "none" else .[-1].value // "cleared" end' entries.old.json); echo "$SUNSET"
```

If it prints a time, sign that, even if it has passed by now, and add it to the list. **Do not leave this out.** It is the one case in which a restore could remove a sunset, and nothing would tell you: the registry waits only for the entries of its list, and you have just taken this one out.

```sh
did-directory registry sign --entries entries.json --kind pqSunset --value "$SUNSET" --kms-key "$ROOT1" > signed.json
```

If it prints `none`, there is nothing to sign: a sunset from before the cut, if there is one, is still in force. If it prints `cleared` and `registry status` shows one in force, sign `--clear`.

**4. Sign what else the old list had after the cut**, one entry after the other, and add each to the list: changes of the root keys and checkpoint keys, if they still apply. Receipt keys that the old entries added need none, because the key of the recovery replaces them. An entry that retires a key names the end of the log, so sign it after step 5, when the others are stored.

**5. Deploy all of them at once**, with the new `RECEIPT_KEY_KMS_CIPHERTEXT`. So the registry takes no write before the sunset is back. Check that `registry status` shows the `pqSunset` that was announced. If you opened a pin in step 1, close it at the entry that now retires the root: [A stolen root key](#a-stolen-root-key), steps 2 to 4. Then go on with step 11 above. Every mirror that holds the old entries has to be emptied.

### Promoting a mirror on purpose

When the registry still works, for example to move it to another database server, nothing has to be lost.

**1. Stop the writes first.** Refuse `POST` to the registry at the ingress, and stop the services that write to it from inside the cluster. Leave the registry running, so that the mirror can copy the last records. Wait until `mirror.seq` on `/health` of the mirror is the `seq` on `/health` of the registry, and stays so.

**2. Stop the registry** as in [A lost receipt key](#a-lost-receipt-key), step 1, and only now compare: `registry status` on both databases must show the same `log ends at`. If the mirror's is lower, a write came through. Start the registry again, and go back to step 1.

**3.** Go on with step 4 of [When the database is lost](#when-the-database-is-lost), and take `POST` again at the end.

## After the clock was wrong

The registry compares the database's clock with that of the pod. If they differ by more than a second it refuses writes with a 503 and `the database clock and this process's differ`, and stores nothing. Fix the clock, and it goes on.

If **both** clocks were ahead, records with a future time got into the log. The registry then logs `The log runs ahead of the database's clock`. It keeps writing, each record a microsecond after the last, until real time has caught up. Meanwhile:

- Transfers and moves are refused with a 400 that says that `effectiveAt` is wrong. Nothing is wrong with the operation: it was signed at the real time, and the log is more than five minutes ahead of it. Wait, or tell the owner to try again later.
- Mirrors pause at the first record that is more than five minutes ahead of their own clock, and refuse reads. They go on by themselves when that time comes.

If the log runs ahead by hours, you can restore the database to the moment **before the first bad record**. That gives up every write that the registry accepted from that record on, maybe hours of them. Follow [When the database is lost](#when-the-database-is-lost), steps 1, 2 and 4 to 14. Promoting a mirror gains nothing here. **In step 4, ask the old database.** It is intact, and only it can tell you whose changes are lost: a mirror that paused never took them. For the same reason such a mirror need not be emptied.

## Resetting a network

A network has to be reset when its log is from before this format, and it can be reset when its history does not matter. `const1` is reset once, together with the upgrade. A reset makes every DID of the network invalid. Users create new ones.

**1. Prepare the keys, the pins and entry 1**, while the old network still runs: [First start](#first-start), steps 1 to 5, in an empty folder. Make **new root keys and a new receipt key**, never the old ones: the entries of the old log would be valid in the new one. The result is `roots.json`, an `entries.json` with entry 1 alone, and the wrapped receipt key. A registry does not start without that list, so it has to be there before step 5.

**2. Prepare one deployment**, and do not sync it yet:

- `REGISTRY_NETWORK` and the new pins, on the registry and on every mirror.
- The new `RECEIPT_KEY_KMS_CIPHERTEXT`.
- `registryEntries` **replaced** by the new list. This is the only time that entries leave the list. If the old ones stay, the Job refuses them all.
- The new versions of the directory, the mirrors, the org host, dauth and din, together. Older versions of them cannot read the new log.

**3. Stop everything**: the registry, **every mirror**, the org host, dauth and din. Turn off auto-sync, scale to 0, and wait until all pods are gone. What still runs undoes the next step: a mirror copies the old log back into its database within seconds, and a registry of the old version that takes one more write leaves a record that keeps the new version from starting. Tell everybody else who runs a mirror of this network to stop it, too.

**4. Empty** the databases of the registry and of every mirror ([Emptying a database](#emptying-a-database), step 3), the org host's repositories, and the test data in dq that belongs to DIDs. Then take din's place in the old log away, or it silently misses hard deletes in the new one ([why](#dins-place-in-the-log)):

```sh
psql "$DUCKLAKE_CATALOG_DSN" -c 'DELETE FROM din_erase_cursor'
```

**5. Deploy all of it at once.** The Job stores entry 1, and the pods start.

**6. Check** `/health` of the registry: `entryN` is 1, and `network` is right. On every mirror, `mirror.seq` is the registry's `seq` and there is no `halted`. Then create a DID, and read it on a mirror. Turn auto-sync on again.

If you forget one: a mirror or registry whose database still has the old log does not start, and says `the stored registry entries do not fit this process's settings`, or, with a database of the old format, that it `holds records of the format before receipts`. A mirror that nobody stopped halts with `the upstream's head seq ... has been below` or `the upstream has another record at seq N`. In each case do steps 3 to 5 for that one. Only din says nothing when its place was forgotten. If you are not sure, stop it and do that part of step 4 again: it costs no more than reading the log once more.

**Order of later upgrades.** Once a network has started, changes that add something to the format are deployed to the mirrors first, then to the registry, then to clients. An old mirror that meets a field that it does not know halts. That is on purpose.

**Transfers.** A transfer that leaves the seller any of the car's custody keys is now refused, with `a transfer must replace every rotation key`. A client that used to keep one has to be changed before the upgrade.

## Running mirrors

| Setting | Value |
|---|---|
| `UPSTREAM_URL` | Where the mirror copies the log from: the registry, or another mirror. |
| `MIRROR_POLL_INTERVAL` | How often it asks for new records. Default 1 s. |
| `MIRROR_MAX_LAG` | How long it may go without confirming that it has everything, before it refuses reads. Default 5 s. |
| `MAX_OPERATIONS_PER_DID` | How many operations one DID can have. Default 1000, as on the registry. |

- **`MAX_OPERATIONS_PER_DID` must be the registry's value, or more.** With less, the mirror takes the first operation above its own value for one that the rules do not allow, and halts, although the registry was right to store it.
- **Keep `MIRROR_POLL_INTERVAL` under a third of `MIRROR_MAX_LAG`.** A poll that brings nothing for a third of the lag is dropped and tried again. With a longer interval, one lost connection is enough to make the mirror refuse reads for a moment.
- **Point a mirror at one upstream**, or at replicas that share one database. If it is a load balancer in front of mirrors that each have their own database, one of them is often a poll behind the other. Each time the mirror lands there it refuses reads until the upstream has caught up, and it halts if that lasts for `MIRROR_MAX_LAG`.
- **In a chain of mirrors, the `MIRROR_MAX_LAG` of the upstream one must be no longer than that of the ones that follow it.** A mirror that has lost its own upstream goes on answering for its `MIRROR_MAX_LAG`, and one that follows it cannot tell. A DID that was made a moment ago can be a 503 at the end of the chain for one poll.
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
| `"stale": true`, and the log says `Mirror sync failed` | It cannot reach the upstream, or the upstream shows less than before. | Check the upstream and the network. It goes on by itself, unless the registry was restored: then see [When the database is lost](#when-the-database-is-lost), **before you empty anything**. |
| `"pausedSince"` | The next record is more than five minutes ahead of this machine's clock. | Check this machine's clock, then the registry's ([After the clock was wrong](#after-the-clock-was-wrong)). It goes on by itself. |
| `"halted"`, reason `no root in force at entry N` | The mirror's pins are out of date. | Get the current pins from DIMO, over a channel that you trust. Set them and restart. |
| `"halted"`, reason `the rootKey it retires is not in force` | A pin's `toN` is one entry too early. | Correct the pin ([A stolen root key](#a-stolen-root-key), steps 2 and 3) and restart. |
| `"halted"`, reason `the upstream has another record at seq N` or `the upstream's head seq ... has been below` | The registry's log was restored or reset after the mirror copied it. | At DIMO, first see [When the database is lost](#when-the-database-is-lost): this mirror may have what the registry lost. Everybody else: ask DIMO whether it was so. If it was, [empty the mirror's database](#emptying-a-database). |
| `"halted"`, reason `operation log is full` | The mirror's `MAX_OPERATIONS_PER_DID` is less than the registry's. | Set it to the registry's value or more, and restart. |
| `"halted"`, any other reason | The upstream sent a record that the rules do not allow. | Tell DIMO: it may be an attack, and the mirror's log and database are evidence. Save the log first, since a restart ends it. Then [empty the database](#emptying-a-database), with the copy that step 2 there makes. If the mirror halts again at the same record, that record is in the upstream itself. |

A halted mirror does not start again by itself, and a restart does not help as long as the cause is there.

Two other states mostly end by themselves: a pause, and an upstream that shows no record where the mirror's log ends (`the upstream shows no record at seq N`). The mirror logs them as warnings, and as errors once they have lasted for 15 minutes. By then somebody has to look at it.

## When the registry takes no writes

`POST` answers 503 with one of these, and the registry's log gives the details. The request stored nothing, and a client may try again later. For the first three, `/health` answers 503 with the same words, and so does `/ready` in a pod that could not write since it started. A pod that could stays in service: its `/ready` answers 200, with the same words in the body, it goes on serving reads, and the mirrors go on copying the log. With a freeze or a wrong clock both answer 200.

**Do not restart the registry's pods, and do not scale them down, while all of them refuse writes for one of the first three reasons.** A pod that starts then does not become ready, so it serves no reads until writes work again. When the last pod that was ready is gone, every mirror refuses reads after `MIRROR_MAX_LAG`, and nobody can read any DID. With the same settings a new pod could not write either. Put the cause right instead: the Job needs no running pod, and a deployment with the right settings replaces a pod only when the new one is ready. It is another matter if one pod alone is out of date and the others write, as after a rotation: delete that one.

| Reason | What it means | What to do |
|---|---|---|
| `the registry's entries are not all in place` | The database lacks an entry of the list, or has not reached a pin's `toN`, or the list is empty. The log says which. | Run the Job. If that does not help, compare `registry status` with the pins. |
| `the receipt key is not in force at the next seq` | The pod has a receipt key that was not authorized yet, or was retired. | If somebody is rotating the key: a step was skipped, or done too early ([Rotating the receipt key](#rotating-the-receipt-key)). **If nobody is**, look at the entries in `registry status`. If there is one that none of you made: [A stolen root key that was used](#a-stolen-root-key-that-was-used). |
| `the stored registry entries do not fit this process's settings` | The database holds an entry that this pod's pins do not allow. Mostly a new root signed it, and the pod still has the old pins. | Give every pod the current pins. If they all have them, compare the pins and the network with the last deployment. |
| `the registry takes no classical signature while it is frozen` | Somebody froze the registry. Post-quantum writes go on. | `registry status` shows when and why. |
| `the database clock and this process's differ` | One of the two clocks is wrong. | [After the clock was wrong](#after-the-clock-was-wrong). |
| The pod does not start, and says that the entries `do not fit this process's settings` | The pins or the network are wrong, or the database is. | Compare them with the last deployment. |

**Reading `/health` of a registry:** `pqSunset` is a time, `null` for "there is none", or `"unknown"`. If `entryN` or `classicalFrozen` is missing, it is **not known** right now, usually because all database connections are busy. It does not mean zero or false. A mirror reports `"unknown"` as its sunset while it is stale, catching up or halted.

## What is not guaranteed yet

These hold until signed checkpoints exist (chapter 5 of the program):

- A mirror cannot tell that its upstream holds back the newest records. It believes that it is up to date, and serves the older state.
- Two mirrors that are shown two different histories by a compromised registry do not notice.
- After a sunset, a mirror refuses forged classical history only while every receipt key that was valid before the sunset is secret, retired ones included. That is one more reason to guard the old ones, and to destroy them when no backup needs them any more.

## For integrators

This half is for an engineer who writes something that uses the registry: a client that changes DIDs, a service that checks signatures, or a verifier. The first five sections are for everybody. After them, read the one of your service.

The Go packages named here are in `did-directory/pkg`. For any other language the contract is the test vectors in `did-directory/testdata/vectors`. Here `pq-ops.json#update-c-to-l-pre` means the case of that name in that file. A test in this folder checks that each case named here exists, that the examples are what the case holds, that the signatures in the vectors are over the texts shown here, and that the error texts are the real ones.

Some of what the design asks of you has nothing to call yet. [What is not there yet](#what-is-not-there-yet) lists it.

### Who can change a DID

| State | What the DID has | Before the sunset | From the sunset on |
|---|---|---|---|
| **C**, classical | Classical rotation keys | A rotation key | Nobody, ever again |
| **K**, committed | Classical rotation keys, and 1 to 3 `pqCommits` | A rotation key | Whoever has a key it is committed to, with a `pqReveal` |
| **K**, a car | Classical rotation keys, and a `controlCommitment` | A rotation key | Its controller, with a `controlReveal`, if the controller is L |
| **L**, locked | ML-DSA rotation keys | One of them | One of them. For a car also its controller, as above |

- No field holds the state. Work it out from `rotationKeys`, `pqCommits` and `controlCommitment` of `GET /<did>/data`. Rotation keys are all classical or all ML-DSA, never both.
- **A lock protects at once. A commitment protects only from the sunset on.** Before that, whoever can forge the classical key of a K DID can replace its commitments, or lock it to a key of their own.
- **A lock can be taken off again**, by whoever can change the locked DID: with one of its ML-DSA keys, or for a car after the sunset with one of its controller's. Before the sunset the DID can go back to C or K (`pq-ops.json#update-l-to-c-pre`). From the sunset on it can still get classical keys, but only as K: with `pqCommits` (`pq-ops.json#update-l-to-k-post`), or for a car with its `controlCommitment`. C is refused then (`pq-ops.json#l-to-c-post`).
- After the sunset a new DID starts as K or L.
- These rules are about operations. The verification methods, which sign in and sign data, can be of any kind in every state, and at most 4 of them can be ML-DSA ones. A car has no verification methods.

### What a signature covers

Each signature names what it is for, its **context**, so that none can be used for something else. What is signed is a frame:

```text
0x00 | length of the context, one byte | context | message
```

- **ML-DSA** (FIPS 204, pure, not pre-hashed): give the library the message, and the context as its context string. It builds the frame itself, so never give it one.
- **ECDSA**: sign the SHA-256 of the frame. The signature is `r` and `s`, 32 bytes each, with the low `s`.
- Both are written as base64url without padding, in the one spelling that decodes and encodes to itself.

| Context | Go constant | The message | Whose key |
|---|---|---|---|
| `did:dimo/op/v1` | `didkey.DomainOp` | An operation, as JSON without `sig` | A key that may change the DID |
| `did:dimo/signin/v1` | `didkey.DomainSignIn` | dauth's challenge text, byte for byte | A verification method |
| `did:dimo/repo/v1` | `didkey.DomainRepo` | A commit of an org's repository, as canonical JSON without `sig` | The org's `#dimo_org` |
| `did:dimo/keyproof/v1` | `didkey.DomainKeyProof` | The 32 bytes of a nonce | A key whose holder has to show that they have it |
| `did:dimo/custody/v1` | `didkey.DomainCustody` | The text of a custody acceptance | The car's new custody key |
| `did:dimo/receipt/v1`, `did:dimo/registry/v1` | `didkey.DomainReceipt`, `didkey.DomainRegistry` | Receipts and registry entries: [Checking the log yourself](#checking-the-log-yourself) | The registry's own keys, never yours |
| `did:dimo/checkpoint/v1` | `didkey.DomainCheckpoint` | Nothing yet | |

A **JWS** is the exception: a DPoP proof, a client assertion, the signature on an event. It has no context. An ECDSA one covers the bare signing input, and an ML-DSA one has an empty context (RFC 9964). `Verify` in `didkey` is for a JWS alone. Check everything else with `VerifyDomain`, which also refuses second spellings.

To sign, take a `didkey.Signer`: `NewECDSASigner` (P-256), `NewSecp256k1Signer`, `NewMLDSASigner`, or `kmssigner.New` for a key in AWS KMS. The last one checks what KMS answers. If you talk to the remote signer yourself, send it this:

| Signer | What to send | What to do with the answer |
|---|---|---|
| AWS KMS, ML-DSA (key spec `ML_DSA_65` or `ML_DSA_87`) | The 64 bytes of `didkey.MLDSAMu`, as `EXTERNAL_MU`, with `ML_DSA_SHAKE_256` | Nothing |
| AWS KMS, ECDSA | The SHA-256 of the frame, as `DIGEST`, with `ECDSA_SHA_256` | From DER to `r` and `s`, then `didkey.NormalizeLowS` |
| Turnkey | The frame in hex, with `PAYLOAD_ENCODING_HEXADECIMAL` and `HASH_FUNCTION_SHA256` | `didkey.NormalizeLowS` |

**If a signature in Turnkey needs an approval,** the person who approves sees the payload there, and hex says nothing to them. So the tool that asks for the signature has to show them the rest, as dimocli does: the context, the text, and the payload to compare with the one in Turnkey. To read a payload without that tool: it is a zero byte, the length of the context, the context and then the text, so this shows it:

```sh
printf %s "$PAYLOAD" | xxd -r -p | LC_ALL=C cat -v | tr -s ' '
```

```text
^@^Ndid:dimo/op/v1{"type":"plc_operation","rotationKeys":[...
```

The payload has to begin on the very first row, with `^@` as here. What looks like a beginning further down is a text that somebody put into the operation. Leave no part of the command out: without `LC_ALL=C` and `tr`, such a text can push the real beginning off the screen.

**Never sign a hash that somebody hands you, and never ask anybody to sign one.** Nobody can tell from a digest or a μ which operation it stands for. The tool that shows the operation to a person must be the one that computes the hash from it. So a service hands out operations, and its API has no field for a hash.

**How a `did:key` holds a key.** After `did:key:` comes a `z`, and then the base58 (Bitcoin's alphabet) of two bytes, the codec, that say what kind of key it is, with the raw public key after them:

| Algorithm | Codec | Public key |
|---|---|---|
| ML-DSA-65 | `0x91 0x24` | 1,952 bytes, as FIPS 204 encodes it |
| ML-DSA-87 | `0x92 0x24` | 2,592 bytes, as FIPS 204 encodes it |
| ES256 | `0x80 0x24` | 33 bytes, the compressed point (P-256) |
| ES256K | `0xe7 0x01` | 33 bytes, the compressed point (secp256k1) |

So a `did:key` of ML-DSA-65 begins with `did:key:z5Fb`, and one of ML-DSA-87 with `did:key:z5fh`. The keys in `pq-ops.json` have their seeds with them, to try it with.

Mistakes that the vectors catch: `pq-ops.json#ecdsa-unframed`, `pq-ops.json#mldsa-empty-context`, `pq-ops.json#mldsa-signin-context`, `pq-ops.json#ecdsa-high-s`, `pq-ops.json#sig-padding-bits`.

### Changing a DID

1. **Read the latest state** with `client.Data`, or `GET /<did>/data` with `Cache-Control: no-cache`. With that header a mirror answers with what the registry has now.
2. **Write down the whole new state.** An operation replaces everything, so what you leave out is gone. Whoever leaves out `pqCommits` takes the DID's commitments away, and the registry says nothing about it. `prev` is the `cid` that you read. Some fields belong to one operation alone, so never copy them from the one before: `network`, `pqReveal`, `controlReveal`, `effectiveAt`, `revokeSince`, and the service `dimo_prior_era`.
3. **Sign it** with `operation.Sign`, which sets `alg`. The algorithm is part of what is signed.
4. **Send it** to the registry itself with `client.Submit`, or `POST /<did>`. A mirror takes no operations: it answers 405, and `registry` in the body is the address that it copies from. A 200 has the `cid`, the `seq` and the `createdAt`.
5. **Read it back**, and compare `rotationKeys` and `pqCommits` with what you sent.

The examples show the fields that matter here, and cut long texts off. The case that is named has all of it.

A lock is an ordinary change of the rotation keys, signed by the old key. This is `pq-ops.json#update-c-to-l-pre`:

```json
{
  "type": "plc_operation",
  "rotationKeys": ["did:key:z5FbZMHEfmNb3jxZ..."],
  "prev": "QmdBSm6XHw5dptkXnCTo5U3GrbDanjwESydwS1TSG1VDCk",
  "alg": "ES256K",
  "sig": "0C0WKUI61F0SmfOv..."
}
```

A commitment is added with the classical key too, as in `pq-ops.json#update-c-to-k-pre`:

```json
{
  "type": "plc_operation",
  "rotationKeys": ["did:key:zQ3shjyJXUaRJC2G..."],
  "pqCommits": ["zQmPvKbe6QrTEcoFJotT5K5q1BFAL6vgZhrA9JoyHdtouwB"],
  "alg": "ES256K"
}
```

After the sunset the committed key takes the DID over. It signs, and shows itself and its salt, as in `pq-ops.json#m/update-uncontrolled/K/r/post`:

```json
{
  "type": "plc_operation",
  "rotationKeys": ["did:key:z5FbZMHEfmNb3jxZ..."],
  "pqReveal": {"key": "did:key:z5FbZMHEfmNb3jxZ...", "salt": "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8"},
  "alg": "ML-DSA-65"
}
```

For a car, its controller does it. The signer is an ML-DSA rotation key of the controller, and `controllerHead` is the CID of the controller's latest operation. `era` and `salt` come from the opening of the car's `controlCommitment`. In `pq-ops.json#x/move-car/K/r/post` the car also gets a new commitment:

```json
{
  "type": "dimo_move",
  "rotationKeys": ["did:key:z5Fbjs3BjrmjBz65..."],
  "controlCommitment": "sha256:O-50ozPvbEag-eh4fxurRij8c-Pgt9XqB-uyy3M5lvc",
  "controlReveal": {
    "controller": "did:dimo:iwtb26lezehsbd3js2j66te3",
    "controllerHead": "QmT2XkfsEgb8Abfo6MYc5PXNbxqsyaUQxAGTBvQp3UxC27",
    "era": 0,
    "salt": "oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8"
  },
  "alg": "ML-DSA-65"
}
```

What a reveal shows is public from then on. A `controlReveal` tells everybody who controlled that car.

**Making a commitment.** `pqcommit.Commit(didKey, salt)` returns one. It is `z` and the base58 of `0x12 0x20` and `SHA-256("did:dimo/pqcommit/v1" | key as in its did:key, codec first | salt)`: the two bytes of the codec and the public key ([the form of a `did:key`](#what-a-signature-covers)), not the text. The list is sorted by its bytes and has no value twice.

- Each of up to three commitments is enough to take the DID. They are alternatives, not shares.
- Keep the opening: the key and its 32-byte salt. Without the salt the commitment is worth nothing. For a key with a seed, `pqcommit.DeriveSalt` makes salts that `pqcommit.FindSalt` finds again from the seed alone, and `pqcommit.NextIndex` says which one is next. A key in KMS has no seed, so its salt (`pqcommit.NewSalt`) has to be stored.
- **Do not use one recovery key for two DIDs.** With the same salt both have the same commitment, and everybody sees that they belong together. With different salts it shows at the second reveal.
- Lock with two keys that are kept apart. Nobody can help a locked DID whose keys are all lost.
- **Lock the controller before its cars.** The controller's keys can take a car back after the sunset, even a locked one. So whoever forged the classical key of a controller that is not locked has its locked cars too. The registry can't see who controls a car, so your client has to ask, and refuse.

### When the sunset is

`client.Sunset` reads it, from `pqSunset` of `GET /health`:

| `pqSunset` | `client.Sunset` | What it means |
|---|---|---|
| A time | The time | Classical signatures end then, or have ended. At exactly that time they no longer count. |
| `null` | `nil`, no error | None is set. |
| `"unknown"`, or it is missing | `ErrSunsetUnknown` | The mirror is not up to date. If you asked the registry itself: it has no database connection free. |
| No answer | Another error | The same: you do not know. |

**Never treat "unknown" as "no sunset", and do not trust an old answer either.** A sunset can be set or brought forward at any time. Whoever can keep your mirror from answering at that moment could otherwise make you accept a forged classical signature. So whoever decides something by the sunset goes by this:

- **A sunset that has passed is final.** Remember it for good.
- **`null`, or a time that is still to come, counts for 60 seconds.** Ask again within that time.
- **Without a good answer after that, refuse what depends on the sunset**, as if it had passed, until you have one again. The same goes if you never had one.

`classicalFrozen` is in the registry's own answer, never in a mirror's. `true` means that the registry refuses classical signatures right now, whatever the sunset is. If the registry leaves it out, it does not know.

### What an error means

The registry answers with a status and `{"error": "..."}`. Only a body of more than 256 KiB gets a 413 in plain text. Over HTTP there is no code, only the text, and it can stand after a prefix such as `invalid update operation: `. So look for the text inside it. In Go, errors that you get from the packages themselves match the names below with `errors.Is`, and `client.Submit` gives you a `*client.StatusError` with the body.

| Status | What happened | What to do |
|---|---|---|
| 400, 413 | The operation breaks a rule. This request stored nothing. | Do not send it again as it is. If you had sent it before, see below. |
| 415 | The body is compressed. This request stored nothing. | Send it uncompressed, without `Content-Encoding`. |
| 409 | Another operation came first. `expected` is the CID of the latest one at that moment. | If that is the CID of the one that you sent, yours is stored and only the answer was lost. If it is another one, or is missing, read the DID again and decide again, because you may be undoing somebody's change. |
| 422 | The DID's log is full. Only a tombstone still fits. | |
| 429 | Too many requests. | Wait as long as `Retry-After` says. |
| 503 | The registry takes no writes now, or none of this kind. This request stored nothing. | See the second table below. It is no final no: a copy of the operation may still be stored. |
| Any other 5xx, a 408, or no answer | It may be stored all the same, or be stored in a moment. | Do not take it for a no: see below. |

**Read the DID before you throw a key or a salt away.** A refusal is about the request that it answers. If you sent the same operation before and got no answer, or if something on the way sent it twice, the first one may be stored. The registry then judges the second by what the first has made of the DID:

- A genesis that is stored already gets a 400: `update operation must reference a previous CID` on prod, `wrong network` on any other network. If both came at the same time, it is a 409 with `DID already exists`.
- A tombstone gets a 400: `DID has been deactivated`.
- Any other operation gets a 409.

**A 503, a 502, a 504 and any other 5xx, a 408, a 429 and a timeout leave it open.** None of them judges the operation. A 503 of the registry, for example, is the answer of one process at one moment, and the first request can still be waiting in another. So the operation can be stored after you have looked at the DID, and a look that does not show it proves nothing. Keep the key and the salt, and send the same operation again later: it is stored once at most, and a 409 whose `expected` is its CID, or one of the two 400s above, says that it is there.

After a 400 or a 409, `GET /<did>/data` with `Cache-Control: no-cache` settles it. If the DID exists, `cid` there is its latest operation. A 404 means that there is no such DID, and a 410 that it was deactivated.

These are refusals with a 400, or a 413 for the last one:

| Error | Text | What it means |
|---|---|---|
| `ErrUnknownField` | `unknown, wrong-case or duplicate field` | Every field has to be known, spelled exactly, and there once. |
| `ErrUnknownAlg` | `unknown signature algorithm` | `alg` is missing or none of `ES256`, `ES256K`, `ML-DSA-65`, `ML-DSA-87`. |
| `ErrNonCanonical` | `not canonical` | A second spelling of a signature, a salt or a `controlCommitment`, or an ECDSA signature with the high `s`. |
| `ErrBadSignature` | `invalid signature` | It has the wrong length, or it verifies with no key that may sign now. Most often the frame or the context is wrong. |
| `ErrNoKeyForAlg` | `no authorized key has the operation's alg` | None of the keys that may sign now is of that kind. Often an ML-DSA key signed for a K DID and the reveal is missing, or the classical key signed a reveal. |
| `ErrInvalidKey` | `invalid key` | A `did:key` does not decode, or is of a kind that is not taken, such as ML-DSA-44. |
| `ErrMixedRotationKeys` | `rotation keys must be all classical or all post-quantum` | |
| `ErrTooManyPQKeys` | `too many post-quantum verification methods` | At most 4. |
| `ErrBadID` | `malformed id` | The name of a verification method or a service has 1 to 64 characters: letters, digits, `.`, `_` and `-`. |
| `ErrNetwork` | `wrong network` | The genesis was made for another network. `client.Network` says which one this is. Or an operation on a DID that exists has a `network`, which only a genesis has. |
| `ErrTombstoneState` | `a tombstone carries no state` | |
| `ErrTransferKeepsKeys` | `a transfer must replace every rotation key` | A seller keeps no key of the car. |
| `ErrBadPQCommit` | `malformed pqCommits` | More than 3, not sorted, one twice, or one that is no commitment. |
| `ErrCommitOnLockedDID` | `pqCommits need classical rotation keys` | A locked DID needs no commitment. |
| `ErrPQCommitOnControlled` | `a controlled DID carries no pqCommits` | A car has its controller for that. |
| `ErrClassicalOnLocked` | `a DID with post-quantum rotation keys takes no classical signature` | If you did not lock this DID, somebody else did: raise an alarm. |
| `ErrClassicalAfterSunset` | `classical signatures ended at the sunset` | Sign with an ML-DSA key: a rotation key, or one that the DID is committed to. |
| `ErrNoPQPath` | `the DID would have no post-quantum key or commitment after the sunset` | Nobody could change the DID afterwards. Give it an ML-DSA key or a commitment. |
| `ErrRevealBeforeSunset` | `a commitment opens only after the sunset` | Do not send reveals early. Nothing was stored, but the registry has seen the key and the salt. |
| `ErrBadPQReveal` | `malformed reveal` | Both reveals at once, a classical key, a salt of the wrong length, or a controller or `controllerHead` that is none. |
| `ErrRevealOnGenesis` | `a genesis has nothing to reveal` | |
| `ErrNothingToReveal` | `the DID has no commitment this reveal could open` | A `pqReveal` on a DID that has no `pqCommits`: a classical one without any, a locked one, or a car. Or a `controlReveal` on a DID that is no car. |
| `ErrRevealMismatch` | `the reveal opens no commitment of the DID` | Wrong key, salt, controller or era. Or the commitments were replaced: compare them with yours. |
| `ErrStaleControllerHead` | `controllerHead is not the controller's current head` | The controller changed in the meantime. Read it again and sign again. |
| `ErrControllerNotLocked` | `the controller has no post-quantum rotation keys` | The controller is not L. If it is K, reveal there first. |
| `ErrOperationTooLarge` | `operation too large` | More than 64 KiB. |

And these come with a 503. The request that got it stored nothing, but [that is no final no](#what-an-error-means): do not throw a key or a salt away for it. The same operation can be sent again later, unless it has an `effectiveAt`, as a transfer, a move, a `revoke_since` and the tombstone of a car do. That time has to be within 5 minutes of the registry's clock, so after that make the operation again and sign it again.

| Error | Text | What it means |
|---|---|---|
| `ErrClassicalFrozen` | `the registry takes no classical signature while it is frozen` | Operations with ML-DSA signatures go on. Tell the user that it is not their fault, and do not try every second. |
| `ErrWriteGate` | `the registry's entries are not all in place` | The registry is being set up or repaired. |
| `ErrReceiptKeyNotInForce` | `the receipt key is not in force at the next seq` | The same. |
| `ErrClockSkew` | `the database clock and this process's differ` | The same. |
| `ErrEntriesUnfit` | `the stored registry entries do not fit this process's settings` | The same. |

A 503 with any other text can come from something in between, which knows nothing about what was stored.

### dauth and signing in

**To sign in from Go**, call `signin.SignIn`. `Request.Signer` can hold a key of any of the four algorithms. A `Signer` also needs a `DPoPKey`, because DPoP proofs are always P-256. It refuses to sign a text that is not the challenge it asked for (`ErrInvalidChallenge`).

A client in another language has to check that too, before it signs under `did:dimo/signin/v1`. Otherwise a false dauth could have it sign the challenge of somebody else's sign-in. The first line has to end with ` wants you to sign in as`, and the second has to be your DID. Then there have to be these lines, each with exactly what belongs to your request:

| Line | What it has to hold |
|---|---|
| `Key: ` | The thumbprint of your DPoP key (RFC 7638), the `jkt` that you sent |
| `Nonce: ` | The `nonce` that came with the challenge |
| `Scope: ` | The scopes that you asked for, in the order `read write approve` |
| `For: ` | The audiences that you asked for, joined by `, `. If you asked for none, dauth's own is there. |

What to know about dauth:

- dauth answers 401 `invalid_grant` when the signature or the key is wrong, and the challenge is then used up. It answers 403 `key_not_allowed` when `approve` was asked for with a key that is no rotation key.
- A lock changes the rotation keys and leaves the verification methods as they are. The person still signs in with their classical key, but gets no `approve` with it any more. For that, the ML-DSA rotation key has to be a verification method as well.
- dauth still takes ECDSA signatures over the bare text, with no context, from clients that do not frame yet. The plan for the services that use the registry (the consumers plan) removes that, once the SDK frames. Until then an ECDSA signature does not have to say that it is for a sign-in. Nothing else that these keys sign for DIMO looks like a challenge, so that alone opens nothing. But a tool that has somebody's classical key sign any text it is given can be used to sign in as them, which a context would prevent. So do not build one. ML-DSA was never accepted like that.
- `/signin/token` takes a body of up to 16 KiB. The longest signature, of ML-DSA-87, is 6,170 characters.

**To work on dauth:** `Verifier.VerifySignIn` does the above. Three things are left. `approve` for a classical rotation key has to end at the sunset, by the rules of [When the sunset is](#when-the-sunset-is): ask the mirror, keep `null` or a time to come for at most 60 seconds, remember a sunset that has passed for good, and after 60 seconds without a good answer refuse `approve` to classical keys. That costs little: a mirror that cannot answer refuses the reads that a sign-in needs, too. Client assertions are ES256 only, and dauth compares the `alg` of the header with that name and not with the kind of the key: it has to be the key's `Algorithm()`. And the bare form of the sign-in has to go once the SDK signs with the context.

### The org host

- Commits are signed by `repo.Sign` and checked by `repo.Verify` and `repo.VerifyLog`, under `did:dimo/repo/v1`. `alg` is part of a commit, and one that is not the algorithm of the org's `#dimo_org` key is refused:

| Error | Text | What it means |
|---|---|---|
| `ErrAlgMismatch` | `alg is not the key's algorithm` | From `pkg/didkey`. A commit names another algorithm than the key's, or none. All commits from before this change name none, so those repositories have to be made again. |

- The host asks KMS to sign for its own org keys alone. It computes the hash from the commit that it has just written, and never takes one from a caller.
- **The openings in `network.dimo.org.vehicleControl` are what a `controlReveal` needs.** Whoever loses them can't change those cars after the sunset, unless the car itself is locked. Back them up as carefully as keys, and take them along when you move a host.
- Not built: org keys other than P-256 (`KMSSigner` refuses an ML-DSA key today), an export of all openings for an admin, and the check that a car's rotation keys belong to the org that claims to control it. The host doesn't look at a car's rotation keys at all today. A buyer's software should do so right after a transfer, and find exactly the keys that it gave.

### din and signed events

An event's `sourcesignature` and `producersignature` are detached JWS. `provenance.Signer` makes them and `provenance.Verify` checks them. `kid` is `<did>#<verification method>`, and `alg` has to be the algorithm of that key.

`Verify` knows classical keys only so far, and `Signer` P-256 alone. An ML-DSA key fails with `signature does not verify`. So a DID whose events din takes needs a classical verification method for them, also when it is locked. The sunset does not end those signatures. A service that wants to stop taking them has to do that itself.

### An SDK in another language

Go through every case of `did-ops.json` and `pq-ops.json`. A case has the steps in between, to show where yours goes wrong first:

| Field | What it is |
|---|---|
| `payloadHex` | The message, which is the JSON without `sig`. The order of the fields is the one below. Map keys are sorted, there is no white space, and `<`, `>` and `&` are escaped as Go does it (`did-ops.json#genesis-services-escaping`). |
| `framedHex` | The frame, for an ECDSA signature. A case with an ML-DSA one has none, because the library builds it. |
| `cborHex` | What the CID and the DID are made from: see below. |
| `cid` | The CID, which the next operation has as `prev`. It does not cover the signature. |

The order is `type`, `network`, `rotationKeys`, `verificationMethods`, `alsoKnownAs`, `services`, `controlCommitment`, `pqCommits`, `pqReveal`, `controlReveal`, `effectiveAt`, `revokeSince`, `prev`, `alg`, `sig`. An empty field is left out, but for `rotationKeys`, `verificationMethods`, `alsoKnownAs`, `services` and `prev`.

**The CID and the DID** are hashes of the operation without `sig`, written as canonical CBOR (RFC 7049, section 3.9). It is a map with the same fields and values as the JSON, and what the JSON leaves out it leaves out too. In every map the shorter keys come first, and keys of the same length are in the order of their bytes. A string is a text string, `null` is null, `era` is an integer. Take the SHA-256 of that:

- The CID is the base58 (Bitcoin's alphabet) of `0x12 0x20` and the hash.
- The DID is `did:dimo:` and the first 24 characters of the hash of the genesis in base32 (RFC 4648), in lower case.

For `did-ops.json#genesis-wallet-only` they are `QmfWeMj5T3oQP4sWeYYENHjpgJFfFUiLGZYD9u6nhVgUme` and `did:dimo:74tbnknaqzo5x3cxpctgikfb`.

- Compare ECDSA signatures by their bytes if yours are deterministic (RFC 6979). ML-DSA signatures differ each time, so verify yours instead.
- Your ML-DSA library needs a context string, and keys from a 32-byte seed. Test it with the FIPS 204 vectors too.
- Decode as strictly as the registry: a field that is unknown, in the wrong case or there twice is an error (`pq-ops.json#unknown-field`, `pq-ops.json#wrong-case-field`, `pq-ops.json#duplicate-key`). In Go use `operation.Decode`, because `encoding/json` drops what it doesn't know.
- `pq-ops.json#alg-missing` has `"alg": ""`. If the field is not there at all, `POST` says `unknown signature algorithm`, but whoever reads a line of the log says `not canonical`, because that line is not the text that the registry would have written.
- For salts, start with the seed `000102...1f`: salt 0 is `BcSlc3WHo3rdyiGlB_5cLrFCChp6D23tGZrdoPtzGW0`.

### Login and the console

- **Watch the commitments.** Until the sunset, a stolen classical key can replace them, and the owner notices only when the reveal fails. So at each sign-in compare the `pqCommits` of the DID with the openings that the client has (`pqcommit.Opens`), and raise an alarm if one is missing or new.
- **Say what a recovery key is for.** It protects the identity after the sunset. It does not bring back a lost wallet before that. Whoever has it can take the DID at the sunset, so one that may have leaked has to be replaced before.
- **Have a key proven before you put it on a DID.** Send 32 random bytes, use each only once, and check the answer of `dimocli pq prove` with `VerifyDomain(didkey.DomainKeyProof, nonce, sig)`. Show the customer the `did:key` that you have, so that they can compare.
- **A customer signs with their own tool.** Hand them the operation as JSON. When it comes back signed, compare it with what you handed out before you send it on. It may differ in `alg` and `sig` only.
- Never take a customer's private key, seed or recovery code, and never have them sign a hash.

### Checking the log yourself

Most services should not. Run a mirror ([Running mirrors](#running-mirrors)) and ask it: it checks every signature, every receipt and every rule, and it stops answering when something is wrong. The code that does it is in `did-directory/internal`, so another Go module can't call it.

If you do write a verifier:

- The records are in `GET /export`, and those of one DID in `GET /<did>/log/audit`. A single DID's log can't be checked alone: you need the registry's entries (`GET /registry/entries`) as well, and for a `controlReveal` the controller's log.
- Get the root keys from DIMO over a channel that you trust. Never take them from the registry that you check.
- Both `seq` and `createdAt` rise from each record to the next. But `seq` may skip numbers, on an honest log too. So do not wait for the missing ones, and do not stop there.
- Judge a record by its own `createdAt` and the sunset in force at its `seq`, not by your clock.
- For an operation, check the receipt first and then the rules. For a registry entry, the rules first and then the receipt. `pq-replay.json#x/entry-rule-and-receipt-bad` shows it.
- After the first record that fails, take nothing more. Do not skip it.
- The CID in an operation's line has to be the operation's own. [An SDK in another language](#an-sdk-in-another-language) says how it is made.

**What a receipt signs.** It is an ML-DSA signature with the context `did:dimo/receipt/v1` over a text. Each line of the text ends with a line break, the last one too. For an operation, the values are the ones in the line of the log, but for `sig`: that is the SHA-256, in base64url, of the bytes that `sig` of the operation decodes to. If there is no sunset, the last line is `pqSunset=none`. This is the text for seq 4 of `pq-replay.json#receipt-valid`:

```text
seq=4
did=did:dimo:3sbzcav6yg6p3ftxi3aqgoud
cid=QmVEbgqFQUj9UafrXWYuA6HgmuFhPC15hnfz2v4n2rtB7L
sig=egLHu2aJxyMhY1lAbUXXzZI__0XB3BgXrVAW9T-W8Mc
createdAt=2027-03-01T12:00:00.000000Z
pqSunset=2029-07-01T00:00:00Z
```

For a registry entry, `entry` is its number `n`, and `hash` is the SHA-256, in base64url, of the whole line of the log as it is without the field `receipt`. The signatures of the roots are part of that. This is the text for seq 2 of `pq-replay.json#receipt-valid`:

```text
seq=2
entry=2
hash=sTDaKb3EgUHJkgAqlmgU4xwtLA-GfZIUbdjTsOmkrFo
createdAt=2027-01-01T00:00:00.000001Z
```

**What a root signs** is the JSON of the field `entry`, just as it stands in the line, with the context `did:dimo/registry/v1`. All seven fields are always there. This is what is signed of the same entry, seq 2 of `pq-replay.json#receipt-valid`, without the line break:

```text
{"n":2,"network":"prod","prev":"d7tuTHWirfBi6glELzaph-acOJ6DM0JVCEhf5Nci-A0","kind":"pqSunset","value":"2029-07-01T00:00:00Z","key":null,"lastSeq":null}
```

The SHA-256 of that text, in base64url, is **the hash of the entry**. The next entry has it as `prev`, and a pin as `hashAtToN`. In entry 1 `prev` is `""`.

For all of these, take the text of the line without white space between the tokens. A line is always the exact text that the registry writes, so there is nothing to put in order.

**Whose key it has to be:**

- The receipt of an operation is by a receipt key that an earlier entry authorized. If an entry has retired that key, its `lastSeq` must not be below the `seq` of the operation. A `receiptRecovery` retires every receipt key that was in force.
- The receipt of an entry is by a receipt key that is in force before the entry and after it. Entry 1 and a `receiptRecovery` are the exceptions: they have a receipt by the very key that they authorize.
- An entry takes one signature, by a root that may sign it: a pin says so, or an earlier `rootKey` entry ([Root keys](#root-keys)). `rootKey` and `receiptRecovery` take two, by different roots.

The rest of the rules for entries is in `did-directory/internal/did/registry.go`, with the reasons.

| Error | Text | What it means |
|---|---|---|
| `ErrReceipt` | `invalid receipt` | The receipt is missing or wrong, or `pqSunset` of the line is not the one in force. A `sig` with a second spelling gives this and `ErrNonCanonical` (`pq-ops.json#sig-padding-bits`, `pq-ops.json#sig-crlf`). |
| `ErrReceiptRevoked` | `the receipt's key was retired before this seq` | |
| `ErrCreatedAtOrder` | `createdAt is not after the previous record's` | |
| `ErrCreatedAtFormat` | `createdAt is not in canonical form` | |
| `ErrCreatedAtFuture` | `createdAt is in the future` | More than five minutes ahead. The only one to wait for: try again later. |
| `ErrRegistryEntry` | `invalid registry entry` | Wrong root signatures, network, number, `prev`, pin or key. |
| `ErrSunsetChange` | `a sunset that has passed cannot be loosened` | |

`pq-replay.json#receipt-missing` is an operation with `"receipt": ""`. If its line does not have the field at all, that is `ErrReceipt` as well, unlike a line without `alg`. For a registry entry only the line without the field is `ErrReceipt`, and `"receipt": ""` is `not canonical`.

**Passing `pq-replay.json` is not enough.** A verifier with one of these mistakes passes all of its cases, so write tests of your own for them:

- *Entries:* one of another network is accepted. One that sets the sunset it already has is accepted. `checkpointKey` entries are refused as unknown. One root's two signatures count as two. A change leaves fewer than two roots. A sunset that has not passed yet can't be loosened.
- *Pins:* `fromN` is ignored. A root signs entries after the `toN` of its pin.
- *Receipt keys:* any key may sign the receipt of entry 1. An ML-DSA-87 key is refused. One that was named before is accepted again, in an authorization or in a recovery. The last one can be retired. `lastSeq` of a retirement is not compared with the entry's own `seq`. The receipt of the entry that retires a key may be by that key. A recovery is accepted although there are records after its `lastSeq`.
- *Lines:* `seq` need not rise. A `seq` that skips numbers in the export is refused. The `cid` is not compared with the operation. A line that is not the exact text is accepted.

### Signing with your own KMS

`dimocli` is the tool for somebody who holds their own key. It takes the operation, shows what it would change, computes the hash itself, and has your key sign it. `--kms-key` is a key in your AWS account, and `--key-file` is one in a file. `dimocli <command> -h` has the details.

| Command | What it does |
|---|---|
| `pq keygen` | Makes an ML-DSA key in a file. Not needed for KMS. |
| `pq prove` | Signs a nonce, to show that you have the key. |
| `pq commit` | Commits a DID to up to 3 keys, and writes the openings to a file. |
| `pq lock` | Locks a DID to ML-DSA keys. It wants two, and for a car a controller that is locked. |
| `pq reveal` | After the sunset: takes over a DID with a key that it is committed to. |
| `pq control-reveal` | After the sunset: changes a car with a key of its controller. |
| `op sign` | Shows an operation that somebody handed you, and signs exactly that. |

An example. Acme's org is locked to two keys, each in an AWS account of its own, and DIMO has neither. Your role needs `kms:GetPublicKey` and `kms:Sign` on them.

**1. Make the keys:**

```sh
aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY --description "Acme did:dimo rotation key 1"
```

**2. Show that you have them.** DIMO sends you a nonce, and you send back what this prints:

```sh
KEY1=arn:aws:kms:eu-central-1:111122223333:key/1c2d...
KEY2=arn:aws:kms:eu-central-1:444455556666:key/9e8f...
dimocli pq prove --nonce G-llAS3PNhx31XLz2m6UR8VsYtNxbvX2lI_5XaHNAJ0 --kms-key "$KEY1"
```

**3. Lock the DID.** Whoever has the classical key so far does this once. Here it is in dimocli's keystore. The `--turnkey` flags, which `-h` lists, are for one in Turnkey. If an approval is needed there, dimocli prints what the approver has to see, and exits with 3. It does not pick up a signature that is approved later, and a second run makes a new request that needs an approval of its own, so a key in Turnkey that needs an approval cannot lock a DID with dimocli today.

```sh
export DIRECTORY_URL=https://THE-REGISTRY
dimocli pq lock did:dimo:mzii2gbxxmvdhmusn3clqjsc --kms-key "$KEY1" --kms-key "$KEY2"
```

**4. From then on you sign every change.** DIMO hands you the operation as a file, `op.json`, without a signature. An operation does not say which DID it is for, so you name yours:

```sh
dimocli op sign --did did:dimo:mzii2gbxxmvdhmusn3clqjsc --kms-key "$KEY1" --out signed.json op.json
```

```text
The operation
  DID        did:dimo:mzii2gbxxmvdhmusn3clqjsc
  type       plc_operation: an update
  follows    QmPKeH3neFmbarYvbSvDST2WARJtV63Qgrem2Y7rUwzsH3
             the DID's latest operation, says the directory
  signs now  f06c-4f39-cf8c-9e4d-50f7  (ML-DSA-65, did:key:z5FbYyYg...VZGKfASP)
  class      L (locked), as before
...
Services
  adds     #dimo_org_host  "DimoOrgHost"  "https://orghost.acme.example"
```

Read it. The rows that begin with `adds`, `removes`, `changes` or `first`, and the row `the order changes`, are what you agree to. Rows with `keeps` stay as they are. Below them are warnings, if there is something to warn of. If all of it is what you expect, type `yes`. Nothing is sent to the registry. The signed operation is in `signed.json`, and you give it back to DIMO or send it yourself:

```sh
curl -X POST -H 'Content-Type: application/json' --data-binary @signed.json "$DIRECTORY_URL/did:dimo:mzii2gbxxmvdhmusn3clqjsc"
```

If `op sign` says that the operation `was made for a state that the DID has left`, somebody changed the DID in the meantime. Have the operation made again.

- **The directory's word is all there is about the latest state.** `op sign` checks every signature that it is shown, but the directory can hold back newer operations. If you run a mirror, ask that one, with `--server`. It has checked the log. When you ask about a car, it also looks up the controller, so whoever runs the directory can connect the two.
- Use a terminal with at least 80 columns. In a narrower one the lines break, and a text in an operation could look like a line of dimocli's.
- `--yes` signs without asking. Read the same output first.
- `--offline-head <file>` takes the state before from a file, and asks nobody. A reveal can't be signed like that, because whether it is allowed depends on the sunset.
- `rotate`, `update`, `transfer` and the other commands sign with classical keys. For a locked DID use `op sign`.

### What is not there yet

| What | How it is today | What the design says |
|---|---|---|
| Checkpoints (chapter 5) | A mirror can't tell that its upstream holds back the newest records. See [What is not guaranteed yet](#what-is-not-guaranteed-yet). | Checkpoints under `did:dimo/checkpoint/v1`, by a key that a `checkpointKey` entry names. |
| dauth | `approve` ignores the sunset. Client assertions are ES256 only. An ECDSA sign-in need not have the context. | `approve` only for ML-DSA rotation keys from the sunset on, and while the sunset is not known. `alg` compared with the key. No sign-in without the context. |
| Org host | Org keys are P-256. No export of the openings. No check of a car's rotation keys. | `#dimo_org` keys of ML-DSA-65 in KMS, an export for admins, and the check when control is proven. |
| din, `pkg/provenance` | ES256 and ES256K only. | ML-DSA as a JWS (RFC 9964), with `didkey.Signer`. |
| SDK in TypeScript (`account-sdk`) | It signs without a context and without `alg`, so the registry refuses its operations. | The contracts above, ML-DSA, and calls to commit, lock and reveal. |
| Login | No recovery code. | `DIMO-PQ1-` and the Crockford base32 of a 32-byte ML-DSA-65 seed, followed by the first 2 bytes of `SHA-256("did:dimo/recovery/v1" \| seed)`, in groups of 5. |
| Console | No proof of a key, no commitments, no operations to sign. | As in [Login and the console](#login-and-the-console). |

**When you deploy:** din, vt, dimocli and the other Go clients sign in with the context as soon as they are built with this code, and an older dauth refuses that. So deploy dauth first, or all of them together. A field that a mirror doesn't know halts it. So when an operation or an entry gets a new field: first the mirrors, then the registry, then the clients.
