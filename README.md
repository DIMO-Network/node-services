# node-services

The services a DIMO node runs, in one repository and one Go module.

| Directory | What it is | Images |
|---|---|---|
| [`did-directory/`](did-directory) | The DID directory, the org host and `dimocli`. Its `pkg/` holds the identity libraries the other services import. | `dimozone/did-directory`, `dimozone/org-host`, `dimozone/dimocli` |
| [`dauth/`](dauth) | Identity and access tokens: sign-in as a DID, then exchange for an access token. | `dimozone/dauth` |
| [`din/`](din) | Ingest: HTTP ingest to a NATS JetStream log to raw events in the lake. | `dimozone/din` |
| [`dq/`](dq) | Query: the GraphQL and gRPC read side over the lake. | `dimozone/dq` |
| [`vt/`](vt) | Vehicle triggers: evaluates triggers on decoded signals and events and fires webhooks. | `dimozone/vt` |
| [`relay/`](relay) | DIMO's own relay: sends vehicles' data to the nodes their controllers chose. It runs in DIMO's cluster and not on a node, so its chart is here, in [`charts/node-relay`](charts/node-relay). | `dimozone/node-relay` |

Each directory keeps the shape it had as its own repository (`cmd/`, `internal/`, `pkg/`, docs),
and its own README. Go's `internal/` rule still applies: `dq/internal/...` can only be imported
from `dq/`.

## Working here

```bash
go build ./...
TEST_DATABASE_URL=postgres://… go test ./...   # tests without what they need are skipped
golangci-lint run ./...
```

Some tests need a Postgres server on which they may create databases (`TEST_DATABASE_URL`;
`ORG_HOST_TEST_DATABASE_URL` and `DID_DIRECTORY_TEST_DATABASE_URL` for did-directory), Docker (vt)
or an S3 server: the [`versitygw`](https://github.com/versity/versitygw) program, or else `minio`, on
the `PATH`. Without what it needs a test is skipped. In CI it fails, so none is left out unseen: look settings up with `internal/testenv`.

There is one `go.mod`, at the root, so every service builds against the same version of every
dependency, and a change that spans services is one commit. din and dq share a lake, and with one
`go.mod` they cannot end up on different DuckDB versions.

`relay/e2e` and `did-directory/pkg/relaycert/stepcatest` are modules of their own, because they test
against step-ca: run `go test ./...` inside them.

Some generated code depends on the Go package path or on library versions. After changing
`dq`'s GraphQL schema or protos, `vt`'s API or database schema, or after upgrading a
generator, run `make -C dq generate` or `make -C vt generate`. CI reruns those generators and
fails if a committed file differs.

## Images

One `Dockerfile` builds every service; each image is a target of it.

```bash
docker buildx bake                                              # all eight, amd64 + arm64, tagged :dev
docker buildx bake --set '*.platform=linux/arm64' --load dq     # one image for this machine
TAG=$(git rev-parse --short=7 HEAD) docker buildx bake --push   # every image, both platforms
```

Every commit on `main` publishes all eight images under that commit's 7-character SHA, for
`linux/amd64` and `linux/arm64`, so any commit a deployment pins has every image on both, and
they run natively on Apple silicon and Graviton. CI builds each platform on its own native
runner (dq and din link DuckDB through cgo), pushes by digest, then writes each SHA tag once
as a multi-platform index. Commits before the change to multi-platform builds (up to
`affa179`) are amd64 only.

Each index is signed with [cosign](https://github.com/sigstore/cosign) keyless (Sigstore, GitHub
OIDC; the signature is in the public Rekor log and on Docker Hub as an OCI referrer). Check an
image before you pin it:

```bash
cosign verify \
  --certificate-identity https://github.com/DIMO-Network/node-services/.github/workflows/images.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  dimozone/dq@sha256:<index digest>
```

CI signs only digests it checked in the same run, never whatever a tag resolves to. Images
published before signing was added are signed by running the Images workflow from `main` with
`sign` set to their commit and `digests` set to every image's expected index digest
(`dimozone/<svc>@sha256:...`, space-separated); it refuses if any tag resolves to anything else.

## History

The five services were separate repositories until December 2026 and were imported here with
their full history. In commit messages from before the import, pull request numbers are written
with their old repository, for example `DIMO-Network/din#34`.
