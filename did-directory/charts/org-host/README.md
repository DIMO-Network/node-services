# org-host chart

Deploys `cmd/org-host` (image `dimozone/org-host`), built per commit on main and
tagged with the 7-character SHA (`.github/workflows/images.yaml`).

- Dev only: `update-dev-chart-values` writes the SHA to `image.tag` after a
  successful `Images` run.
- One replica: register rate limits and DPoP replay counters are per process.
- `PUBLIC_URL` and `IDENTITY_AUDIENCE` must equal the URL dauth is configured
  to call (`ORG_HOST_URL` in dauth's values): DPoP `htu` and token `aud` are
  checked against it.
- `ISSUER_DIDS` is dauth's DID.
- Secrets (ExternalSecret, `<namespace>/org-host/...` in Secrets Manager):
  `database-url` and `master-key` (base64 of 32 random bytes).
- Commits publish to NATS (`NATS_URL`, `FEED_HOST_ID`); `FEED_CREATE_STREAM`
  creates the `ORG_COVERAGE` stream at start.
