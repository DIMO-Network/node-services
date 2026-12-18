#!/usr/bin/env bash
# fetch-manifest.sh <image> <tag|sha256:digest> <out-file>
#
# Fetches a Docker Hub manifest's exact bytes into out-file and prints their
# sha256 digest. Asked for by digest, it fails unless the bytes hash to that
# digest, so what the Images workflow checks and signs is content-addressed and
# never just what a registry says a reference points to. Authenticates with
# DOCKERHUB_USERNAME / DOCKERHUB_TOKEN when set.
set -euo pipefail

image=${1:?usage: $0 <image> <tag|digest> <out-file>}
ref=${2:?usage: $0 <image> <tag|digest> <out-file>}
out=${3:?usage: $0 <image> <tag|digest> <out-file>}

auth=()
if [[ -n "${DOCKERHUB_USERNAME:-}" && -n "${DOCKERHUB_TOKEN:-}" ]]; then
  auth=(-u "$DOCKERHUB_USERNAME:$DOCKERHUB_TOKEN")
fi
token=$(curl -fsS ${auth[@]+"${auth[@]}"} "https://auth.docker.io/token?service=registry.docker.io&scope=repository:${image}:pull" | jq -r .token)
curl -fsS -o "$out" -H "Authorization: Bearer $token" \
  -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
  "https://registry-1.docker.io/v2/${image}/manifests/${ref}"
digest="sha256:$(sha256sum "$out" | cut -d' ' -f1)"
if [[ "$ref" == sha256:* && "$ref" != "$digest" ]]; then
  echo "$image@$ref: registry returned content with digest $digest" >&2
  exit 1
fi
echo "$digest"
