# Every image, from one commit, under one tag, for linux/amd64 and linux/arm64:
#   TAG=$(git rev-parse --short=7 HEAD) docker buildx bake --push
# One platform (a local build for this machine, or one CI runner):
#   docker buildx bake --set '*.platform=linux/arm64' --load dq
variable "TAG" { default = "dev" }
variable "REGISTRY" { default = "dimozone" }

# DIGEST_ONLY=1 pushes each image by digest, with no tag: the Images workflow
# builds each platform on its own native runner that way, then joins the
# per-platform digests under the one SHA tag (`docker buildx imagetools
# create`). SHA tags on dimozone are immutable, so a tag must be written once,
# already pointing at every platform.
variable "DIGEST_ONLY" { default = "" }

group "default" { targets = ["image"] }

target "image" {
  name       = svc
  matrix     = { svc = ["dauth", "dq", "din", "vt", "did-directory", "org-host", "dimocli", "node-relay"] }
  context    = "."
  dockerfile = "Dockerfile"
  target     = svc
  platforms  = ["linux/amd64", "linux/arm64"]
  tags       = DIGEST_ONLY == "1" ? [] : ["${REGISTRY}/${svc}:${TAG}"]
  output     = DIGEST_ONLY == "1" ? ["type=image,name=${REGISTRY}/${svc},push-by-digest=true,name-canonical=true,push=true"] : []
}
