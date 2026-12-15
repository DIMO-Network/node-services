# Every image, from one commit, under one tag:
#   TAG=$(git rev-parse --short=7 HEAD) docker buildx bake --push
variable "TAG" { default = "dev" }
variable "REGISTRY" { default = "dimozone" }

group "default" { targets = ["image"] }

target "image" {
  name       = svc
  matrix     = { svc = ["dauth", "dq", "din", "vt", "did-directory", "org-host", "dimocli"] }
  context    = "."
  dockerfile = "Dockerfile"
  target     = svc
  platforms  = ["linux/amd64"]
  tags       = ["${REGISTRY}/${svc}:${TAG}"]
}
