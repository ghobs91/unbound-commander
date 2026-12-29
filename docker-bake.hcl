# Multi-arch image build for CI (`docker buildx bake`).
# Variables default to this project's current pins; override them via the
# matching environment variables (REGISTRY, VERSION, SHA256) in CI or locally.
#
# Local single-platform build:
#   docker buildx bake --load --set "*.platform=linux/amd64"
# Push to a registry:
#   REGISTRY=ghcr.io/<owner>/unbound-commander docker buildx bake --push

variable "REGISTRY" {
  default = "ghcr.io/ghobs91/unbound-commander"
}

variable "VERSION" {
  default = "1.26.2"
}

variable "SHA256" {
  default = "d8ee7aa6bbb3ff1be7d9e57637d0d0ec2f18273a8efff1a0afe2c665858b96f7"
}

group "default" {
  targets = ["resolver", "dashboard"]
}

target "resolver" {
  context    = "."
  dockerfile = "Dockerfile"
  target     = "resolver"
  platforms  = ["linux/amd64", "linux/arm64"]
  args = {
    UNBOUND_VERSION = VERSION
    UNBOUND_SHA256  = SHA256
  }
  tags = [
    "${REGISTRY}-resolver:${VERSION}",
    "${REGISTRY}-resolver:latest",
  ]
}

target "dashboard" {
  context    = "."
  dockerfile = "Dockerfile"
  target     = "dashboard"
  platforms  = ["linux/amd64", "linux/arm64"]
  args = {
    UNBOUND_VERSION = VERSION
    UNBOUND_SHA256  = SHA256
  }
  tags = [
    "${REGISTRY}-dashboard:${VERSION}",
    "${REGISTRY}-dashboard:latest",
  ]
}
