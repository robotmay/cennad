#!/usr/bin/env bash
set -euo pipefail

# Build and publish the multi-arch Cennad server image to Docker Hub.
# Usage: ./scripts/release-docker.sh [version] [--no-push]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${IMAGE:-robotmay/cennad}"
PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"
BUILDER="${BUILDER:-}"
VERSION=""
PUSH=true

for arg in "$@"; do
  case "$arg" in
    --no-push)
      PUSH=false
      ;;
    -h|--help)
      echo "Usage: $0 [version] [--no-push]"
      echo "Env: IMAGE=robotmay/cennad PLATFORMS=linux/amd64,linux/arm64 BUILDER=..."
      exit 0
      ;;
    *)
      if [[ -z "$VERSION" ]]; then
        VERSION="${arg#v}"
      else
        echo "Unexpected argument: $arg" >&2
        exit 1
      fi
      ;;
  esac
done

if [[ -z "$BUILDER" ]] && docker buildx inspect multiarch >/dev/null 2>&1; then
  BUILDER="multiarch"
fi

REVISION="$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)"
TAGS=(-t "${IMAGE}:latest")
if [[ -n "$VERSION" ]]; then
  TAGS+=(-t "${IMAGE}:${VERSION}")
fi

CMD=(docker buildx build)
if [[ -n "$BUILDER" ]]; then
  CMD+=(--builder "$BUILDER")
fi
CMD+=(
  --platform "$PLATFORMS"
  "${TAGS[@]}"
  --label "org.opencontainers.image.revision=${REVISION}"
  --label "org.opencontainers.image.version=${VERSION:-latest}"
)
if [[ "$PUSH" == true ]]; then
  CMD+=(--push)
fi
CMD+=("${ROOT_DIR}/server")

echo "Running: ${CMD[*]}"
exec "${CMD[@]}"
