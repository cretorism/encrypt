#!/usr/bin/env bash
# Opt-in installer for Encrypt Platform's dedicated isolated containerd + dockerd
# runtime and shared non-root PHP/Nginx base image.
#
# Safety guarantees:
# - Defaults to --print-only (no host modifications unless --apply is passed).
# - NEVER modifies, restarts, or contacts host docker.service or containerd.service.
# - NEVER touches /var/run/docker.sock, /var/lib/docker, /run/containerd/containerd.sock,
#   or /var/lib/containerd.
# - NEVER disables swap, changes firewall rules, or modifies sysctl settings.
set -euo pipefail

MODE="print"
BUILD_IMAGE="no"
IMAGE_TAG="encrypt-platform/php-runtime:8.3-v1"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DOCKER_SOCK="/run/encrypt-platform/docker.sock"
DOCKER_ROOT="/var/lib/encrypt-platform/dockerd"
DOCKER_CFG="/run/encrypt-platform/docker-config"
TRUSTED_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
lookup_bin() {
  PATH="${TRUSTED_PATH}" command -v "$1" 2>/dev/null || true
}
CONTAINERD_BIN="$(lookup_bin containerd)"
DOCKERD_BIN="$(lookup_bin dockerd)"
DOCKER_BIN="$(lookup_bin docker)"

for arg in "$@"; do
  case "$arg" in
    --apply) MODE="apply" ;;
    --print-only) MODE="print" ;;
    --build-image) BUILD_IMAGE="yes" ;;
    --image=*) IMAGE_TAG="${arg#*=}" ;;
    --help|-h)
      echo "Usage: $0 [--print-only | --apply] [--build-image] [--image=<tag>]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ "$MODE" == "print" ]]; then
  echo "Dry-run mode (--print-only). No files or services will be changed."
  echo "Detected binaries:"
  echo "  containerd : ${CONTAINERD_BIN:-MISSING}"
  echo "  dockerd    : ${DOCKERD_BIN:-MISSING}"
  echo "  docker     : ${DOCKER_BIN:-MISSING}"
  echo "Planned actions with --apply:"
  echo "  1. Create isolated dirs (0700): /etc/encrypt-platform, /var/lib/encrypt-platform/{containerd,dockerd}, /run/encrypt-platform/{containerd-state,docker-exec,docker-config}"
  echo "  2. Install /etc/encrypt-platform/containerd.toml and /etc/encrypt-platform/dockerd.json (0600, if absent)"
  echo "  3. Install /etc/systemd/system/encrypt-platform-containerd.service and encrypt-platform-dockerd.service"
  echo "  4. Run systemctl daemon-reload and enable --now ONLY encrypt-platform-containerd & encrypt-platform-dockerd"
  echo "  5. Verify isolated daemon reports DockerRootDir == ${DOCKER_ROOT}"
  if [[ "$BUILD_IMAGE" == "yes" ]]; then
    echo "  6. Build shared non-root runtime image ${IMAGE_TAG} from packaging/docker/Dockerfile.laravel.template"
  fi
  echo "Host system docker.service, containerd.service, swap, firewall, and sysctl will NOT be modified."
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: --apply must be run as root" >&2
  exit 1
fi

for bin_name in containerd dockerd docker; do
  if ! command -v "$bin_name" >/dev/null 2>&1; then
    echo "error: required binary '$bin_name' not found in PATH" >&2
    exit 1
  fi
done

install -d -m 0700 \
  /etc/encrypt-platform \
  /var/lib/encrypt-platform/containerd \
  /var/lib/encrypt-platform/dockerd \
  /run/encrypt-platform/containerd-state \
  /run/encrypt-platform/docker-exec \
  /run/encrypt-platform/docker-config

if [[ ! -f /etc/encrypt-platform/containerd.toml ]]; then
  install -m 0600 "${REPO_ROOT}/deployment/ubuntu/containerd.toml.example" /etc/encrypt-platform/containerd.toml
fi
if [[ ! -f /etc/encrypt-platform/dockerd.json ]]; then
  install -m 0600 "${REPO_ROOT}/deployment/ubuntu/dockerd.json.example" /etc/encrypt-platform/dockerd.json
fi

# Adjust ExecStart binary paths if binaries live outside /usr/bin (e.g. /usr/local/bin).
sed "s|/usr/bin/containerd|${CONTAINERD_BIN}|g" \
  "${REPO_ROOT}/deployment/systemd/encrypt-platform-containerd.service.example" \
  > /etc/systemd/system/encrypt-platform-containerd.service
sed "s|/usr/bin/dockerd|${DOCKERD_BIN}|g" \
  "${REPO_ROOT}/deployment/systemd/encrypt-platform-dockerd.service.example" \
  > /etc/systemd/system/encrypt-platform-dockerd.service
chmod 0644 /etc/systemd/system/encrypt-platform-containerd.service /etc/systemd/system/encrypt-platform-dockerd.service

systemctl daemon-reload
systemctl enable --now encrypt-platform-containerd.service
systemctl enable --now encrypt-platform-dockerd.service

# Verify isolated daemon reports the expected data root strictly via sanitized env.
ACTUAL_ROOT="$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME="${DOCKER_CFG}" DOCKER_CONFIG="${DOCKER_CFG}" DOCKER_HOST="unix://${DOCKER_SOCK}" \
  "${DOCKER_BIN}" --host "unix://${DOCKER_SOCK}" info --format '{{.DockerRootDir}}')"

if [[ "${ACTUAL_ROOT}" != "${DOCKER_ROOT}" ]]; then
  echo "error: isolation check failed; daemon reported '${ACTUAL_ROOT}', expected '${DOCKER_ROOT}'" >&2
  exit 1
fi

echo "Isolated Docker daemon verified (DockerRootDir=${ACTUAL_ROOT})."

if [[ "$BUILD_IMAGE" == "yes" ]]; then
  env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME="${DOCKER_CFG}" DOCKER_CONFIG="${DOCKER_CFG}" DOCKER_HOST="unix://${DOCKER_SOCK}" \
    "${DOCKER_BIN}" --host "unix://${DOCKER_SOCK}" build \
      -f "${REPO_ROOT}/packaging/docker/Dockerfile.laravel.template" \
      -t "${IMAGE_TAG}" \
      "${REPO_ROOT}/packaging/docker"
  echo "Built shared non-root runtime image: ${IMAGE_TAG}"
fi

echo "Done. Existing host Docker/containerd, swap, firewall, and sysctl were NOT modified."
