#!/usr/bin/env bash
# Opt-in installer for Encrypt Platform's dedicated isolated containerd + dockerd
# runtime and shared non-root PHP/Nginx base image.
#
# Safety guarantees:
# - Defaults to --print-only (no host modifications unless --apply is passed).
# - Refuses overwriting existing systemd units unless --upgrade is explicitly passed.
# - Preserves operator-managed containerd.toml and dockerd.json (never overwrites silently).
# - Validates required binaries, templates, JSON, and subnet/route conflicts before changes.
# - Rolls back only files/services created or started by this invocation on failure.
# - NEVER modifies, restarts, or contacts host docker.service or containerd.service.
# - NEVER touches /var/run/docker.sock, /var/lib/docker, /run/containerd/containerd.sock,
#   or /var/lib/containerd.
# - NEVER disables swap or modifies sysctl settings.
# - Note: Encrypt Platform does not directly edit firewall rules or touch Tailscale.
#   Docker bridge networking may create host firewall/NAT rules when the isolated daemon
#   starts or creates Compose networks. On rollback of a daemon started by THIS run,
#   cleanup removes only verified allowlisted Docker-owned chains and exact expected
#   external/internal references created after a known-absent pre-start snapshot,
#   independently for IPv4 and IPv6, only while isolated dockerd and host
#   docker.service/docker.socket are verified inactive, and fails closed if any
#   unexpected rule or reference exists.
set -euo pipefail

MODE="print"
UPGRADE="no"
BUILD_IMAGE="no"
IMAGE_TAG="encrypt-platform/php-runtime:8.3-v1"
POOL_BASE="10.244.0.0/16"
POOL_SIZE="24"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ETC_DIR="/etc/encrypt-platform"
BACKUP_ROOT="/var/lib/encrypt-platform/backups"
SYSTEMD_DIR="/etc/systemd/system"
CTD_UNIT_NAME="encrypt-platform-containerd.service"
DOCKERD_UNIT_NAME="encrypt-platform-dockerd.service"
CTD_UNIT_PATH="${SYSTEMD_DIR}/${CTD_UNIT_NAME}"
DOCKERD_UNIT_PATH="${SYSTEMD_DIR}/${DOCKERD_UNIT_NAME}"
CTD_CFG_PATH="${ETC_DIR}/containerd.toml"
DOCKERD_CFG_PATH="${ETC_DIR}/dockerd.json"
CTD_SOCK="/run/encrypt-platform/containerd.sock"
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
SYSTEMCTL_BIN="$(lookup_bin systemctl)"
INSTALL_BIN="$(lookup_bin install)"
PYTHON3_BIN="$(lookup_bin python3)"
IP_BIN="$(lookup_bin ip)"
IPTABLES_BIN="$(lookup_bin iptables-nft)"
if [[ -z "${IPTABLES_BIN}" ]]; then
  IPTABLES_BIN="$(lookup_bin iptables)"
fi
IP6TABLES_BIN="$(lookup_bin ip6tables-nft)"
if [[ -z "${IP6TABLES_BIN}" ]]; then
  IP6TABLES_BIN="$(lookup_bin ip6tables)"
fi

usage() {
  cat <<EOF
Usage: $0 [--print-only | --apply] [--upgrade] [--build-image] [--image=<tag>] [--pool-base=<cidr>] [--pool-size=<n>]

Options:
  --print-only         Show planned actions and pre-flight checks without modifying the host (default).
  --apply              Install isolated containerd/dockerd services and verify isolation (requires root).
  --upgrade            Allow replacing existing Encrypt Platform systemd units after creating backups.
  --build-image        Build the shared non-root PHP/Nginx runtime image inside the isolated daemon.
  --image=<tag>        Override runtime image tag (default: ${IMAGE_TAG}).
  --pool-base=<cidr>   Dedicated RFC1918 pool base for Compose networks (default: ${POOL_BASE}).
  --pool-size=<n>      Per-network subnet prefix length (default: ${POOL_SIZE}).
EOF
}

for arg in "$@"; do
  case "$arg" in
    --apply) MODE="apply" ;;
    --print-only) MODE="print" ;;
    --upgrade) UPGRADE="yes" ;;
    --build-image) BUILD_IMAGE="yes" ;;
    --image=*) IMAGE_TAG="${arg#*=}" ;;
    --pool-base=*) POOL_BASE="${arg#*=}" ;;
    --pool-size=*) POOL_SIZE="${arg#*=}" ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done

validate_image_tag() {
  if [[ ! "$1" =~ ^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}$ ]] || [[ "$1" == *".."* ]]; then
    echo "error: invalid image tag: $1" >&2
    return 1
  fi
}

validate_templates() {
  local required=(
    "${REPO_ROOT}/deployment/ubuntu/containerd.toml.example"
    "${REPO_ROOT}/deployment/ubuntu/dockerd.json.example"
    "${REPO_ROOT}/deployment/systemd/${CTD_UNIT_NAME}.example"
    "${REPO_ROOT}/deployment/systemd/${DOCKERD_UNIT_NAME}.example"
  )
  if [[ "$BUILD_IMAGE" == "yes" ]]; then
    required+=("${REPO_ROOT}/packaging/docker/Dockerfile.laravel.template")
  fi
  local f
  for f in "${required[@]}"; do
    if [[ ! -s "$f" ]]; then
      echo "error: required template missing or empty: $f" >&2
      return 1
    fi
  done
}

validate_network_and_json() {
  if [[ -z "${PYTHON3_BIN}" ]]; then
    echo "error: python3 is required to validate dockerd.json and subnet conflicts" >&2
    return 1
  fi
  if [[ -z "${IP_BIN}" || ! -x "${IP_BIN}" ]]; then
    echo "error: required trusted binary 'ip' not found in ${TRUSTED_PATH} (needed for IPv4 interface conflict preflight)" >&2
    return 1
  fi
  local ip_out
  if ! ip_out="$("${IP_BIN}" -4 -o addr show)"; then
    echo "error: network preflight failed: '${IP_BIN} -4 -o addr show' exited non-zero" >&2
    return 1
  fi
  "${PYTHON3_BIN}" - "${REPO_ROOT}/deployment/ubuntu/dockerd.json.example" "${POOL_BASE}" "${POOL_SIZE}" "${ip_out}" "${DOCKERD_CFG_PATH}" <<'PY'
import ipaddress
import json
import os
import struct
import sys

template_path, pool_base, pool_size_raw, ip_addr_out, existing_cfg = sys.argv[1:6]

# Validate template JSON syntax and required bridge isolation directive.
with open(template_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)
if data.get("bridge") != "none":
    sys.exit("error: dockerd.json.example must set \"bridge\": \"none\" to avoid colliding with host docker0")

# Validate existing operator config if present (never silently accept broken config).
effective_base = pool_base
effective_size_raw = pool_size_raw
if os.path.exists(existing_cfg):
    with open(existing_cfg, "r", encoding="utf-8") as fh:
        existing = json.load(fh)
    if existing.get("bridge") != "none":
        sys.exit(f"error: existing {existing_cfg} does not set \"bridge\": \"none\"; update it manually to avoid docker0 collision")
    pools = existing.get("default-address-pools") or []
    if pools:
        effective_base = str(pools[0].get("base", effective_base))
        effective_size_raw = str(pools[0].get("size", effective_size_raw))

try:
    pool_size = int(effective_size_raw)
except ValueError:
    sys.exit(f"error: invalid pool size: {effective_size_raw}")

try:
    pool = ipaddress.IPv4Network(effective_base, strict=True)
except ValueError as exc:
    sys.exit(f"error: invalid canonical IPv4 CIDR pool_base '{effective_base}': {exc}")

if pool.prefixlen < 8 or pool.prefixlen > 28:
    sys.exit(f"error: pool_base prefix length must be between /8 and /28 (got {pool})")
if pool_size < pool.prefixlen or pool_size > 28:
    sys.exit(f"error: pool_size must be between {pool.prefixlen} and 28 (got {pool_size})")

rfc1918 = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
]
if not any(pool.subnet_of(block) for block in rfc1918):
    sys.exit(f"error: pool_base {pool} must be inside RFC1918 private space")

docker0_default = ipaddress.IPv4Network("172.17.0.0/16")
if pool.overlaps(docker0_default):
    sys.exit(f"error: pool_base {pool} overlaps default host docker0 subnet {docker0_default}")

# Require readable /proc/net/route with valid header (fail safely if missing/unreadable).
route_path = "/proc/net/route"
try:
    with open(route_path, "r", encoding="utf-8") as fh:
        route_lines = fh.read().splitlines()
except OSError as exc:
    sys.exit(f"error: network preflight incomplete: unable to read {route_path}: {exc}")

header_seen = False
for line in route_lines:
    stripped = line.strip()
    if not stripped:
        continue
    if not header_seen:
        parts = stripped.split()
        if len(parts) < 8 or parts[0] != "Iface":
            sys.exit(f"error: network preflight incomplete: unexpected {route_path} header: {stripped!r}")
        header_seen = True
        continue
    parts = stripped.split()
    if len(parts) < 8:
        continue
    try:
        dest_le = int(parts[1], 16)
        mask_le = int(parts[7], 16)
    except ValueError:
        continue
    if dest_le == 0 and mask_le == 0:
        continue
    dest_ip = ipaddress.IPv4Address(struct.pack("<I", dest_le))
    mask_ip = ipaddress.IPv4Address(struct.pack("<I", mask_le))
    try:
        route_net = ipaddress.IPv4Network(f"{dest_ip}/{mask_ip}", strict=False)
    except ValueError:
        continue
    if pool.overlaps(route_net):
        sys.exit(f"error: pool_base {pool} conflicts with existing host route {route_net} ({parts[0]})")

if not header_seen:
    sys.exit(f"error: network preflight incomplete: {route_path} is empty")

# Require at least one parseable IPv4 interface address from `ip -4 -o addr show`.
iface_cidrs = []
for line in ip_addr_out.splitlines():
    parts = line.split()
    for i in range(len(parts) - 1):
        if parts[i] == "inet":
            try:
                iface_net = ipaddress.IPv4Interface(parts[i + 1]).network
            except ValueError:
                continue
            iface_cidrs.append(iface_net)
            if pool.overlaps(iface_net):
                sys.exit(f"error: pool_base {pool} conflicts with host interface address {iface_net}")

if not iface_cidrs:
    sys.exit("error: network preflight incomplete: 'ip -4 -o addr show' returned no parseable IPv4 addresses")
PY
}

check_conflicting_paths() {
  local p
  for p in \
    "${CTD_SOCK}" \
    "${DOCKER_SOCK}" \
    "${ETC_DIR}" \
    "/var/lib/encrypt-platform/containerd" \
    "${DOCKER_ROOT}"; do
    if [[ -L "$p" ]]; then
      echo "error: refusing symlink at isolated path: $p" >&2
      return 1
    fi
  done
  for p in "${CTD_SOCK}" "${DOCKER_SOCK}"; do
    if [[ -e "$p" && ! -S "$p" ]]; then
      echo "error: path exists and is not a Unix socket: $p" >&2
      return 1
    fi
  done
}
run_isolated_docker() {
  env -i PATH="${TRUSTED_PATH}" \
    HOME="${DOCKER_CFG}" DOCKER_CONFIG="${DOCKER_CFG}" DOCKER_HOST="unix://${DOCKER_SOCK}" \
    "${DOCKER_BIN}" --host "unix://${DOCKER_SOCK}" "$@"
}

cleanup_temp_builder() {
  local name="${TEMP_BUILDER_NAME:-}"
  if [[ -z "${name}" ]]; then
    return 0
  fi
  local rm_rc=0
  echo "Removing temporary Buildx builder: ${name}" >&2
  run_isolated_docker buildx rm --force "${name}" || rm_rc=$?
  if (( rm_rc != 0 )); then
    # Retain TEMP_BUILDER_NAME so rollback can retry cleanup before stopping dockerd.
    echo "error: failed to remove temporary Buildx builder '${name}' (exit ${rm_rc}); retaining state for retry. Inspect manually via: DOCKER_HOST=unix://${DOCKER_SOCK} DOCKER_CONFIG=${DOCKER_CFG} docker --host unix://${DOCKER_SOCK} buildx ls" >&2
    return "${rm_rc}"
  fi
  TEMP_BUILDER_NAME=""
  return 0
}

build_runtime_image() {
  if ! run_isolated_docker buildx version >/dev/null 2>&1; then
    echo "error: Docker Buildx plugin is required on the isolated Docker client to build ${IMAGE_TAG} while \"bridge\": \"none\" is set" >&2
    return 1
  fi

  local builder_name="encp-rtbuild-$$-$(date -u +%Y%m%d%H%M%S)"
  local build_rc=0
  local cleanup_rc=0

  # Record BEFORE calling create so partial registration still triggers cleanup.
  TEMP_BUILDER_NAME="${builder_name}"
  echo "Creating temporary isolated Buildx builder '${builder_name}' (driver=docker-container, network=host, allow-insecure-entitlement=network.host)..."
  run_isolated_docker buildx create \
    --name "${builder_name}" \
    --driver docker-container \
    --driver-opt network=host \
    --buildkitd-flags '--allow-insecure-entitlement network.host' \
    "unix://${DOCKER_SOCK}" || build_rc=$?
  if (( build_rc != 0 )); then
    cleanup_temp_builder || true
    return "${build_rc}"
  fi

  echo "Building shared trusted runtime image '${IMAGE_TAG}' via temporary builder '${builder_name}'..."
  run_isolated_docker buildx build \
    --builder "${builder_name}" \
    --progress=plain \
    --allow network.host \
    --network host \
    --load \
    -f "${REPO_ROOT}/packaging/docker/Dockerfile.laravel.template" \
    -t "${IMAGE_TAG}" \
    "${REPO_ROOT}/packaging/docker" || build_rc=$?
  if (( build_rc != 0 )); then
    cleanup_temp_builder || true
    return "${build_rc}"
  fi

  cleanup_temp_builder || cleanup_rc=$?
  if (( cleanup_rc != 0 )); then
    return "${cleanup_rc}"
  fi
  return 0
}

# Fail-closed check requiring a systemd unit to be verifiably inactive or failed.
# Refuses cleanup if the unit is active, transitioning, unreachable, or unknown.
require_unit_inactive() {
  local unit="$1"
  local context="$2"
  if [[ -z "${SYSTEMCTL_BIN:-}" || ! -x "${SYSTEMCTL_BIN}" ]]; then
    echo "error: refusing ${context} because systemctl binary is unavailable; cannot verify ${unit} is inactive." >&2
    return 1
  fi
  local state=""
  local rc=0
  state="$("${SYSTEMCTL_BIN}" is-active "${unit}" 2>&1)" || rc=$?
  state="$(printf '%s' "${state}" | tr -d '[:space:]')"
  if (( rc == 0 )); then
    echo "error: refusing ${context} because ${unit} is active (state=${state:-active})." >&2
    return 1
  fi
  if (( rc == 3 || rc == 4 )) && [[ "${state}" == "inactive" || "${state}" == "failed" ]]; then
    return 0
  fi
  echo "error: refusing ${context} because ${unit} state could not be verified as inactive (rc=${rc}, state=${state:-unknown})." >&2
  return 1
}

# Read-only check returning "no" (no known Docker chains/references), "yes" (at least one exists),
# or "unknown" (binary missing, inspection failed, or output unparseable) for a single firewall family.
snapshot_docker_firewall_family() {
  local family="$1"
  local bin="$2"
  if [[ "${family}" != "ipv4" && "${family}" != "ipv6" ]]; then
    echo "unknown"
    return 0
  fi
  if [[ -z "${bin}" || ! -x "${bin}" ]]; then
    echo "unknown"
    return 0
  fi
  "${PYTHON3_BIN}" - "${family}" "${bin}" <<'PY'
import shlex
import subprocess
import sys

family, bin_path = sys.argv[1:3]
table_chains = {
    "filter": {
        "DOCKER",
        "DOCKER-BRIDGE",
        "DOCKER-CT",
        "DOCKER-FORWARD",
        "DOCKER-INTERNAL",
        "DOCKER-USER",
        "DOCKER-ISOLATION-STAGE-1",
        "DOCKER-ISOLATION-STAGE-2",
    },
    "nat": {"DOCKER"},
}
found = False
for table, allowed in table_chains.items():
    try:
        proc = subprocess.run(
            [bin_path, "-w", "5", "-t", table, "-S"],
            capture_output=True,
            text=True,
        )
    except OSError:
        print("unknown")
        sys.exit(0)
    if proc.returncode != 0:
        err = (proc.stderr or "").lower()
        if "does not exist" in err or "no such file" in err or "incompatible" in err:
            continue
        print("unknown")
        sys.exit(0)
    for raw in proc.stdout.splitlines():
        line = " ".join(raw.split())
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            print("unknown")
            sys.exit(0)
        if not parts:
            continue
        if parts[0] == "-N" and len(parts) >= 2 and parts[1] in allowed:
            found = True
        elif parts[0] == "-A" and len(parts) >= 2:
            if parts[1] in allowed:
                found = True
            for i in range(len(parts) - 1):
                if parts[i] in ("-j", "-g") and parts[i + 1] in allowed:
                    found = True
print("yes" if found else "no")
PY
}

# Guarded, fail-closed cleanup of allowlisted Docker-owned chains and exact expected
# external and internal references for a single firewall family (IPv4 or IPv6).
# Validates ALL tables before any mutation, never flushes tables/chains, never uses raw nft,
# and never touches Tailscale chains/rules.
cleanup_docker_firewall_family() {
  local family="$1"
  local bin="$2"
  local pre_state="$3"

  if [[ "${family}" != "ipv4" && "${family}" != "ipv6" ]]; then
    echo "error: refusing firewall cleanup for unknown address family '${family}'." >&2
    return 1
  fi
  if [[ "${pre_state}" != "no" ]]; then
    echo "Skipping ${family} firewall cleanup (pre-start Docker chain state was '${pre_state}'; preserving pre-existing/unknown state)." >&2
    return 0
  fi
  if [[ -z "${bin}" || ! -x "${bin}" ]]; then
    echo "warning: ${family} firewall binary unavailable; skipping ${family} firewall cleanup." >&2
    return 1
  fi

  # Hard precondition: isolated dockerd, host docker.service, AND host docker.socket
  # must all be verifiably inactive (fail closed on active, transitioning, or unknown state).
  require_unit_inactive "${DOCKERD_UNIT_NAME}" "${family} firewall cleanup" || return 1
  require_unit_inactive "docker.service" "${family} firewall cleanup" || return 1
  require_unit_inactive "docker.socket" "${family} firewall cleanup" || return 1

  "${PYTHON3_BIN}" - "${family}" "${bin}" <<'PY'
import shlex
import subprocess
import sys

family, bin_path = sys.argv[1:3]

# Explicit dependency-safe deletion order after removing exact external & internal jumps.
# Primary Docker 29 filter chains come first; legacy isolation chains are included only as
# empty-only fallbacks with zero allowed references.
chain_delete_order = {
    "filter": [
        "DOCKER-USER",
        "DOCKER-BRIDGE",
        "DOCKER-INTERNAL",
        "DOCKER-CT",
        "DOCKER-FORWARD",
        "DOCKER",
        "DOCKER-ISOLATION-STAGE-1",
        "DOCKER-ISOLATION-STAGE-2",
    ],
    "nat": ["DOCKER"],
}

allowed_external_jumps = {
    "filter": {
        "-A FORWARD -j DOCKER-USER",
        "-A FORWARD -j DOCKER-FORWARD",
    },
    "nat": {
        "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
        "-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER",
    } if family == "ipv4" else {
        "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
        "-A OUTPUT -m addrtype --dst-type LOCAL -j DOCKER",
        "-A OUTPUT ! -d ::1/128 -m addrtype --dst-type LOCAL -j DOCKER",
    },
}

# Only DOCKER-FORWARD in filter has allowlisted internal references (Docker 29 topology).
# Every other Docker chain (including DOCKER-USER and nat DOCKER) must be strictly empty.
allowed_internal_jumps = {
    "filter": {
        "-A DOCKER-FORWARD -j DOCKER-CT",
        "-A DOCKER-FORWARD -j DOCKER-INTERNAL",
        "-A DOCKER-FORWARD -j DOCKER-BRIDGE",
    },
    "nat": set(),
}

# Phase 1: Read-only inspection and validation across ALL tables for this family.
# If ANY table fails inspection or contains ANY unexpected rule/reference, abort with ZERO mutations.
plans = []
refused = False

for table, ordered_chains in chain_delete_order.items():
    docker_chains = set(ordered_chains)
    try:
        proc = subprocess.run(
            [bin_path, "-w", "5", "-t", table, "-S"],
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        print(f"error: {family} {table} inspection failed ({bin_path}): {exc}", file=sys.stderr)
        refused = True
        continue

    if proc.returncode != 0:
        err = (proc.stderr or "").strip()
        low = err.lower()
        if "does not exist" in low or "no such file" in low or "incompatible" in low:
            continue
        print(f"error: {family} {table} inspection failed ({bin_path} -t {table} -S): {err}", file=sys.stderr)
        refused = True
        continue

    existing_chains = set()
    external_jumps = []
    internal_jumps = []
    seen_external = set()
    seen_internal = set()
    unexpected = []

    for raw in proc.stdout.splitlines():
        line = " ".join(raw.split())
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            unexpected.append(f"unparseable rule line: {line} ({exc})")
            continue
        if not parts:
            continue
        if parts[0] == "-N" and len(parts) >= 2:
            name = parts[1]
            if name.startswith("ts-"):
                continue
            if name in docker_chains:
                existing_chains.add(name)
            continue
        if parts[0] != "-A" or len(parts) < 2:
            continue

        parent = parts[1]
        targets = []
        for i in range(len(parts) - 1):
            if parts[i] in ("-j", "-g"):
                targets.append(parts[i + 1])

        in_docker_chain = parent in docker_chains
        refs_docker_target = any(t in docker_chains for t in targets)
        refs_ts = (
            parent.startswith("ts-")
            or any(t.startswith("ts-") for t in targets)
            or any("tailscale" in p.lower() for p in parts)
        )

        # Completely ignore unrelated Tailscale rules that do not touch Docker chains.
        if not in_docker_chain and not refs_docker_target:
            continue

        if refs_ts:
            unexpected.append(f"Tailscale-adjacent Docker reference preserved: {line}")
            continue

        if in_docker_chain:
            if line in allowed_internal_jumps[table]:
                if line in seen_internal:
                    unexpected.append(f"duplicate internal Docker reference in {parent}: {line}")
                else:
                    seen_internal.add(line)
                    internal_jumps.append(parts)
            else:
                unexpected.append(f"unexpected rule in Docker chain {parent}: {line}")
            continue

        # External rule (non-Docker parent chain) referencing a Docker-owned chain.
        if line in allowed_external_jumps[table]:
            if line in seen_external:
                unexpected.append(f"duplicate external Docker reference in {parent}: {line}")
            else:
                seen_external.add(line)
                external_jumps.append(parts)
        else:
            unexpected.append(f"unexpected Docker reference in {parent}: {line}")

    if unexpected:
        print(
            f"error: refusing {family} {table} firewall cleanup (fail-closed); manual inspection required:",
            file=sys.stderr,
        )
        for item in unexpected:
            print(f"  - {item}", file=sys.stderr)
        refused = True
        continue

    chains_to_delete = [c for c in ordered_chains if c in existing_chains]
    if external_jumps or internal_jumps or chains_to_delete:
        plans.append((table, external_jumps, internal_jumps, chains_to_delete))

if refused:
    sys.exit(1)

if not plans:
    sys.exit(0)

# Phase 2: Execute deletions strictly in order per table:
#   2a. exact external references (-D)
#   2b. exact internal Docker references (-D)
#   2c. verified-empty allowlisted Docker chains in dependency-safe order (-X)
# Never uses -F/--flush or raw nft commands.
errors = 0
for table, external_jumps, internal_jumps, chains_to_delete in plans:
    table_failed = False

    for parts in external_jumps:
        dproc = subprocess.run([bin_path, "-w", "5", "-t", table, "-D"] + parts[1:], capture_output=True, text=True)
        if dproc.returncode != 0:
            print(
                f"error: failed removing {family} {table} external jump {' '.join(parts[1:])}: {(dproc.stderr or '').strip()}",
                file=sys.stderr,
            )
            errors += 1
            table_failed = True

    if table_failed:
        continue

    for parts in internal_jumps:
        dproc = subprocess.run([bin_path, "-w", "5", "-t", table, "-D"] + parts[1:], capture_output=True, text=True)
        if dproc.returncode != 0:
            print(
                f"error: failed removing {family} {table} internal jump {' '.join(parts[1:])}: {(dproc.stderr or '').strip()}",
                file=sys.stderr,
            )
            errors += 1
            table_failed = True

    if table_failed:
        continue

    for chain in chains_to_delete:
        if chain.startswith("ts-"):
            continue
        xproc = subprocess.run([bin_path, "-w", "5", "-t", table, "-X", chain], capture_output=True, text=True)
        if xproc.returncode != 0:
            print(
                f"error: failed deleting empty {family} {table} chain {chain}: {(xproc.stderr or '').strip()}",
                file=sys.stderr,
            )
            errors += 1

sys.exit(1 if errors else 0)
PY
}
validate_image_tag "${IMAGE_TAG}"
validate_templates

if [[ "$MODE" == "print" ]]; then
  echo "Dry-run mode (--print-only). No files or services will be changed."
  echo "Detected binaries (trusted PATH only):"
  echo "  containerd : ${CONTAINERD_BIN:-MISSING}"
  echo "  dockerd    : ${DOCKERD_BIN:-MISSING}"
  echo "  docker     : ${DOCKER_BIN:-MISSING}"
  echo "  systemctl  : ${SYSTEMCTL_BIN:-MISSING}"
  echo "  install    : ${INSTALL_BIN:-MISSING}"
  echo "  python3    : ${PYTHON3_BIN:-MISSING}"
  echo "  ip         : ${IP_BIN:-MISSING (REQUIRED for --apply network preflight)}"
  echo "  iptables   : ${IPTABLES_BIN:-MISSING (optional; enables guarded IPv4 rollback cleanup)}"
  echo "  ip6tables  : ${IP6TABLES_BIN:-MISSING (optional; enables guarded IPv6 rollback cleanup)}"
  echo "Network isolation plan:"
  echo "  default bridge : disabled (\"bridge\": \"none\" — never creates/reuses docker0)"
  echo "  compose pool   : ${POOL_BASE} (/${POOL_SIZE} subnets)"
  echo "Existing Encrypt Platform state:"
  for path in "${CTD_UNIT_PATH}" "${DOCKERD_UNIT_PATH}" "${CTD_CFG_PATH}" "${DOCKERD_CFG_PATH}"; do
    if [[ -e "$path" ]]; then
      echo "  present : $path"
    else
      echo "  absent  : $path"
    fi
  done
  echo "Planned actions with --apply (upgrade=${UPGRADE}):"
  echo "  1. Validate binaries, templates, JSON, paths, and host route/interface subnet conflicts"
  echo "  2. Create isolated dirs (0700): ${ETC_DIR}, /var/lib/encrypt-platform/{containerd,dockerd}, /run/encrypt-platform/{containerd-state,docker-exec,docker-config}"
  echo "  3. Install ${CTD_CFG_PATH} and ${DOCKERD_CFG_PATH} (0600, ONLY if absent; existing configs preserved)"
  echo "  4. Install ${CTD_UNIT_PATH} and ${DOCKERD_UNIT_PATH} (refuses overwrite unless --upgrade; backups written under ${BACKUP_ROOT})"
  echo "  5. Run systemctl daemon-reload and enable --now ONLY encrypt-platform-containerd & encrypt-platform-dockerd"
  echo "  6. Verify isolated daemon reports DockerRootDir == ${DOCKER_ROOT}"
  if [[ "$BUILD_IMAGE" == "yes" ]]; then
    echo "  7. Build shared non-root runtime image ${IMAGE_TAG} using a temporary Buildx docker-container builder (scoped network.host entitlement; removed after build)"
  fi
  echo "Host system docker.service, containerd.service, Tailscale, swap, and sysctl will NOT be modified."
  echo "Firewall disclosure: Encrypt Platform does not directly edit firewall rules or touch Tailscale. Docker bridge networking may create host firewall/NAT rules when the isolated daemon starts or creates networks."
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: --apply must be run as root" >&2
  exit 1
fi

for pair in \
  "containerd:${CONTAINERD_BIN}" \
  "dockerd:${DOCKERD_BIN}" \
  "docker:${DOCKER_BIN}" \
  "systemctl:${SYSTEMCTL_BIN}" \
  "install:${INSTALL_BIN}" \
  "python3:${PYTHON3_BIN}" \
  "ip:${IP_BIN}"; do
  name="${pair%%:*}"
  path="${pair#*:}"
  if [[ -z "$path" || ! -x "$path" ]]; then
    echo "error: required trusted binary '${name}' not found in ${TRUSTED_PATH}" >&2
    exit 1
  fi
done

check_conflicting_paths
validate_network_and_json

# Detect existing units and refuse overwriting them unless --upgrade is explicitly requested.
UNITS_EXIST="no"
if [[ -e "${CTD_UNIT_PATH}" || -e "${DOCKERD_UNIT_PATH}" ]]; then
  UNITS_EXIST="yes"
  if [[ "${UPGRADE}" != "yes" ]]; then
    echo "error: existing Encrypt Platform systemd unit(s) detected. Refusing to overwrite without --upgrade." >&2
    [[ -e "${CTD_UNIT_PATH}" ]] && echo "  found: ${CTD_UNIT_PATH}" >&2
    [[ -e "${DOCKERD_UNIT_PATH}" ]] && echo "  found: ${DOCKERD_UNIT_PATH}" >&2
    exit 1
  fi
fi

# Capture pre-existing service states so rollback NEVER stops/disables pre-existing services.
PRE_CTD_ACTIVE="no"
PRE_DOCKERD_ACTIVE="no"
PRE_CTD_ENABLED="no"
PRE_DOCKERD_ENABLED="no"
"${SYSTEMCTL_BIN}" is-active --quiet "${CTD_UNIT_NAME}" 2>/dev/null && PRE_CTD_ACTIVE="yes"
"${SYSTEMCTL_BIN}" is-active --quiet "${DOCKERD_UNIT_NAME}" 2>/dev/null && PRE_DOCKERD_ACTIVE="yes"
"${SYSTEMCTL_BIN}" is-enabled --quiet "${CTD_UNIT_NAME}" 2>/dev/null && PRE_CTD_ENABLED="yes"
"${SYSTEMCTL_BIN}" is-enabled --quiet "${DOCKERD_UNIT_NAME}" 2>/dev/null && PRE_DOCKERD_ENABLED="yes"

PRE_IPT4_HAS_DOCKER_CHAINS="$(snapshot_docker_firewall_family ipv4 "${IPTABLES_BIN}")"
PRE_IPT6_HAS_DOCKER_CHAINS="$(snapshot_docker_firewall_family ipv6 "${IP6TABLES_BIN}")"

# Rollback tracking (scoped strictly to actions attempted/created by THIS invocation).
# Attempt flags are set BEFORE invoking systemctl or replacing unit files so partial
# failures returning non-zero are still rolled back accurately.
CREATED_FILES=()
CREATED_DIRS=()
BACKUP_DIR=""
BACKUP_COPIES=()
TEMP_BUILDER_NAME=""
DID_DAEMON_RELOAD="no"
CTD_UNIT_REPLACED="no"
DOCKERD_UNIT_REPLACED="no"
CTD_ENABLE_ATTEMPTED="no"
CTD_START_ATTEMPTED="no"
CTD_RESTART_ATTEMPTED="no"
DOCKERD_ENABLE_ATTEMPTED="no"
DOCKERD_START_ATTEMPTED="no"
DOCKERD_RESTART_ATTEMPTED="no"
INSTALL_COMPLETE="no"
ROLLBACK_DONE="no"
ROLLBACK_ERRORS=0

rollback() {
  local exit_code=$?
  if [[ "${INSTALL_COMPLETE}" == "yes" || "${exit_code}" -eq 0 || "${ROLLBACK_DONE}" == "yes" ]]; then
    return "${exit_code}"
  fi
  ROLLBACK_DONE="yes"
  ROLLBACK_ERRORS=0

  record_rb_err() {
    ROLLBACK_ERRORS=$((ROLLBACK_ERRORS + 1))
    echo "error during rollback: $1" >&2
  }

  echo "Installation failed (exit ${exit_code}); rolling back changes attempted by this run only..." >&2

  # Remove any temporary Buildx builder before stopping the isolated Docker daemon.
  if [[ -n "${TEMP_BUILDER_NAME:-}" ]]; then
    if ! cleanup_temp_builder; then
      record_rb_err "failed to remove temporary Buildx builder '${TEMP_BUILDER_NAME}'"
    fi
  fi

  # Stop ONLY previously inactive services whose start was attempted (reverse dependency order).
  if [[ "${PRE_DOCKERD_ACTIVE}" != "yes" && "${DOCKERD_START_ATTEMPTED}" == "yes" ]]; then
    if ! "${SYSTEMCTL_BIN}" stop "${DOCKERD_UNIT_NAME}"; then
      record_rb_err "failed to stop ${DOCKERD_UNIT_NAME}"
    else
      # Guarded IPv4 & IPv6 cleanup of allowlisted Docker-owned chains/references created by THIS run only.
      # Pre-state "yes" or "unknown" logs a skip message and preserves existing firewall state.
      if ! cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "${PRE_IPT4_HAS_DOCKER_CHAINS:-unknown}"; then
        record_rb_err "IPv4 Docker firewall cleanup incomplete or refused (fail-closed)"
      fi
      if ! cleanup_docker_firewall_family ipv6 "${IP6TABLES_BIN}" "${PRE_IPT6_HAS_DOCKER_CHAINS:-unknown}"; then
        record_rb_err "IPv6 Docker firewall cleanup incomplete or refused (fail-closed)"
      fi
    fi
  fi
  # Disable ONLY previously disabled services whose enable was attempted.
  if [[ "${PRE_DOCKERD_ENABLED}" != "yes" && "${DOCKERD_ENABLE_ATTEMPTED}" == "yes" ]]; then
    if ! "${SYSTEMCTL_BIN}" disable "${DOCKERD_UNIT_NAME}"; then
      record_rb_err "failed to disable ${DOCKERD_UNIT_NAME}"
    fi
  fi
  if [[ "${PRE_CTD_ACTIVE}" != "yes" && "${CTD_START_ATTEMPTED}" == "yes" ]]; then
    if ! "${SYSTEMCTL_BIN}" stop "${CTD_UNIT_NAME}"; then
      record_rb_err "failed to stop ${CTD_UNIT_NAME}"
    fi
  fi
  if [[ "${PRE_CTD_ENABLED}" != "yes" && "${CTD_ENABLE_ATTEMPTED}" == "yes" ]]; then
    if ! "${SYSTEMCTL_BIN}" disable "${CTD_UNIT_NAME}"; then
      record_rb_err "failed to disable ${CTD_UNIT_NAME}"
    fi
  fi

  # Restore backed-up systemd units before daemon-reload.
  local entry src dst
  for entry in "${BACKUP_COPIES[@]}"; do
    src="${entry%%::*}"
    dst="${entry#*::}"
    if [[ ! -f "$src" ]]; then
      record_rb_err "backup file missing for restore: ${src} -> ${dst}"
      continue
    fi
    if ! cp -p "$src" "$dst"; then
      record_rb_err "failed to restore unit backup ${src} -> ${dst}"
    fi
  done

  # Remove only files newly created by this run.
  local f
  for f in "${CREATED_FILES[@]}"; do
    if [[ -e "$f" || -L "$f" ]]; then
      if ! rm -f "$f"; then
        record_rb_err "failed to remove created file ${f}"
      fi
    fi
  done

  # Reload systemd if daemon-reload was attempted or unit files were modified.
  if [[ "${DID_DAEMON_RELOAD}" == "yes" || "${CTD_UNIT_REPLACED}" == "yes" || "${DOCKERD_UNIT_REPLACED}" == "yes" ]]; then
    if ! "${SYSTEMCTL_BIN}" daemon-reload; then
      record_rb_err "systemctl daemon-reload failed during rollback"
    fi
  fi

  # Restart ONLY previously active services whose unit was replaced or restarted during this run
  # (dependency order: containerd before dockerd).
  if [[ "${PRE_CTD_ACTIVE}" == "yes" && ( "${CTD_UNIT_REPLACED}" == "yes" || "${CTD_RESTART_ATTEMPTED}" == "yes" ) ]]; then
    if ! "${SYSTEMCTL_BIN}" restart "${CTD_UNIT_NAME}"; then
      record_rb_err "failed to restart previously active ${CTD_UNIT_NAME}"
    fi
  fi
  if [[ "${PRE_DOCKERD_ACTIVE}" == "yes" && ( "${DOCKERD_UNIT_REPLACED}" == "yes" || "${DOCKERD_RESTART_ATTEMPTED}" == "yes" ) ]]; then
    if ! "${SYSTEMCTL_BIN}" restart "${DOCKERD_UNIT_NAME}"; then
      record_rb_err "failed to restart previously active ${DOCKERD_UNIT_NAME}"
    fi
  fi

  # Remove only empty directories newly created by this run (backups are never tracked in CREATED_DIRS).
  local idx
  for (( idx=${#CREATED_DIRS[@]}-1 ; idx>=0 ; idx-- )); do
    if [[ -d "${CREATED_DIRS[$idx]}" ]]; then
      rmdir "${CREATED_DIRS[$idx]}" 2>/dev/null || true
    fi
  done

  if [[ "${ROLLBACK_ERRORS}" -gt 0 ]]; then
    echo "CRITICAL: rollback finished with ${ROLLBACK_ERRORS} error(s). Inspect unit files, backups (${BACKUP_DIR:-none}), and isolated service status manually." >&2
  else
    echo "Rollback complete. Timestamped backups (${BACKUP_DIR:-none}), operator configs, pre-existing data directories, host Docker/containerd, swap, and sysctl were preserved." >&2
  fi
  return "${exit_code}"
}
trap rollback EXIT

make_dir_tracked() {
  local d="$1"
  if [[ ! -d "$d" ]]; then
    "${INSTALL_BIN}" -d -m 0700 "$d"
    CREATED_DIRS+=("$d")
  fi
}

echo "Firewall disclosure: Encrypt Platform does not directly edit firewall configuration. Docker bridge networking may create host firewall/NAT rules when the isolated daemon starts or creates networks."

for d in \
  "${ETC_DIR}" \
  "/var/lib/encrypt-platform" \
  "/var/lib/encrypt-platform/containerd" \
  "${DOCKER_ROOT}" \
  "/run/encrypt-platform" \
  "/run/encrypt-platform/containerd-state" \
  "/run/encrypt-platform/docker-exec" \
  "${DOCKER_CFG}"; do
  make_dir_tracked "$d"
done

# Create timestamped backup before replacing existing systemd units under --upgrade.
# Intentionally NOT tracked in CREATED_DIRS so backups are always preserved on rollback.
if [[ "${UNITS_EXIST}" == "yes" ]]; then
  TS="$(date -u +%Y%m%dT%H%M%SZ)"
  BACKUP_DIR="${BACKUP_ROOT}/${TS}"
  "${INSTALL_BIN}" -d -m 0700 "${BACKUP_ROOT}" "${BACKUP_DIR}"
  for src in "${CTD_UNIT_PATH}" "${DOCKERD_UNIT_PATH}" "${CTD_CFG_PATH}" "${DOCKERD_CFG_PATH}"; do
    if [[ -f "$src" ]]; then
      cp -p "$src" "${BACKUP_DIR}/$(basename "$src")"
      if [[ "$src" == "${CTD_UNIT_PATH}" || "$src" == "${DOCKERD_UNIT_PATH}" ]]; then
        BACKUP_COPIES+=("${BACKUP_DIR}/$(basename "$src")::${src}")
      fi
    fi
  done
  echo "Backed up existing configuration/units to ${BACKUP_DIR}"
fi

# Never overwrite operator-managed containerd.toml or dockerd.json silently.
if [[ ! -f "${CTD_CFG_PATH}" ]]; then
  "${INSTALL_BIN}" -m 0600 "${REPO_ROOT}/deployment/ubuntu/containerd.toml.example" "${CTD_CFG_PATH}"
  CREATED_FILES+=("${CTD_CFG_PATH}")
else
  echo "Preserving existing operator-managed ${CTD_CFG_PATH}"
fi

if [[ ! -f "${DOCKERD_CFG_PATH}" ]]; then
  "${PYTHON3_BIN}" - "${REPO_ROOT}/deployment/ubuntu/dockerd.json.example" "${DOCKERD_CFG_PATH}" "${POOL_BASE}" "${POOL_SIZE}" <<'PY'
import json
import sys

src, dst, pool_base, pool_size = sys.argv[1:5]
with open(src, "r", encoding="utf-8") as fh:
    data = json.load(fh)
data["bridge"] = "none"
data["default-address-pools"] = [{"base": pool_base, "size": int(pool_size)}]
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
PY
  chmod 0600 "${DOCKERD_CFG_PATH}"
  CREATED_FILES+=("${DOCKERD_CFG_PATH}")
else
  echo "Preserving existing operator-managed ${DOCKERD_CFG_PATH}"
fi

# Install systemd units (safe binary-path substitution via escaped sed replacement).
escape_sed() {
  printf '%s' "$1" | sed 's/[&|\\]/\\&/g'
}
CTD_BIN_ESC="$(escape_sed "${CONTAINERD_BIN}")"
DOCKERD_BIN_ESC="$(escape_sed "${DOCKERD_BIN}")"

if [[ ! -e "${CTD_UNIT_PATH}" ]]; then
  CREATED_FILES+=("${CTD_UNIT_PATH}")
else
  CTD_UNIT_REPLACED="yes"
fi
if [[ ! -e "${DOCKERD_UNIT_PATH}" ]]; then
  CREATED_FILES+=("${DOCKERD_UNIT_PATH}")
else
  DOCKERD_UNIT_REPLACED="yes"
fi

sed "s|/usr/bin/containerd|${CTD_BIN_ESC}|g" \
  "${REPO_ROOT}/deployment/systemd/${CTD_UNIT_NAME}.example" \
  > "${CTD_UNIT_PATH}"
sed "s|/usr/bin/dockerd|${DOCKERD_BIN_ESC}|g" \
  "${REPO_ROOT}/deployment/systemd/${DOCKERD_UNIT_NAME}.example" \
  > "${DOCKERD_UNIT_PATH}"
chmod 0644 "${CTD_UNIT_PATH}" "${DOCKERD_UNIT_PATH}"

DID_DAEMON_RELOAD="yes"
"${SYSTEMCTL_BIN}" daemon-reload

if [[ "${PRE_CTD_ENABLED}" != "yes" ]]; then
  CTD_ENABLE_ATTEMPTED="yes"
  "${SYSTEMCTL_BIN}" enable "${CTD_UNIT_NAME}"
fi
if [[ "${PRE_CTD_ACTIVE}" != "yes" ]]; then
  CTD_START_ATTEMPTED="yes"
  "${SYSTEMCTL_BIN}" start "${CTD_UNIT_NAME}"
elif [[ "${UPGRADE}" == "yes" ]]; then
  CTD_RESTART_ATTEMPTED="yes"
  "${SYSTEMCTL_BIN}" restart "${CTD_UNIT_NAME}"
fi

if [[ "${PRE_DOCKERD_ENABLED}" != "yes" ]]; then
  DOCKERD_ENABLE_ATTEMPTED="yes"
  "${SYSTEMCTL_BIN}" enable "${DOCKERD_UNIT_NAME}"
fi
if [[ "${PRE_DOCKERD_ACTIVE}" != "yes" ]]; then
  DOCKERD_START_ATTEMPTED="yes"
  "${SYSTEMCTL_BIN}" start "${DOCKERD_UNIT_NAME}"
elif [[ "${UPGRADE}" == "yes" ]]; then
  DOCKERD_RESTART_ATTEMPTED="yes"
  "${SYSTEMCTL_BIN}" restart "${DOCKERD_UNIT_NAME}"
fi

# Verify isolated daemon reports the expected data root strictly via sanitized env.
ACTUAL_ROOT="$(run_isolated_docker info --format '{{.DockerRootDir}}')"

if [[ "${ACTUAL_ROOT}" != "${DOCKER_ROOT}" ]]; then
  echo "error: isolation check failed; daemon reported '${ACTUAL_ROOT}', expected '${DOCKER_ROOT}'" >&2
  exit 1
fi

echo "Isolated Docker daemon verified (DockerRootDir=${ACTUAL_ROOT})."

if [[ "$BUILD_IMAGE" == "yes" ]]; then
  build_runtime_image
  echo "Built shared non-root runtime image: ${IMAGE_TAG}"
fi

INSTALL_COMPLETE="yes"
trap - EXIT
echo "Done. Existing host Docker/containerd, Tailscale, swap, and sysctl were NOT modified."
echo "Note: Encrypt Platform does not directly edit firewall rules or touch Tailscale. Docker bridge networking may have created host firewall/NAT rules for Compose networks."
echo "Next step: run 'encrypt_platform doctor' to verify full readiness."
