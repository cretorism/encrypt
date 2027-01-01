#!/usr/bin/env bash
# Safe mocked-command harness for install-isolated-runtime.sh:
# - rollback() lifecycle & idempotency
# - isolated temporary Buildx builder lifecycle & exit-code preservation
# - guarded, fail-closed IPv4/IPv6 Docker firewall snapshot & cleanup (Tailscale-safe)
# Requires NO root, NO real systemd, NO Docker, and makes NO changes outside a temp dir.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER="${SCRIPT_DIR}/install-isolated-runtime.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

EXTRACTED_FN="${WORK}/extracted.sh"
python3 - "${INSTALLER}" "${EXTRACTED_FN}" <<'PY'
import re
import sys

src, dst = sys.argv[1:3]
targets = [
    "run_isolated_docker() {",
    "cleanup_temp_builder() {",
    "build_runtime_image() {",
    "snapshot_docker_firewall_family() {",
    "cleanup_docker_firewall_family() {",
    "rollback() {",
]
with open(src, "r", encoding="utf-8") as fh:
    lines = fh.readlines()

heredoc_re = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")

found = {}
for header in targets:
    buf = []
    in_fn = False
    heredoc_end = None
    for line in lines:
        if line.startswith(header):
            in_fn = True
        if in_fn:
            buf.append(line)
            stripped = line.rstrip("\r\n")
            if heredoc_end is not None:
                if stripped == heredoc_end:
                    heredoc_end = None
                continue
            m = heredoc_re.search(stripped)
            if m:
                heredoc_end = m.group(1)
                continue
            if stripped == "}":
                break
    if not buf or not buf[0].startswith(header) or buf[-1].rstrip("\r\n") != "}":
        sys.exit(f"error: could not extract {header!r} from {src}")
    found[header] = buf

with open(dst, "w", encoding="utf-8") as fh:
    for header in targets:
        fh.writelines(found[header])
        fh.write("\n")
PY

MOCK_BIN="${WORK}/mock-bin"
mkdir -p "${MOCK_BIN}"

cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >> "${MOCK_LOG}"
if [[ "$1" == "is-active" ]]; then
  unit="${@: -1}"
  if [[ -n "${ACTIVE_UNITS:-}" && ",${ACTIVE_UNITS}," == *",${unit},"* ]]; then
    exit 0
  fi
  exit 3
fi
if [[ -n "${FAIL_SYSTEMCTL_MATCH:-}" && "$*" == *"${FAIL_SYSTEMCTL_MATCH}"* ]]; then
  echo "mock systemctl failure: $*" >&2
  exit 1
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/systemctl"

cat > "${MOCK_BIN}/iptables-nft" <<'EOF'
#!/usr/bin/env bash
echo "iptables-nft $*" >> "${MOCK_IPT4_LOG}"
table=""
mode=""
for ((i=1; i<=$#; i++)); do
  arg="${!i}"
  if [[ "$arg" == "-t" ]]; then
    next=$((i+1))
    table="${!next}"
  elif [[ "$arg" == "-S" ]]; then
    mode="show"
  elif [[ "$arg" == "-D" || "$arg" == "-X" ]]; then
    mode="mutate"
  fi
done
if [[ "$mode" == "show" ]]; then
  fixture="${IPT4_FIXTURE_DIR}/${table}.rules"
  if [[ -f "${fixture}" ]]; then
    cat "${fixture}"
    exit 0
  fi
  if [[ -f "${IPT4_FIXTURE_DIR}/${table}.err" ]]; then
    cat "${IPT4_FIXTURE_DIR}/${table}.err" >&2
    exit 1
  fi
  exit 0
fi
if [[ -n "${FAIL_IPT4_MATCH:-}" && "$*" == *"${FAIL_IPT4_MATCH}"* ]]; then
  echo "mock iptables-nft failure" >&2
  exit 1
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/iptables-nft"

cat > "${MOCK_BIN}/ip6tables-nft" <<'EOF'
#!/usr/bin/env bash
echo "ip6tables-nft $*" >> "${MOCK_IPT6_LOG}"
table=""
mode=""
for ((i=1; i<=$#; i++)); do
  arg="${!i}"
  if [[ "$arg" == "-t" ]]; then
    next=$((i+1))
    table="${!next}"
  elif [[ "$arg" == "-S" ]]; then
    mode="show"
  elif [[ "$arg" == "-D" || "$arg" == "-X" ]]; then
    mode="mutate"
  fi
done
if [[ "$mode" == "show" ]]; then
  fixture="${IPT6_FIXTURE_DIR}/${table}.rules"
  if [[ -f "${fixture}" ]]; then
    cat "${fixture}"
    exit 0
  fi
  if [[ -f "${IPT6_FIXTURE_DIR}/${table}.err" ]]; then
    cat "${IPT6_FIXTURE_DIR}/${table}.err" >&2
    exit 1
  fi
  exit 0
fi
if [[ -n "${FAIL_IPT6_MATCH:-}" && "$*" == *"${FAIL_IPT6_MATCH}"* ]]; then
  echo "mock ip6tables-nft failure" >&2
  exit 1
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/ip6tables-nft"

assert_eq() {
  local label="$1" got="$2" want="$3"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL [${label}]: got='${got}' want='${want}'" >&2
    exit 1
  fi
}

assert_file_contains() {
  local label="$1" file="$2" needle="$3"
  if ! grep -Fq -- "$needle" "$file"; then
    echo "FAIL [${label}]: ${file} missing '${needle}'" >&2
    cat "$file" >&2
    exit 1
  fi
}

assert_file_not_contains() {
  local label="$1" file="$2" needle="$3"
  if grep -Fq -- "$needle" "$file"; then
    echo "FAIL [${label}]: ${file} unexpectedly contains '${needle}'" >&2
    cat "$file" >&2
    exit 1
  fi
}

run_case() {
  local name="$1"
  shift
  local case_dir="${WORK}/${name}"
  mkdir -p "${case_dir}/ipt4" "${case_dir}/ipt6"
  echo "--- Running harness case: ${name} ---"
  MOCK_LOG="${case_dir}/systemctl.log"
  MOCK_DOCKER_LOG="${case_dir}/docker.log"
  MOCK_IPT4_LOG="${case_dir}/ipt4.log"
  MOCK_IPT6_LOG="${case_dir}/ipt6.log"
  STDERR_LOG="${case_dir}/stderr.log"
  IPT4_FIXTURE_DIR="${case_dir}/ipt4"
  IPT6_FIXTURE_DIR="${case_dir}/ipt6"
  : > "${MOCK_LOG}"
  : > "${MOCK_DOCKER_LOG}"
  : > "${MOCK_IPT4_LOG}"
  : > "${MOCK_IPT6_LOG}"
  : > "${STDERR_LOG}"
  local case_mock_bin="${case_dir}/mock-bin"
  mkdir -p "${case_mock_bin}"
  cat > "${case_mock_bin}/docker" <<EOF
#!/usr/bin/env bash
log_file='${MOCK_DOCKER_LOG}'
fault_file='${case_dir}/docker.fault'
echo "docker ENV[DOCKER_HOST=\${DOCKER_HOST:-}|DOCKER_CONFIG=\${DOCKER_CONFIG:-}|HOME=\${HOME:-}|DOCKER_CONTEXT=\${DOCKER_CONTEXT:-}] ARGS[\$*]" >> "\${log_file}"
if [[ -f "\${fault_file}" ]]; then
  # shellcheck source=/dev/null
  source "\${fault_file}"
  if [[ -n "\${FAIL_DOCKER_MATCH:-}" && "\$*" == *"\${FAIL_DOCKER_MATCH}"* ]]; then
    echo "mock docker failure: \$*" >&2
    exit "\${FAIL_DOCKER_EXIT:-1}"
  fi
fi
if [[ "\$*" == *"buildx version"* ]]; then
  echo "github.com/docker/buildx v0.30.1"
fi
exit 0
EOF
  chmod +x "${case_mock_bin}/docker"
  (
    set -euo pipefail
    export MOCK_LOG MOCK_DOCKER_LOG MOCK_IPT4_LOG MOCK_IPT6_LOG IPT4_FIXTURE_DIR IPT6_FIXTURE_DIR
    export CASE_DIR="${case_dir}"
    export TRUSTED_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    export SYSTEMCTL_BIN="${MOCK_BIN}/systemctl"
    export DOCKER_BIN="${case_mock_bin}/docker"
    export PYTHON3_BIN="$(command -v python3)"
    export IPTABLES_BIN="${MOCK_BIN}/iptables-nft"
    export IP6TABLES_BIN="${MOCK_BIN}/ip6tables-nft"
    export DOCKER_SOCK="/run/encrypt-platform/docker.sock"
    export DOCKER_CFG="/run/encrypt-platform/docker-config"
    export REPO_ROOT="${SCRIPT_DIR}/../.."
    export IMAGE_TAG="encrypt-platform/php-runtime:8.3-v1"
    export CTD_UNIT_NAME="encrypt-platform-containerd.service"
    export DOCKERD_UNIT_NAME="encrypt-platform-dockerd.service"
    export INSTALL_COMPLETE="no"
    export ROLLBACK_DONE="no"
    export ROLLBACK_ERRORS=0
    export TEMP_BUILDER_NAME=""
    export DID_DAEMON_RELOAD="no"
    export CTD_UNIT_REPLACED="no"
    export DOCKERD_UNIT_REPLACED="no"
    export CTD_ENABLE_ATTEMPTED="no"
    export CTD_START_ATTEMPTED="no"
    export CTD_RESTART_ATTEMPTED="no"
    export DOCKERD_ENABLE_ATTEMPTED="no"
    export DOCKERD_START_ATTEMPTED="no"
    export DOCKERD_RESTART_ATTEMPTED="no"
    export PRE_CTD_ACTIVE="no"
    export PRE_CTD_ENABLED="no"
    export PRE_DOCKERD_ACTIVE="no"
    export PRE_DOCKERD_ENABLED="no"
    export PRE_IPT4_HAS_DOCKER_CHAINS="unknown"
    export PRE_IPT6_HAS_DOCKER_CHAINS="unknown"
    export BACKUP_DIR=""
    CREATED_FILES=()
    CREATED_DIRS=()
    BACKUP_COPIES=()
    # shellcheck source=/dev/null
    source "${EXTRACTED_FN}"
    "$@"
  )
  echo "PASS [${name}]"
}

write_empty_docker_and_ts_v4() {
  local dir="$1"
  cat > "${dir}/filter.rules" <<'EOF'
-P INPUT ACCEPT
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-N DOCKER-BRIDGE
-N DOCKER-CT
-N DOCKER-FORWARD
-N DOCKER-INTERNAL
-N DOCKER-USER
-N ts-forward
-N ts-input
-A INPUT -j ts-input
-A FORWARD -j ts-forward
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A ts-forward -i tailscale0 -j ACCEPT
-A ts-input -i tailscale0 -j ACCEPT
EOF
  cat > "${dir}/nat.rules" <<'EOF'
-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N DOCKER
-N ts-postrouting
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -j ts-postrouting
EOF
}

write_empty_docker_and_ts_v6() {
  local dir="$1"
  cat > "${dir}/filter.rules" <<'EOF'
-P INPUT ACCEPT
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-N DOCKER-BRIDGE
-N DOCKER-CT
-N DOCKER-FORWARD
-N DOCKER-INTERNAL
-N DOCKER-USER
-N ts-forward
-N ts-input
-A INPUT -j ts-input
-A FORWARD -j ts-forward
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A ts-forward -i tailscale0 -j ACCEPT
-A ts-input -i tailscale0 -j ACCEPT
EOF
  cat > "${dir}/nat.rules" <<'EOF'
-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N DOCKER
-N ts-postrouting
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -j ts-postrouting
EOF
}

# Case 1: Fresh install fails after partial enable/start of containerd.
case_fresh_partial_ctd() {
  local d="${WORK}/fresh_partial_ctd"
  local f="${d}/containerd.unit"
  local sub="${d}/empty_new_dir"
  mkdir -p "${sub}"
  touch "${f}"
  CREATED_FILES=("${f}")
  CREATED_DIRS=("${sub}")
  DID_DAEMON_RELOAD="yes"
  CTD_ENABLE_ATTEMPTED="yes"
  CTD_START_ATTEMPTED="yes"
  (exit 1) || rollback 2>"${STDERR_LOG}" || true

  assert_file_contains "c1 stop ctd" "${MOCK_LOG}" "systemctl stop encrypt-platform-containerd.service"
  assert_file_contains "c1 disable ctd" "${MOCK_LOG}" "systemctl disable encrypt-platform-containerd.service"
  assert_file_contains "c1 reload" "${MOCK_LOG}" "systemctl daemon-reload"
  assert_file_not_contains "c1 no dockerd stop" "${MOCK_LOG}" "stop encrypt-platform-dockerd.service"
  assert_file_not_contains "c1 no host docker" "${MOCK_LOG}" " docker.service"
  [[ ! -e "${f}" ]] || { echo "FAIL [c1]: created file not removed" >&2; exit 1; }
  [[ ! -e "${sub}" ]] || { echo "FAIL [c1]: empty created dir not removed" >&2; exit 1; }
  assert_file_contains "c1 clean msg" "${STDERR_LOG}" "Rollback complete."
}

# Case 2: Fresh install fails after dockerd start attempt returns non-zero (reverse order stop/disable).
case_fresh_partial_dockerd() {
  CTD_ENABLE_ATTEMPTED="yes"
  CTD_START_ATTEMPTED="yes"
  DOCKERD_ENABLE_ATTEMPTED="yes"
  DOCKERD_START_ATTEMPTED="yes"
  DID_DAEMON_RELOAD="yes"
  (exit 1) || rollback 2>"${STDERR_LOG}" || true

  local got
  got="$(tr '\n' '|' < "${MOCK_LOG}")"
  assert_eq "c2 reverse order" "$got" \
    "systemctl stop encrypt-platform-dockerd.service|systemctl disable encrypt-platform-dockerd.service|systemctl stop encrypt-platform-containerd.service|systemctl disable encrypt-platform-containerd.service|systemctl daemon-reload|"
  assert_file_contains "c2 clean msg" "${STDERR_LOG}" "Rollback complete."
}

# Case 3: Upgrade failure after replacing units and restarting active containerd + dockerd.
case_upgrade_active_both() {
  local d="${WORK}/upgrade_active_both"
  local bk="${d}/backup"
  mkdir -p "${bk}"
  echo "old-ctd" > "${bk}/ctd.service"
  echo "old-dockerd" > "${bk}/dockerd.service"
  echo "new-ctd" > "${d}/ctd.service"
  echo "new-dockerd" > "${d}/dockerd.service"
  echo "operator-cfg" > "${d}/dockerd.json"

  PRE_CTD_ACTIVE="yes"
  PRE_CTD_ENABLED="yes"
  PRE_DOCKERD_ACTIVE="yes"
  PRE_DOCKERD_ENABLED="yes"
  BACKUP_DIR="${bk}"
  BACKUP_COPIES=("${bk}/ctd.service::${d}/ctd.service" "${bk}/dockerd.service::${d}/dockerd.service")
  CTD_UNIT_REPLACED="yes"
  DOCKERD_UNIT_REPLACED="yes"
  CTD_RESTART_ATTEMPTED="yes"
  DOCKERD_RESTART_ATTEMPTED="yes"
  DID_DAEMON_RELOAD="yes"

  (exit 1) || rollback 2>"${STDERR_LOG}" || true

  assert_eq "c3 ctd restored" "$(cat "${d}/ctd.service")" "old-ctd"
  assert_eq "c3 dockerd restored" "$(cat "${d}/dockerd.service")" "old-dockerd"
  assert_eq "c3 backup preserved" "$(cat "${bk}/ctd.service")" "old-ctd"
  assert_eq "c3 operator cfg preserved" "$(cat "${d}/dockerd.json")" "operator-cfg"
  assert_file_not_contains "c3 never stop" "${MOCK_LOG}" "systemctl stop"
  assert_file_not_contains "c3 never disable" "${MOCK_LOG}" "systemctl disable"
  assert_eq "c3 reload then restart order" "$(tr '\n' '|' < "${MOCK_LOG}")" \
    "systemctl daemon-reload|systemctl restart encrypt-platform-containerd.service|systemctl restart encrypt-platform-dockerd.service|"
}

# Case 4: Upgrade failure with mixed pre-existing states.
case_upgrade_mixed_state() {
  local d="${WORK}/upgrade_mixed_state"
  local bk="${d}/backup"
  mkdir -p "${bk}"
  echo "old-ctd" > "${bk}/ctd.service"
  echo "old-dockerd" > "${bk}/dockerd.service"
  echo "new-ctd" > "${d}/ctd.service"
  echo "new-dockerd" > "${d}/dockerd.service"

  PRE_CTD_ACTIVE="yes"
  PRE_CTD_ENABLED="yes"
  PRE_DOCKERD_ACTIVE="no"
  PRE_DOCKERD_ENABLED="no"
  BACKUP_DIR="${bk}"
  BACKUP_COPIES=("${bk}/ctd.service::${d}/ctd.service" "${bk}/dockerd.service::${d}/dockerd.service")
  CTD_UNIT_REPLACED="yes"
  DOCKERD_UNIT_REPLACED="yes"
  CTD_RESTART_ATTEMPTED="yes"
  DOCKERD_ENABLE_ATTEMPTED="yes"
  DOCKERD_START_ATTEMPTED="yes"
  DID_DAEMON_RELOAD="yes"

  (exit 1) || rollback 2>"${STDERR_LOG}" || true

  assert_eq "c4 ctd restored" "$(cat "${d}/ctd.service")" "old-ctd"
  assert_eq "c4 dockerd restored" "$(cat "${d}/dockerd.service")" "old-dockerd"
  assert_eq "c4 exact mixed sequence" "$(tr '\n' '|' < "${MOCK_LOG}")" \
    "systemctl stop encrypt-platform-dockerd.service|systemctl disable encrypt-platform-dockerd.service|systemctl daemon-reload|systemctl restart encrypt-platform-containerd.service|"
}

# Case 5: Rollback error reporting.
case_rollback_reports_errors() {
  local d="${WORK}/rollback_reports_errors"
  PRE_CTD_ACTIVE="yes"
  PRE_CTD_ENABLED="yes"
  BACKUP_DIR="${d}/missing-bk"
  BACKUP_COPIES=("${d}/missing-bk/ctd.service::${d}/ctd.service")
  CTD_UNIT_REPLACED="yes"
  DID_DAEMON_RELOAD="yes"
  export FAIL_SYSTEMCTL_MATCH="restart encrypt-platform-containerd.service"

  (exit 1) || rollback 2>"${STDERR_LOG}" || true

  assert_file_contains "c5 reports critical" "${STDERR_LOG}" "CRITICAL: rollback finished with 2 error(s)."
  assert_file_contains "c5 reports missing backup" "${STDERR_LOG}" "backup file missing"
  assert_file_contains "c5 reports restart error" "${STDERR_LOG}" "failed to restart previously active"
  assert_file_not_contains "c5 no false success" "${STDERR_LOG}" "Rollback complete."
}

# Case 6: Idempotency.
case_idempotent() {
  CTD_ENABLE_ATTEMPTED="yes"
  CTD_START_ATTEMPTED="yes"
  DID_DAEMON_RELOAD="yes"
  (exit 1) || rollback 2>"${STDERR_LOG}" || true
  local count1 count2
  count1="$(wc -l < "${MOCK_LOG}")"
  (exit 1) || rollback 2>>"${STDERR_LOG}" || true
  count2="$(wc -l < "${MOCK_LOG}")"
  assert_eq "c6 idempotent count" "$count2" "$count1"
}

# Case 7: Build success uses isolated endpoint, scoped network.host entitlement, sanitized env, and cleans up builder.
case_build_success() {
  export DOCKER_CONTEXT="attacker-context"
  build_runtime_image >/dev/null 2>"${STDERR_LOG}"
  assert_eq "c7 temp builder cleared" "${TEMP_BUILDER_NAME}" ""
  assert_file_contains "c7 sanitized host" "${MOCK_DOCKER_LOG}" "DOCKER_HOST=unix:///run/encrypt-platform/docker.sock"
  assert_file_contains "c7 sanitized cfg" "${MOCK_DOCKER_LOG}" "DOCKER_CONFIG=/run/encrypt-platform/docker-config"
  assert_file_contains "c7 stripped context" "${MOCK_DOCKER_LOG}" "DOCKER_CONTEXT=]"
  assert_file_not_contains "c7 no host sock" "${MOCK_DOCKER_LOG}" "/var/run/docker.sock"
  assert_file_not_contains "c7 no host root" "${MOCK_DOCKER_LOG}" "/var/lib/docker"
  assert_file_contains "c7 driver docker-container" "${MOCK_DOCKER_LOG}" "--driver docker-container"
  assert_file_contains "c7 driver-opt host" "${MOCK_DOCKER_LOG}" "--driver-opt network=host"
  assert_file_contains "c7 buildkitd entitlement" "${MOCK_DOCKER_LOG}" "--buildkitd-flags --allow-insecure-entitlement network.host"
  assert_file_contains "c7 create endpoint" "${MOCK_DOCKER_LOG}" "unix:///run/encrypt-platform/docker.sock"
  assert_file_contains "c7 build allow" "${MOCK_DOCKER_LOG}" "--allow network.host --network host --load"
  assert_file_contains "c7 builder removed" "${MOCK_DOCKER_LOG}" "buildx rm --force encp-rtbuild-"
  assert_file_not_contains "c7 never global use" "${MOCK_DOCKER_LOG}" "--use"
}

# Case 8: Build failure preserves exact exit code AND cleans up temporary builder once.
case_build_failure_preserves_exit() {
  printf 'FAIL_DOCKER_MATCH="buildx build"\nFAIL_DOCKER_EXIT=42\n' > "${CASE_DIR}/docker.fault"
  local rc=0
  build_runtime_image >/dev/null 2>"${STDERR_LOG}" || rc=$?
  assert_eq "c8 preserved exit code" "$rc" "42"
  assert_eq "c8 temp builder cleared" "${TEMP_BUILDER_NAME}" ""
  local rm_count
  rm_count="$(grep -c "buildx rm --force encp-rtbuild-" "${MOCK_DOCKER_LOG}")"
  assert_eq "c8 single cleanup" "$rm_count" "1"
}

# Case 9: Buildx create failure still attempts cleanup and preserves exit code.
case_build_create_failure() {
  printf 'FAIL_DOCKER_MATCH="buildx create"\nFAIL_DOCKER_EXIT=17\n' > "${CASE_DIR}/docker.fault"
  local rc=0
  build_runtime_image >/dev/null 2>"${STDERR_LOG}" || rc=$?
  assert_eq "c9 preserved exit code" "$rc" "17"
  assert_eq "c9 temp builder cleared" "${TEMP_BUILDER_NAME}" ""
  assert_file_contains "c9 cleanup attempted" "${MOCK_DOCKER_LOG}" "buildx rm --force encp-rtbuild-"
}

# Case 10: Guarded IPv4 & IPv6 cleanup removes ONLY exact jumps & empty Docker chains; Tailscale untouched.
case_fw_cleanup_happy_v4_v6() {
  write_empty_docker_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  write_empty_docker_and_ts_v6 "${IPT6_FIXTURE_DIR}"

  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}"
  cleanup_docker_firewall_family ipv6 "${IP6TABLES_BIN}" "no" 2>>"${STDERR_LOG}"

  for log in "${MOCK_IPT4_LOG}" "${MOCK_IPT6_LOG}"; do
    assert_file_contains "c10 delete FORWARD DOCKER-USER" "${log}" "-t filter -D FORWARD -j DOCKER-USER"
    assert_file_contains "c10 delete FORWARD DOCKER-FORWARD" "${log}" "-t filter -D FORWARD -j DOCKER-FORWARD"
    assert_file_contains "c10 delete empty DOCKER" "${log}" "-t filter -X DOCKER"
    assert_file_contains "c10 delete empty DOCKER-BRIDGE" "${log}" "-t filter -X DOCKER-BRIDGE"
    assert_file_contains "c10 delete empty DOCKER-CT" "${log}" "-t filter -X DOCKER-CT"
    assert_file_contains "c10 delete empty DOCKER-FORWARD" "${log}" "-t filter -X DOCKER-FORWARD"
    assert_file_contains "c10 delete empty DOCKER-INTERNAL" "${log}" "-t filter -X DOCKER-INTERNAL"
    assert_file_contains "c10 delete empty DOCKER-USER" "${log}" "-t filter -X DOCKER-USER"
    assert_file_contains "c10 delete nat PREROUTING DOCKER" "${log}" "-t nat -D PREROUTING -m addrtype --dst-type LOCAL -j DOCKER"
    assert_file_contains "c10 delete nat empty DOCKER" "${log}" "-t nat -X DOCKER"
    assert_file_not_contains "c10 never flush" "${log}" " -F"
    assert_file_not_contains "c10 never touch ts-input" "${log}" "ts-input"
    assert_file_not_contains "c10 never touch ts-forward" "${log}" "ts-forward"
    assert_file_not_contains "c10 never touch ts-postrouting" "${log}" "ts-postrouting"
  done
  assert_file_contains "c10 v4 nat OUTPUT" "${MOCK_IPT4_LOG}" "-t nat -D OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER"
  assert_file_contains "c10 v6 nat OUTPUT" "${MOCK_IPT6_LOG}" "-t nat -D OUTPUT -m addrtype --dst-type LOCAL -j DOCKER"
}

# Case 11: Refuses firewall cleanup when isolated dockerd or host docker.service is active.
case_fw_refuses_when_daemon_active() {
  write_empty_docker_and_ts_v4 "${IPT4_FIXTURE_DIR}"

  export ACTIVE_UNITS="encrypt-platform-dockerd.service"
  local rc1=0
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}" || rc1=$?
  assert_eq "c11 refuses isolated active" "$rc1" "1"
  assert_file_not_contains "c11 no mutation isolated" "${MOCK_IPT4_LOG}" " -D "
  assert_file_not_contains "c11 no chain delete isolated" "${MOCK_IPT4_LOG}" " -X "

  export ACTIVE_UNITS="docker.service"
  local rc2=0
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>>"${STDERR_LOG}" || rc2=$?
  assert_eq "c11 refuses host active" "$rc2" "1"
  assert_file_not_contains "c11 no mutation host" "${MOCK_IPT4_LOG}" " -D "
}

# Case 12: Fails closed when a Docker chain is non-empty or has unexpected jump / POSTROUTING reference.
case_fw_fails_closed_unexpected() {
  cat > "${IPT4_FIXTURE_DIR}/filter.rules" <<'EOF'
-N DOCKER-USER
-N DOCKER-FORWARD
-N ts-forward
-A FORWARD -j ts-forward
-A FORWARD -j DOCKER-USER
-A FORWARD -o br-abc123 -j DOCKER-FORWARD
-A DOCKER-USER -s 10.0.0.1/32 -j DROP
EOF
  cat > "${IPT4_FIXTURE_DIR}/nat.rules" <<'EOF'
-N DOCKER
-N ts-postrouting
-A POSTROUTING -s 10.244.0.0/24 -j DOCKER
-A POSTROUTING -j ts-postrouting
EOF

  local rc=0
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}" || rc=$?
  assert_eq "c12 fails closed" "$rc" "1"
  assert_file_not_contains "c12 no -D" "${MOCK_IPT4_LOG}" " -D "
  assert_file_not_contains "c12 no -X" "${MOCK_IPT4_LOG}" " -X "
  assert_file_contains "c12 reports non-empty" "${STDERR_LOG}" "non-empty chain DOCKER-USER"
  assert_file_contains "c12 reports unexpected forward" "${STDERR_LOG}" "unexpected Docker reference in FORWARD"
  assert_file_contains "c12 reports unexpected postrouting" "${STDERR_LOG}" "unexpected Docker reference in POSTROUTING"
}

# Case 13: IPv4 fails closed while IPv6 cleans up independently.
case_fw_independent_v4_v6() {
  cat > "${IPT4_FIXTURE_DIR}/filter.rules" <<'EOF'
-N DOCKER-USER
-A DOCKER-USER -j RETURN
EOF
  write_empty_docker_and_ts_v6 "${IPT6_FIXTURE_DIR}"

  local rc4=0 rc6=0
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}" || rc4=$?
  cleanup_docker_firewall_family ipv6 "${IP6TABLES_BIN}" "no" 2>>"${STDERR_LOG}" || rc6=$?
  assert_eq "c13 v4 refused" "$rc4" "1"
  assert_eq "c13 v6 cleaned" "$rc6" "0"
  assert_file_not_contains "c13 v4 untouched" "${MOCK_IPT4_LOG}" " -X "
  assert_file_contains "c13 v6 cleaned DOCKER" "${MOCK_IPT6_LOG}" "-t filter -X DOCKER"
}

# Case 14: Preserves pre-existing Docker firewall state (pre_state=yes).
case_fw_preserves_preexisting() {
  write_empty_docker_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "yes" 2>"${STDERR_LOG}"
  assert_eq "c14 zero iptables calls" "$(wc -l < "${MOCK_IPT4_LOG}")" "0"
  assert_file_contains "c14 explains skip" "${STDERR_LOG}" "preserving pre-existing/unknown state"
}

# Case 15: Snapshot detects no / yes / unknown cleanly.
case_fw_snapshot() {
  cat > "${IPT4_FIXTURE_DIR}/filter.rules" <<'EOF'
-N ts-input
-A INPUT -j ts-input
EOF
  assert_eq "c15 snapshot clean with ts" "$(snapshot_docker_firewall_family ipv4 "${IPTABLES_BIN}")" "no"

  write_empty_docker_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  assert_eq "c15 snapshot detects docker" "$(snapshot_docker_firewall_family ipv4 "${IPTABLES_BIN}")" "yes"

  assert_eq "c15 snapshot missing bin" "$(snapshot_docker_firewall_family ipv4 "/nonexistent/iptables")" "unknown"
}

# Case 16: Rollback cleans leftover TEMP_BUILDER_NAME before stopping dockerd and runs guarded fw cleanup.
case_rollback_builder_then_stop_then_fw() {
  write_empty_docker_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  write_empty_docker_and_ts_v6 "${IPT6_FIXTURE_DIR}"
  TEMP_BUILDER_NAME="encp-rtbuild-test-1"
  PRE_DOCKERD_ACTIVE="no"
  PRE_DOCKERD_ENABLED="no"
  PRE_IPT4_HAS_DOCKER_CHAINS="no"
  PRE_IPT6_HAS_DOCKER_CHAINS="no"
  DOCKERD_START_ATTEMPTED="yes"
  DOCKERD_ENABLE_ATTEMPTED="yes"
  DID_DAEMON_RELOAD="yes"

  (exit 1) || rollback 2>"${STDERR_LOG}" || true

  assert_file_contains "c16 builder removed" "${MOCK_DOCKER_LOG}" "buildx rm --force encp-rtbuild-test-1"
  assert_file_contains "c16 dockerd stopped" "${MOCK_LOG}" "systemctl stop encrypt-platform-dockerd.service"
  assert_file_contains "c16 v4 empty chain deleted" "${MOCK_IPT4_LOG}" "-t filter -X DOCKER"
  assert_file_contains "c16 v6 empty chain deleted" "${MOCK_IPT6_LOG}" "-t filter -X DOCKER"
  assert_file_contains "c16 clean msg" "${STDERR_LOG}" "Rollback complete."

  # Second call is a complete no-op (idempotent).
  local d1 s1 i1
  d1="$(wc -l < "${MOCK_DOCKER_LOG}")"
  s1="$(wc -l < "${MOCK_LOG}")"
  i1="$(wc -l < "${MOCK_IPT4_LOG}")"
  (exit 1) || rollback 2>>"${STDERR_LOG}" || true
  assert_eq "c16 idempotent docker" "$(wc -l < "${MOCK_DOCKER_LOG}")" "$d1"
  assert_eq "c16 idempotent systemctl" "$(wc -l < "${MOCK_LOG}")" "$s1"
  assert_eq "c16 idempotent ipt4" "$(wc -l < "${MOCK_IPT4_LOG}")" "$i1"
}

run_case fresh_partial_ctd case_fresh_partial_ctd
run_case fresh_partial_dockerd case_fresh_partial_dockerd
run_case upgrade_active_both case_upgrade_active_both
run_case upgrade_mixed_state case_upgrade_mixed_state
run_case rollback_reports_errors case_rollback_reports_errors
run_case idempotent case_idempotent
run_case build_success case_build_success
run_case build_failure_preserves_exit case_build_failure_preserves_exit
run_case build_create_failure case_build_create_failure
run_case fw_cleanup_happy_v4_v6 case_fw_cleanup_happy_v4_v6
run_case fw_refuses_when_daemon_active case_fw_refuses_when_daemon_active
run_case fw_fails_closed_unexpected case_fw_fails_closed_unexpected
run_case fw_independent_v4_v6 case_fw_independent_v4_v6
run_case fw_preserves_preexisting case_fw_preserves_preexisting
run_case fw_snapshot case_fw_snapshot
run_case rollback_builder_then_stop_then_fw case_rollback_builder_then_stop_then_fw

echo "ALL 16 INSTALLER HARNESS SCENARIOS PASSED."
