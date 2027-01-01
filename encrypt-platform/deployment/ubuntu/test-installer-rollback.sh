#!/usr/bin/env bash
# Safe mocked-command harness for install-isolated-runtime.sh:
# - rollback() lifecycle & idempotency
# - isolated temporary Buildx builder lifecycle, exit-code preservation, and retry on rm failure
# - guarded, fail-closed Docker 29 IPv4/IPv6 firewall snapshot & cleanup (Tailscale-safe)
# - stateful mock iptables-nft/ip6tables-nft enforcing dependency-safe -D / -X ordering
# Requires NO root, NO real systemd, NO Docker, and makes NO changes outside a temp dir.
# NOTE: Mocked tests validate script logic only; they do NOT prove live firewall correctness.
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
    "require_unit_inactive() {",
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
  if [[ -n "${UNKNOWN_STATE_UNITS:-}" && ",${UNKNOWN_STATE_UNITS}," == *",${unit},"* ]]; then
    echo "Failed to connect to bus: mock systemd error" >&2
    exit 1
  fi
  if [[ -n "${ACTIVATING_UNITS:-}" && ",${ACTIVATING_UNITS}," == *",${unit},"* ]]; then
    echo "activating"
    exit 3
  fi
  if [[ -n "${ACTIVE_UNITS:-}" && ",${ACTIVE_UNITS}," == *",${unit},"* ]]; then
    echo "active"
    exit 0
  fi
  echo "inactive"
  exit 3
fi
if [[ -n "${FAIL_SYSTEMCTL_MATCH:-}" && "$*" == *"${FAIL_SYSTEMCTL_MATCH}"* ]]; then
  echo "mock systemctl failure: $*" >&2
  exit 1
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/systemctl"

# Stateful mock for iptables-nft / ip6tables-nft:
# Enforces real netfilter constraints (-X fails if chain non-empty or still referenced)
# and applies -D / -X to the per-case fixture files so callers can inspect exact post-cleanup state.
cat > "${MOCK_BIN}/mock_ipt.py" <<'PY'
import os
import shlex
import sys

def main():
    name = sys.argv[1]
    log_path = sys.argv[2]
    fixture_dir = sys.argv[3]
    fail_match = sys.argv[4]
    args = sys.argv[5:]

    cmd_line = f"{name} " + " ".join(args)
    with open(log_path, "a", encoding="utf-8") as lf:
        lf.write(cmd_line + "\n")

    if fail_match and fail_match in cmd_line:
        print(f"mock {name} failure: {cmd_line}", file=sys.stderr)
        return 1

    table = "filter"
    i = 0
    op = None
    op_args = []
    while i < len(args):
        a = args[i]
        if a == "-w":
            i += 2
            continue
        if a == "-t":
            table = args[i + 1]
            i += 2
            continue
        if a in ("-S", "-D", "-X", "-F"):
            op = a
            op_args = args[i + 1:]
            break
        i += 1

    if op == "-F":
        print(f"mock {name}: forbidden flush (-F) attempted!", file=sys.stderr)
        return 99

    rules_file = os.path.join(fixture_dir, f"{table}.rules")
    err_file = os.path.join(fixture_dir, f"{table}.err")

    if op == "-S":
        if os.path.exists(rules_file):
            with open(rules_file, "r", encoding="utf-8") as rf:
                sys.stdout.write(rf.read())
            return 0
        if os.path.exists(err_file):
            with open(err_file, "r", encoding="utf-8") as ef:
                sys.stderr.write(ef.read())
            return 1
        return 0

    if not os.path.exists(rules_file):
        print(f"{name}: table '{table}' does not exist", file=sys.stderr)
        return 1

    with open(rules_file, "r", encoding="utf-8") as rf:
        lines = [ln.rstrip("\r\n") for ln in rf]

    if op == "-D":
        target = " ".join(["-A"] + op_args)
        matched = False
        new_lines = []
        for ln in lines:
            if not matched and " ".join(ln.split()) == target:
                matched = True
                continue
            new_lines.append(ln)
        if not matched:
            print(f"{name}: Bad rule (does a matching rule exist in that chain?): {target}", file=sys.stderr)
            return 1
        with open(rules_file, "w", encoding="utf-8") as rf:
            rf.write("\n".join(new_lines) + ("\n" if new_lines else ""))
        return 0

    if op == "-X":
        if len(op_args) != 1:
            print(f"{name}: invalid -X args: {op_args}", file=sys.stderr)
            return 1
        chain = op_args[0]
        if f"-N {chain}" not in [" ".join(ln.split()) for ln in lines]:
            print(f"{name}: No chain/target/match by that name: {chain}", file=sys.stderr)
            return 1
        for ln in lines:
            norm = " ".join(ln.split())
            if not norm:
                continue
            try:
                parts = shlex.split(norm)
            except ValueError:
                continue
            if parts and parts[0] == "-A" and len(parts) >= 2:
                if parts[1] == chain:
                    print(f"{name}: Directory not empty (chain {chain} has rule: {norm})", file=sys.stderr)
                    return 1
                for j in range(len(parts) - 1):
                    if parts[j] in ("-j", "-g") and parts[j + 1] == chain:
                        print(f"{name}: Too many links (chain {chain} referenced by: {norm})", file=sys.stderr)
                        return 1
        new_lines = [ln for ln in lines if " ".join(ln.split()) != f"-N {chain}"]
        with open(rules_file, "w", encoding="utf-8") as rf:
            rf.write("\n".join(new_lines) + ("\n" if new_lines else ""))
        return 0

    print(f"mock {name}: unsupported op {op!r} in {cmd_line}", file=sys.stderr)
    return 2

if __name__ == "__main__":
    sys.exit(main())
PY

cat > "${MOCK_BIN}/iptables-nft" <<EOF
#!/usr/bin/env bash
exec python3 "${MOCK_BIN}/mock_ipt.py" "iptables-nft" "\${MOCK_IPT4_LOG}" "\${IPT4_FIXTURE_DIR}" "\${FAIL_IPT4_MATCH:-}" "\$@"
EOF
chmod +x "${MOCK_BIN}/iptables-nft"

cat > "${MOCK_BIN}/ip6tables-nft" <<EOF
#!/usr/bin/env bash
exec python3 "${MOCK_BIN}/mock_ipt.py" "ip6tables-nft" "\${MOCK_IPT6_LOG}" "\${IPT6_FIXTURE_DIR}" "\${FAIL_IPT6_MATCH:-}" "\$@"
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

extract_ts_lines() {
  local dir="$1"
  grep -E '(^-N ts-|ts-input|ts-forward|ts-postrouting|tailscale)' "${dir}/filter.rules" "${dir}/nat.rules" 2>/dev/null || true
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
rm_count_file='${case_dir}/docker_rm_count'
echo "docker ENV[DOCKER_HOST=\${DOCKER_HOST:-}|DOCKER_CONFIG=\${DOCKER_CONFIG:-}|HOME=\${HOME:-}|DOCKER_CONTEXT=\${DOCKER_CONTEXT:-}] ARGS[\$*]" >> "\${log_file}"
if [[ -f "\${fault_file}" ]]; then
  # shellcheck source=/dev/null
  source "\${fault_file}"
  if [[ -n "\${FAIL_DOCKER_RM_ONCE:-}" && "\$*" == *"buildx rm --force"* ]]; then
    count=0
    [[ -f "\${rm_count_file}" ]] && count="\$(cat "\${rm_count_file}")"
    count=\$((count + 1))
    echo "\${count}" > "\${rm_count_file}"
    if (( count == 1 )); then
      echo "mock docker rm transient failure" >&2
      exit "\${FAIL_DOCKER_RM_EXIT:-9}"
    fi
  fi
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

# Realistic Docker 29 IPv4 topology with internal DOCKER-FORWARD references + Tailscale rules.
write_docker29_and_ts_v4() {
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
-A DOCKER-FORWARD -j DOCKER-CT
-A DOCKER-FORWARD -j DOCKER-INTERNAL
-A DOCKER-FORWARD -j DOCKER-BRIDGE
-A ts-forward -i tailscale0 -j MARK --set-xmark 0x40000/0xff0000
-A ts-forward -m mark --mark 0x40000/0xff0000 -j ACCEPT
-A ts-forward -s 100.64.0.0/10 -o tailscale0 -j DROP
-A ts-forward -o tailscale0 -j ACCEPT
-A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j RETURN
-A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP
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
-A ts-postrouting -m mark --mark 0x40000/0xff0000 -j MASQUERADE
EOF
}

# Realistic Docker 29 IPv6 topology with internal DOCKER-FORWARD references + Tailscale rules.
write_docker29_and_ts_v6() {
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
-A DOCKER-FORWARD -j DOCKER-CT
-A DOCKER-FORWARD -j DOCKER-INTERNAL
-A DOCKER-FORWARD -j DOCKER-BRIDGE
-A ts-forward -i tailscale0 -j MARK --set-xmark 0x40000/0xff0000
-A ts-forward -m mark --mark 0x40000/0xff0000 -j ACCEPT
-A ts-forward -o tailscale0 -j ACCEPT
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
-A OUTPUT ! -d ::1/128 -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -j ts-postrouting
-A ts-postrouting -m mark --mark 0x40000/0xff0000 -j MASQUERADE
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
  PRE_IPT4_HAS_DOCKER_CHAINS="yes"
  PRE_IPT6_HAS_DOCKER_CHAINS="yes"
  (exit 1) || rollback 2>"${STDERR_LOG}" || true

  local got
  got="$(tr '\n' '|' < "${MOCK_LOG}")"
  assert_eq "c2 reverse order" "$got" \
    "systemctl stop encrypt-platform-dockerd.service|systemctl disable encrypt-platform-dockerd.service|systemctl stop encrypt-platform-containerd.service|systemctl disable encrypt-platform-containerd.service|systemctl daemon-reload|"
  assert_file_contains "c2 skips v4" "${STDERR_LOG}" "Skipping ipv4 firewall cleanup"
  assert_file_contains "c2 skips v6" "${STDERR_LOG}" "Skipping ipv6 firewall cleanup"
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
  PRE_IPT4_HAS_DOCKER_CHAINS="yes"
  PRE_IPT6_HAS_DOCKER_CHAINS="unknown"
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

# Case 10: Transient buildx rm failure retains TEMP_BUILDER_NAME and rollback retries BEFORE stopping dockerd.
case_build_rm_failure_retried_in_rollback() {
  printf 'FAIL_DOCKER_MATCH="buildx build"\nFAIL_DOCKER_EXIT=42\nFAIL_DOCKER_RM_ONCE=1\nFAIL_DOCKER_RM_EXIT=9\n' > "${CASE_DIR}/docker.fault"
  DOCKERD_START_ATTEMPTED="yes"
  DOCKERD_ENABLE_ATTEMPTED="yes"
  PRE_DOCKERD_ACTIVE="no"
  PRE_DOCKERD_ENABLED="no"
  PRE_IPT4_HAS_DOCKER_CHAINS="yes"
  PRE_IPT6_HAS_DOCKER_CHAINS="yes"
  DID_DAEMON_RELOAD="yes"

  local rc=0
  build_runtime_image >/dev/null 2>"${STDERR_LOG}" || rc=$?
  assert_eq "c10 preserved build exit" "$rc" "42"
  [[ -n "${TEMP_BUILDER_NAME}" ]] || { echo "FAIL [c10]: TEMP_BUILDER_NAME was cleared despite failed rm" >&2; exit 1; }
  assert_file_contains "c10 logged retry msg" "${STDERR_LOG}" "retaining state for retry"

  (exit "${rc}") || rollback 2>>"${STDERR_LOG}" || true
  assert_eq "c10 cleared after rollback retry" "${TEMP_BUILDER_NAME}" ""
  local rm_count
  rm_count="$(grep -c "buildx rm --force encp-rtbuild-" "${MOCK_DOCKER_LOG}")"
  assert_eq "c10 retried exactly once" "$rm_count" "2"
  assert_file_contains "c10 dockerd stopped" "${MOCK_LOG}" "systemctl stop encrypt-platform-dockerd.service"
  assert_file_contains "c10 clean rollback" "${STDERR_LOG}" "Rollback complete."
}

# Case 11: Realistic Docker 29 IPv4 & IPv6 topology (with internal DOCKER-FORWARD refs) + NAT jumps.
# Verifies exact deletion order and byte-for-byte Tailscale preservation.
case_fw_cleanup_docker29_v4_v6() {
  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  write_docker29_and_ts_v6 "${IPT6_FIXTURE_DIR}"

  local ts4_before ts6_before ts4_after ts6_after
  ts4_before="$(extract_ts_lines "${IPT4_FIXTURE_DIR}")"
  ts6_before="$(extract_ts_lines "${IPT6_FIXTURE_DIR}")"

  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}"
  cleanup_docker_firewall_family ipv6 "${IP6TABLES_BIN}" "no" 2>>"${STDERR_LOG}"

  ts4_after="$(extract_ts_lines "${IPT4_FIXTURE_DIR}")"
  ts6_after="$(extract_ts_lines "${IPT6_FIXTURE_DIR}")"
  assert_eq "c11 v4 Tailscale byte-for-byte" "${ts4_after}" "${ts4_before}"
  assert_eq "c11 v6 Tailscale byte-for-byte" "${ts6_after}" "${ts6_before}"

  # Verify no Docker chains or references remain in either fixture.
  for dir in "${IPT4_FIXTURE_DIR}" "${IPT6_FIXTURE_DIR}"; do
    assert_file_not_contains "c11 no DOCKER in filter" "${dir}/filter.rules" "DOCKER"
    assert_file_not_contains "c11 no DOCKER in nat" "${dir}/nat.rules" "DOCKER"
  done

  # Verify exact external -> internal -> dependency-safe chain deletion order.
  local expected_filter_seq
  expected_filter_seq="-t filter -D FORWARD -j DOCKER-USER|-t filter -D FORWARD -j DOCKER-FORWARD|-t filter -D DOCKER-FORWARD -j DOCKER-CT|-t filter -D DOCKER-FORWARD -j DOCKER-INTERNAL|-t filter -D DOCKER-FORWARD -j DOCKER-BRIDGE|-t filter -X DOCKER-USER|-t filter -X DOCKER-BRIDGE|-t filter -X DOCKER-INTERNAL|-t filter -X DOCKER-CT|-t filter -X DOCKER-FORWARD|-t filter -X DOCKER"

  local got4 got6
  got4="$(grep -E ' -D | -X ' "${MOCK_IPT4_LOG}" | sed 's/^iptables-nft -w 5 //' | tr '\n' '|' | sed 's/|$//')"
  got6="$(grep -E ' -D | -X ' "${MOCK_IPT6_LOG}" | sed 's/^ip6tables-nft -w 5 //' | tr '\n' '|' | sed 's/|$//')"

  assert_eq "c11 v4 exact order" "${got4}" \
    "${expected_filter_seq}|-t nat -D PREROUTING -m addrtype --dst-type LOCAL -j DOCKER|-t nat -D OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER|-t nat -X DOCKER"
  assert_eq "c11 v6 exact order" "${got6}" \
    "${expected_filter_seq}|-t nat -D PREROUTING -m addrtype --dst-type LOCAL -j DOCKER|-t nat -D OUTPUT ! -d ::1/128 -m addrtype --dst-type LOCAL -j DOCKER|-t nat -X DOCKER"

  for log in "${MOCK_IPT4_LOG}" "${MOCK_IPT6_LOG}"; do
    assert_file_not_contains "c11 never flush" "${log}" " -F"
    assert_file_not_contains "c11 never touch ts-input" "${log}" "ts-input"
    assert_file_not_contains "c11 never touch ts-forward" "${log}" "ts-forward"
    assert_file_not_contains "c11 never touch ts-postrouting" "${log}" "ts-postrouting"
  done

  # Verify alternative IPv6 OUTPUT form (without ! -d ::1/128) is also handled cleanly.
  cat > "${IPT6_FIXTURE_DIR}/nat.rules" <<'EOF'
-N DOCKER
-N ts-postrouting
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -j ts-postrouting
EOF
  cleanup_docker_firewall_family ipv6 "${IP6TABLES_BIN}" "no" 2>>"${STDERR_LOG}"
  assert_file_not_contains "c11 v6 alt OUTPUT removed" "${IPT6_FIXTURE_DIR}/nat.rules" "DOCKER"
}

# Case 12: Refuses cleanup when isolated dockerd, host docker.service, host docker.socket is active,
# OR when unit state is transitioning/unknown/unreachable.
case_fw_refuses_when_daemon_or_socket_active_or_unknown() {
  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  local rc

  for unit in "encrypt-platform-dockerd.service" "docker.service" "docker.socket"; do
    rc=0
    ACTIVE_UNITS="${unit}" cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>>"${STDERR_LOG}" || rc=$?
    assert_eq "c12 refuses active ${unit}" "$rc" "1"
    assert_file_contains "c12 mentions ${unit}" "${STDERR_LOG}" "${unit} is active"
  done

  rc=0
  ACTIVATING_UNITS="docker.service" cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>>"${STDERR_LOG}" || rc=$?
  assert_eq "c12 refuses activating docker.service" "$rc" "1"
  assert_file_contains "c12 mentions activating" "${STDERR_LOG}" "could not be verified as inactive"

  rc=0
  UNKNOWN_STATE_UNITS="docker.socket" cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>>"${STDERR_LOG}" || rc=$?
  assert_eq "c12 refuses unknown docker.socket" "$rc" "1"
  assert_file_contains "c12 mentions unknown socket" "${STDERR_LOG}" "docker.socket state could not be verified as inactive"

  assert_file_not_contains "c12 zero -D" "${MOCK_IPT4_LOG}" " -D "
  assert_file_not_contains "c12 zero -X" "${MOCK_IPT4_LOG}" " -X "
}

# Case 13: Fails closed on unexpected rule inside Docker chains (DOCKER-USER, DOCKER-FORWARD, nat DOCKER).
case_fw_fails_closed_unexpected_in_docker_chain() {
  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  echo "-A DOCKER-USER -s 10.0.0.1/32 -j DROP" >> "${IPT4_FIXTURE_DIR}/filter.rules"
  echo "-A DOCKER-FORWARD -o br-deadbeef -j ACCEPT" >> "${IPT4_FIXTURE_DIR}/filter.rules"
  echo "-A DOCKER -i br-deadbeef -j RETURN" >> "${IPT4_FIXTURE_DIR}/nat.rules"

  local rc=0
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}" || rc=$?
  assert_eq "c13 fails closed" "$rc" "1"
  assert_file_not_contains "c13 zero -D" "${MOCK_IPT4_LOG}" " -D "
  assert_file_not_contains "c13 zero -X" "${MOCK_IPT4_LOG}" " -X "
  assert_file_contains "c13 reports DOCKER-USER" "${STDERR_LOG}" "unexpected rule in Docker chain DOCKER-USER"
  assert_file_contains "c13 reports DOCKER-FORWARD" "${STDERR_LOG}" "unexpected rule in Docker chain DOCKER-FORWARD"
  assert_file_contains "c13 reports nat DOCKER" "${STDERR_LOG}" "unexpected rule in Docker chain DOCKER"
}

# Case 14: Fails closed on unexpected reference from a non-Docker chain.
case_fw_fails_closed_unexpected_external_ref() {
  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  echo "-A FORWARD -o br-abc123 -j DOCKER-FORWARD" >> "${IPT4_FIXTURE_DIR}/filter.rules"
  echo "-A POSTROUTING -s 10.244.0.0/24 -j DOCKER" >> "${IPT4_FIXTURE_DIR}/nat.rules"

  local rc=0
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}" || rc=$?
  assert_eq "c14 fails closed" "$rc" "1"
  assert_file_not_contains "c14 zero -D" "${MOCK_IPT4_LOG}" " -D "
  assert_file_not_contains "c14 zero -X" "${MOCK_IPT4_LOG}" " -X "
  assert_file_contains "c14 reports FORWARD" "${STDERR_LOG}" "unexpected Docker reference in FORWARD"
  assert_file_contains "c14 reports POSTROUTING" "${STDERR_LOG}" "unexpected Docker reference in POSTROUTING"
}

# Case 15: Fails closed on Tailscale-adjacent Docker references.
case_fw_fails_closed_tailscale_adjacent() {
  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  local ts_before ts_after
  echo "-A ts-forward -j DOCKER-USER" >> "${IPT4_FIXTURE_DIR}/filter.rules"
  ts_before="$(extract_ts_lines "${IPT4_FIXTURE_DIR}")"

  local rc=0
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}" || rc=$?
  assert_eq "c15 fails closed" "$rc" "1"
  assert_file_not_contains "c15 zero -D" "${MOCK_IPT4_LOG}" " -D "
  assert_file_not_contains "c15 zero -X" "${MOCK_IPT4_LOG}" " -X "
  assert_file_contains "c15 reports ts adjacent" "${STDERR_LOG}" "Tailscale-adjacent Docker reference preserved"
  ts_after="$(extract_ts_lines "${IPT4_FIXTURE_DIR}")"
  assert_eq "c15 Tailscale untouched" "${ts_after}" "${ts_before}"
}

# Case 16: Cross-table atomic refusal — clean filter + bad nat => ZERO mutations in filter either.
case_fw_cross_table_atomic_refusal() {
  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  echo "-A POSTROUTING -s 10.244.0.0/24 -j DOCKER" >> "${IPT4_FIXTURE_DIR}/nat.rules"

  local rc=0
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}" || rc=$?
  assert_eq "c16 refuses family" "$rc" "1"
  assert_file_not_contains "c16 zero -D anywhere" "${MOCK_IPT4_LOG}" " -D "
  assert_file_not_contains "c16 zero -X anywhere" "${MOCK_IPT4_LOG}" " -X "
  assert_file_contains "c16 filter still intact" "${IPT4_FIXTURE_DIR}/filter.rules" "-A DOCKER-FORWARD -j DOCKER-CT"
}

# Case 17: IPv4 fails closed while IPv6 cleans up independently.
case_fw_independent_v4_v6() {
  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  echo "-A DOCKER-USER -j RETURN" >> "${IPT4_FIXTURE_DIR}/filter.rules"
  write_docker29_and_ts_v6 "${IPT6_FIXTURE_DIR}"
  local ts6_before ts6_after
  ts6_before="$(extract_ts_lines "${IPT6_FIXTURE_DIR}")"

  local rc4=0 rc6=0
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "no" 2>"${STDERR_LOG}" || rc4=$?
  cleanup_docker_firewall_family ipv6 "${IP6TABLES_BIN}" "no" 2>>"${STDERR_LOG}" || rc6=$?
  assert_eq "c17 v4 refused" "$rc4" "1"
  assert_eq "c17 v6 cleaned" "$rc6" "0"
  assert_file_not_contains "c17 v4 untouched" "${MOCK_IPT4_LOG}" " -X "
  assert_file_not_contains "c17 v6 DOCKER gone" "${IPT6_FIXTURE_DIR}/filter.rules" "DOCKER"
  ts6_after="$(extract_ts_lines "${IPT6_FIXTURE_DIR}")"
  assert_eq "c17 v6 Tailscale untouched" "${ts6_after}" "${ts6_before}"
}

# Case 18: Preserves pre-existing (yes) AND unknown pre-install snapshots.
case_fw_preserves_preexisting_and_unknown() {
  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "yes" 2>"${STDERR_LOG}"
  assert_eq "c18 zero calls on yes" "$(wc -l < "${MOCK_IPT4_LOG}")" "0"
  assert_file_contains "c18 explains yes skip" "${STDERR_LOG}" "pre-start Docker chain state was 'yes'"

  cleanup_docker_firewall_family ipv4 "${IPTABLES_BIN}" "unknown" 2>>"${STDERR_LOG}"
  assert_eq "c18 zero calls on unknown" "$(wc -l < "${MOCK_IPT4_LOG}")" "0"
  assert_file_contains "c18 explains unknown skip" "${STDERR_LOG}" "pre-start Docker chain state was 'unknown'"
}

# Case 19: Snapshot detects no / yes / unknown cleanly (including Docker 29 topology & errors).
case_fw_snapshot() {
  cat > "${IPT4_FIXTURE_DIR}/filter.rules" <<'EOF'
-N ts-input
-A INPUT -j ts-input
EOF
  assert_eq "c19 snapshot clean with ts" "$(snapshot_docker_firewall_family ipv4 "${IPTABLES_BIN}")" "no"

  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  assert_eq "c19 snapshot detects docker29" "$(snapshot_docker_firewall_family ipv4 "${IPTABLES_BIN}")" "yes"

  rm -f "${IPT4_FIXTURE_DIR}/filter.rules"
  echo "permission denied" > "${IPT4_FIXTURE_DIR}/filter.err"
  assert_eq "c19 snapshot error returns unknown" "$(snapshot_docker_firewall_family ipv4 "${IPTABLES_BIN}")" "unknown"

  rm -f "${IPT4_FIXTURE_DIR}/filter.err"
  echo '-A FORWARD -m comment --comment "unclosed' > "${IPT4_FIXTURE_DIR}/filter.rules"
  assert_eq "c19 snapshot malformed returns unknown" "$(snapshot_docker_firewall_family ipv4 "${IPTABLES_BIN}")" "unknown"

  assert_eq "c19 snapshot missing bin" "$(snapshot_docker_firewall_family ipv4 "/nonexistent/iptables")" "unknown"
}

# Case 20: Full rollback with Docker 29 IPv4 & IPv6 topology removes builder BEFORE stopping dockerd,
# runs guarded IPv4+IPv6 cleanup leaving Tailscale byte-for-byte intact, and is idempotent.
case_rollback_builder_then_stop_then_fw_idempotent() {
  write_docker29_and_ts_v4 "${IPT4_FIXTURE_DIR}"
  write_docker29_and_ts_v6 "${IPT6_FIXTURE_DIR}"
  local ts4_before ts6_before
  ts4_before="$(extract_ts_lines "${IPT4_FIXTURE_DIR}")"
  ts6_before="$(extract_ts_lines "${IPT6_FIXTURE_DIR}")"

  TEMP_BUILDER_NAME="encp-rtbuild-test-1"
  PRE_DOCKERD_ACTIVE="no"
  PRE_DOCKERD_ENABLED="no"
  PRE_IPT4_HAS_DOCKER_CHAINS="no"
  PRE_IPT6_HAS_DOCKER_CHAINS="no"
  DOCKERD_START_ATTEMPTED="yes"
  DOCKERD_ENABLE_ATTEMPTED="yes"
  DID_DAEMON_RELOAD="yes"

  (exit 1) || rollback 2>"${STDERR_LOG}" || true

  assert_file_contains "c20 builder removed" "${MOCK_DOCKER_LOG}" "buildx rm --force encp-rtbuild-test-1"
  assert_file_contains "c20 dockerd stopped" "${MOCK_LOG}" "systemctl stop encrypt-platform-dockerd.service"
  assert_file_contains "c20 checked docker.socket" "${MOCK_LOG}" "systemctl is-active docker.socket"
  assert_file_not_contains "c20 v4 DOCKER gone" "${IPT4_FIXTURE_DIR}/filter.rules" "DOCKER"
  assert_file_not_contains "c20 v6 DOCKER gone" "${IPT6_FIXTURE_DIR}/filter.rules" "DOCKER"
  assert_eq "c20 v4 Tailscale untouched" "$(extract_ts_lines "${IPT4_FIXTURE_DIR}")" "${ts4_before}"
  assert_eq "c20 v6 Tailscale untouched" "$(extract_ts_lines "${IPT6_FIXTURE_DIR}")" "${ts6_before}"
  assert_file_contains "c20 clean msg" "${STDERR_LOG}" "Rollback complete."

  # Second call is a complete no-op (idempotent).
  local d1 s1 i4 i6
  d1="$(wc -l < "${MOCK_DOCKER_LOG}")"
  s1="$(wc -l < "${MOCK_LOG}")"
  i4="$(wc -l < "${MOCK_IPT4_LOG}")"
  i6="$(wc -l < "${MOCK_IPT6_LOG}")"
  (exit 1) || rollback 2>>"${STDERR_LOG}" || true
  assert_eq "c20 idempotent docker" "$(wc -l < "${MOCK_DOCKER_LOG}")" "$d1"
  assert_eq "c20 idempotent systemctl" "$(wc -l < "${MOCK_LOG}")" "$s1"
  assert_eq "c20 idempotent ipt4" "$(wc -l < "${MOCK_IPT4_LOG}")" "$i4"
  assert_eq "c20 idempotent ipt6" "$(wc -l < "${MOCK_IPT6_LOG}")" "$i6"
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
run_case build_rm_failure_retried_in_rollback case_build_rm_failure_retried_in_rollback
run_case fw_cleanup_docker29_v4_v6 case_fw_cleanup_docker29_v4_v6
run_case fw_refuses_when_daemon_or_socket_active_or_unknown case_fw_refuses_when_daemon_or_socket_active_or_unknown
run_case fw_fails_closed_unexpected_in_docker_chain case_fw_fails_closed_unexpected_in_docker_chain
run_case fw_fails_closed_unexpected_external_ref case_fw_fails_closed_unexpected_external_ref
run_case fw_fails_closed_tailscale_adjacent case_fw_fails_closed_tailscale_adjacent
run_case fw_cross_table_atomic_refusal case_fw_cross_table_atomic_refusal
run_case fw_independent_v4_v6 case_fw_independent_v4_v6
run_case fw_preserves_preexisting_and_unknown case_fw_preserves_preexisting_and_unknown
run_case fw_snapshot case_fw_snapshot
run_case rollback_builder_then_stop_then_fw_idempotent case_rollback_builder_then_stop_then_fw_idempotent

echo "ALL 20 INSTALLER HARNESS SCENARIOS PASSED."
