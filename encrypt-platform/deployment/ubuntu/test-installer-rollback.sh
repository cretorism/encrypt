#!/usr/bin/env bash
# Safe mocked-command harness for install-isolated-runtime.sh rollback() behavior.
# Requires NO root, NO real systemd, and makes NO changes outside a temporary directory.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER="${SCRIPT_DIR}/install-isolated-runtime.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

ROLLBACK_FN="${WORK}/rollback.sh"
python3 - "${INSTALLER}" "${ROLLBACK_FN}" <<'PY'
import sys

src, dst = sys.argv[1:3]
with open(src, "r", encoding="utf-8") as fh:
    lines = fh.readlines()

buf = []
in_fn = False
for line in lines:
    if line.startswith("rollback() {"):
        in_fn = True
    if in_fn:
        buf.append(line)
        if line.rstrip("\r\n") == "}":
            break

if not buf or not buf[0].startswith("rollback() {") or buf[-1].rstrip("\r\n") != "}":
    sys.exit("error: could not extract rollback() from install-isolated-runtime.sh")

with open(dst, "w", encoding="utf-8") as fh:
    fh.writelines(buf)
PY

MOCK_BIN="${WORK}/mock-bin"
mkdir -p "${MOCK_BIN}"

cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >> "${MOCK_LOG}"
if [[ -n "${FAIL_SYSTEMCTL_MATCH:-}" && "$*" == *"${FAIL_SYSTEMCTL_MATCH}"* ]]; then
  echo "mock systemctl failure: $*" >&2
  exit 1
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/systemctl"

assert_eq() {
  local label="$1" got="$2" want="$3"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL [${label}]: got=${got!r} want=${want!r}" >&2
    exit 1
  fi
}

assert_file_contains() {
  local label="$1" file="$2" needle="$3"
  if ! grep -Fq -- "$needle" "$file"; then
    echo "FAIL [${label}]: ${file} missing ${needle!r}" >&2
    cat "$file" >&2
    exit 1
  fi
}

assert_file_not_contains() {
  local label="$1" file="$2" needle="$3"
  if grep -Fq -- "$needle" "$file"; then
    echo "FAIL [${label}]: ${file} unexpectedly contains ${needle!r}" >&2
    cat "$file" >&2
    exit 1
  fi
}

run_case() {
  local name="$1"
  shift
  local case_dir="${WORK}/${name}"
  mkdir -p "${case_dir}"
  echo "--- Running rollback case: ${name} ---"
  MOCK_LOG="${case_dir}/systemctl.log"
  STDERR_LOG="${case_dir}/stderr.log"
  : > "${MOCK_LOG}"
  : > "${STDERR_LOG}"
  (
    set -euo pipefail
    export MOCK_LOG
    export SYSTEMCTL_BIN="${MOCK_BIN}/systemctl"
    export CTD_UNIT_NAME="encrypt-platform-containerd.service"
    export DOCKERD_UNIT_NAME="encrypt-platform-dockerd.service"
    export INSTALL_COMPLETE="no"
    export ROLLBACK_DONE="no"
    export ROLLBACK_ERRORS=0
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
    export BACKUP_DIR=""
    CREATED_FILES=()
    CREATED_DIRS=()
    BACKUP_COPIES=()
    # shellcheck source=/dev/null
    source "${ROLLBACK_FN}"
    "$@"
  )
  echo "PASS [${name}]"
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
  local d="${WORK}/fresh_partial_dockerd"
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

  local got
  got="$(tr '\n' '|' < "${MOCK_LOG}")"
  assert_eq "c3 reload then restart order" "$got" \
    "systemctl daemon-reload|systemctl restart encrypt-platform-containerd.service|systemctl restart encrypt-platform-dockerd.service|"
}

# Case 4: Upgrade failure with mixed pre-existing states (ctd active+enabled, dockerd inactive+disabled).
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
  local got
  got="$(tr '\n' '|' < "${MOCK_LOG}")"
  assert_eq "c4 exact mixed sequence" "$got" \
    "systemctl stop encrypt-platform-dockerd.service|systemctl disable encrypt-platform-dockerd.service|systemctl daemon-reload|systemctl restart encrypt-platform-containerd.service|"
}

# Case 5: Rollback error reporting when restore backup is missing and systemctl restart fails.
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

# Case 6: Idempotency — calling rollback twice only performs actions once.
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

run_case fresh_partial_ctd case_fresh_partial_ctd
run_case fresh_partial_dockerd case_fresh_partial_dockerd
run_case upgrade_active_both case_upgrade_active_both
run_case upgrade_mixed_state case_upgrade_mixed_state
run_case rollback_reports_errors case_rollback_reports_errors
run_case idempotent case_idempotent

echo "ALL 6 ROLLBACK HARNESS SCENARIOS PASSED."
