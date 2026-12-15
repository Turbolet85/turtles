#!/usr/bin/env bash
# scripts/ci-gates.sh — five-verb POSIX verification script for turtles CI and local contributors.
# Verbs: boot | run | status | cleanup | logs (zero daemons, zero HTTP endpoints).

set -euo pipefail

export PYTHONUTF8=1 PYTHONIOENCODING=utf-8

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

STATE_DIR="${TURTLES_CI_STATE_DIR:-${REPO_ROOT}/target/ci-gates}"
LOGS_DIR="${STATE_DIR}/logs"
SCRATCH_DIR="${STATE_DIR}/scratch"
STATUS_FILE="${STATE_DIR}/status.json"
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

now_utc() {
  date -u +"%Y-%m-%dT%H:%M:%SZ"
}

now_ms() {
  python3 -c 'import time; print(int(time.time() * 1000))'
}

ensure_state_dirs() {
  mkdir -p "${STATE_DIR}" "${LOGS_DIR}" "${SCRATCH_DIR}"
  chmod 700 "${STATE_DIR}" "${LOGS_DIR}" "${SCRATCH_DIR}"
}

emit_event() {
  local log_file="$1"
  local level="$2"
  local event_type="$3"
  local run_id="$4"
  local command_name="$5"
  local suite="$6"
  local exit_code="$7"
  local duration_ms="$8"
  local message="$9"
  local ts
  ts="$(now_utc)"

  jq -cn \
    --arg timestamp "${ts}" \
    --arg level "${level}" \
    --arg event_type "${event_type}" \
    --arg run_id "${run_id}" \
    --arg command "${command_name}" \
    --arg suite "${suite}" \
    --argjson exit_code "${exit_code}" \
    --argjson duration_ms "${duration_ms}" \
    --arg message "${message}" \
    '{timestamp:$timestamp,level:$level,event_type:$event_type,run_id:$run_id,command:$command,suite:$suite,exit_code:$exit_code,duration_ms:$duration_ms,message:$message}' \
    >> "${log_file}"
}

rotate_and_mirror_logs() {
  local latest_run_log="$1"
  if [ -f "${latest_run_log}" ]; then
    cp -f "${latest_run_log}" "${LOGS_DIR}/latest.jsonl"
  fi

  python3 - "${LOGS_DIR}" <<'PY'
import os, sys
logs_dir = sys.argv[1]
if not os.path.isdir(logs_dir):
    sys.exit(0)
entries = []
for name in os.listdir(logs_dir):
    if name.endswith(".jsonl") and name != "latest.jsonl":
        full = os.path.join(logs_dir, name)
        if os.path.isfile(full):
            entries.append((os.path.getmtime(full), name, full))
entries.sort(reverse=True)
for _, _, old_path in entries[10:]:
    try:
        os.remove(old_path)
    except OSError:
        pass
PY
}

write_status_atomic() {
  local state="$1"
  local run_id="$2"
  local suite="$3"
  local exit_code="$4"
  local started_at="$5"
  local finished_at="$6"
  local duration_ms="$7"
  local binary_version="$8"
  local rustc_version="$9"
  local last_error="${10}"
  local ci_log="${11}"

  local tmp_file
  tmp_file="$(mktemp "${STATE_DIR}/.status.json.XXXXXX")"
  jq -n \
    --arg state "${state}" \
    --arg run_id "${run_id}" \
    --arg suite "${suite}" \
    --argjson exit_code "${exit_code}" \
    --arg started_at "${started_at}" \
    --arg finished_at "${finished_at}" \
    --argjson duration_ms "${duration_ms}" \
    --arg binary_version "${binary_version}" \
    --arg rustc_version "${rustc_version}" \
    --arg last_error "${last_error}" \
    --arg ci_log "${ci_log}" \
    '{
      schema_version: 1,
      state: $state,
      run_id: $run_id,
      suite: $suite,
      exit_code: $exit_code,
      started_at: $started_at,
      finished_at: $finished_at,
      duration_ms: $duration_ms,
      binary_version: (if $binary_version == "" then null else $binary_version end),
      rustc_version: (if $rustc_version == "" then null else $rustc_version end),
      last_error: (if $last_error == "" then null else $last_error end),
      artifacts: {
        report_json: null,
        outcomes_jsonl: null,
        ci_log: (if $ci_log == "" then null else $ci_log end)
      }
    }' > "${tmp_file}"
  mv -f "${tmp_file}" "${STATUS_FILE}"
}

check_rustc_msrv() {
  local rustc_out
  rustc_out="$(rustc --version)"
  python3 - "${rustc_out}" <<'PY'
import re, sys
raw = sys.argv[1]
m = re.search(r"(\d+)\.(\d+)\.(\d+)", raw)
if not m:
    sys.stderr.write(f"Unable to parse rustc version: {raw}\n")
    sys.exit(1)
ver = tuple(int(x) for x in m.groups())
if ver < (1, 89, 0):
    sys.stderr.write(f"rustc {ver} is older than MSRV 1.89.0\n")
    sys.exit(1)
PY
}

check_runtime_template_sync() {
  local log_file="$1"
  local run_id="$2"
  local suite="$3"
  local t0
  t0="$(now_ms)"

  if [ -e "${REPO_ROOT}/crates/turtles-exec/runtime_template/Cargo.toml" ]; then
    local dur=$(( $(now_ms) - t0 ))
    emit_event "${log_file}" "error" "gate_check" "${run_id}" "runtime_template_sync" "${suite}" 1 "${dur}" \
      "Literal crates/turtles-exec/runtime_template/Cargo.toml is forbidden (must use Cargo.toml.tmpl)"
    return 1
  fi

  if [ -d "${REPO_ROOT}/crates/turtles-exec/runtime_template/src" ]; then
    if python3 - "${REPO_ROOT}/crates/turtles-runtime/src" "${REPO_ROOT}/crates/turtles-exec/runtime_template/src" <<'PY'
import os, sys
src_a, src_b = sys.argv[1], sys.argv[2]
def collect(root):
    files = {}
    for base, _, names in os.walk(root):
        for n in names:
            full = os.path.join(base, n)
            rel = os.path.relpath(full, root).replace("\\", "/")
            with open(full, "rb") as f:
                files[rel] = f.read()
    return files
if collect(src_a) != collect(src_b):
    sys.exit(1)
PY
    then
      local dur=$(( $(now_ms) - t0 ))
      emit_event "${log_file}" "info" "gate_check" "${run_id}" "runtime_template_sync" "${suite}" 0 "${dur}" \
        "runtime_template/src matches crates/turtles-runtime/src byte-for-byte"
      return 0
    else
      local dur=$(( $(now_ms) - t0 ))
      emit_event "${log_file}" "error" "gate_check" "${run_id}" "runtime_template_sync" "${suite}" 1 "${dur}" \
        "runtime_template/src diverged from crates/turtles-runtime/src"
      return 1
    fi
  fi

  local dur=$(( $(now_ms) - t0 ))
  emit_event "${log_file}" "info" "gate_check" "${run_id}" "runtime_template_sync" "${suite}" 0 "${dur}" \
    "runtime_template/src not materialized; verified no literal runtime_template/Cargo.toml"
  return 0
}

check_runtime_zero_deps() {
  local log_file="$1"
  local run_id="$2"
  local suite="$3"
  local t0
  t0="$(now_ms)"

  if cargo metadata --no-deps --format-version 1 | jq -e '
    .packages[]
    | select(.name == "turtles-runtime")
    | (.dependencies | all(.kind == "dev" and .name == "loom" and .target == "cfg(loom)"))
      and ((.dependencies | map(select(.kind == null or .kind == "build")) | length) == 0)
      and ((.dependencies | length) <= 1)
  ' >/dev/null; then
    local dur=$(( $(now_ms) - t0 ))
    emit_event "${log_file}" "info" "gate_check" "${run_id}" "turtles_runtime_zero_deps" "${suite}" 0 "${dur}" \
      "turtles-runtime has zero normal/build dependencies (only cfg(loom) dev-dep allowed)"
    return 0
  else
    local dur=$(( $(now_ms) - t0 ))
    emit_event "${log_file}" "error" "gate_check" "${run_id}" "turtles_runtime_zero_deps" "${suite}" 1 "${dur}" \
      "turtles-runtime must have zero normal/build dependencies (only cfg(loom) dev-dep loom allowed)"
    return 1
  fi
}

is_strict_tools() {
  [ "${CI:-}" = "true" ] || [ "${TURTLES_STRICT_TOOLS:-0}" = "1" ]
}

run_gate_cmd() {
  local log_file="$1"
  local run_id="$2"
  local suite="$3"
  local label="$4"
  shift 4

  local t0
  t0="$(now_ms)"
  set +e
  "$@"
  local rc=$?
  set -e
  local dur=$(( $(now_ms) - t0 ))

  if [ "${rc}" -eq 0 ]; then
    emit_event "${log_file}" "info" "gate_check" "${run_id}" "${label}" "${suite}" 0 "${dur}" "${label} passed"
  else
    emit_event "${log_file}" "error" "gate_check" "${run_id}" "${label}" "${suite}" "${rc}" "${dur}" "${label} failed with exit ${rc}"
  fi
  return "${rc}"
}

junit_test_count() {
  local junit_path="$1"
  if [ ! -f "${junit_path}" ]; then
    echo 0
    return
  fi
  python3 - "${junit_path}" <<'PY'
import sys, xml.etree.ElementTree as ET
try:
    root = ET.parse(sys.argv[1]).getroot()
    print(int(root.attrib.get("tests", "0")))
except Exception:
    print(0)
PY
}

cmd_boot() {
  ensure_state_dirs
  local run_id="boot-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  local log_file="${LOGS_DIR}/${run_id}.jsonl"
  local started_at
  started_at="$(now_utc)"
  local t0
  t0="$(now_ms)"
  local rustc_version
  rustc_version="$(rustc --version 2>/dev/null || echo "")"
  local binary_version=""
  local last_error=""
  local rc=0

  emit_event "${log_file}" "info" "boot_start" "${run_id}" "boot" "boot" 0 0 "Starting turtles CI gates boot"

  if ! check_rustc_msrv; then
    rc=1
    last_error="rustc version below MSRV 1.89.0"
  fi

  if [ "${rc}" -eq 0 ]; then
    if ! check_runtime_template_sync "${log_file}" "${run_id}" "boot"; then
      rc=1
      last_error="runtime_template sync check failed"
    fi
  fi

  if [ "${rc}" -eq 0 ]; then
    if ! run_gate_cmd "${log_file}" "${run_id}" "boot" "cargo_build_workspace" cargo build --workspace --locked; then
      rc=1
      last_error="cargo build --workspace --locked failed"
    fi
  fi

  if [ "${rc}" -eq 0 ]; then
    if ! run_gate_cmd "${log_file}" "${run_id}" "boot" "cargo_nextest_no_run" cargo nextest run --workspace --locked --no-run; then
      rc=1
      last_error="cargo nextest run --workspace --locked --no-run failed"
    fi
  fi

  if [ "${rc}" -eq 0 ]; then
    if ! run_gate_cmd "${log_file}" "${run_id}" "boot" "cargo_check_schema" cargo check -p turtles-model --features schema --locked; then
      rc=1
      last_error="cargo check -p turtles-model --features schema --locked failed"
    fi
  fi

  if [ "${rc}" -eq 0 ]; then
    local bin_turtles="${TARGET_DIR}/debug/turtles"
    local bin_cargo_turtles="${TARGET_DIR}/debug/cargo-turtles"
    local v1 v2
    v1="$("${bin_turtles}" --version)"
    v2="$("${bin_cargo_turtles}" turtles --version)"
    if [ "${v1}" != "${v2}" ]; then
      rc=1
      last_error="binary version mismatch: '${v1}' vs '${v2}'"
      emit_event "${log_file}" "error" "gate_check" "${run_id}" "binary_version_parity" "boot" 1 0 "${last_error}"
    else
      binary_version="${v1}"
      emit_event "${log_file}" "info" "gate_check" "${run_id}" "binary_version_parity" "boot" 0 0 "Dual binary version parity verified: ${binary_version}"
    fi
  fi

  local finished_at
  finished_at="$(now_utc)"
  local dur=$(( $(now_ms) - t0 ))
  local state="ready"
  if [ "${rc}" -ne 0 ]; then
    state="failed"
    emit_event "${log_file}" "error" "boot_complete" "${run_id}" "boot" "boot" "${rc}" "${dur}" "Boot failed: ${last_error}"
  else
    emit_event "${log_file}" "info" "boot_complete" "${run_id}" "boot" "boot" 0 "${dur}" "Boot completed cleanly"
  fi

  rotate_and_mirror_logs "${log_file}"
  write_status_atomic "${state}" "${run_id}" "boot" "${rc}" "${started_at}" "${finished_at}" "${dur}" "${binary_version}" "${rustc_version}" "${last_error}" "${log_file}"
  return "${rc}"
}

run_nextest_pass() {
  local log_file="$1"
  local run_id="$2"
  local pass="$3"
  local filter_expr="$4"
  shift 4

  local t0
  t0="$(now_ms)"
  local junit_src="${TARGET_DIR}/nextest/ci/junit.xml"
  rm -f "${junit_src}"

  local args=(nextest run --profile ci --locked --no-tests=pass "$@")
  if [ -n "${filter_expr}" ]; then
    args+=(-E "${filter_expr}")
  fi

  set +e
  cargo "${args[@]}"
  local rc=$?
  set -e
  local dur=$(( $(now_ms) - t0 ))

  local count=0
  if [ -f "${junit_src}" ]; then
    cp -f "${junit_src}" "${LOGS_DIR}/junit-${pass}.xml"
    count="$(junit_test_count "${LOGS_DIR}/junit-${pass}.xml")"
  fi

  if [ "${rc}" -eq 0 ]; then
    emit_event "${log_file}" "info" "test_pass" "${run_id}" "nextest_${pass}" "${pass}" 0 "${dur}" "Pass ${pass} succeeded (${count} tests)"
  else
    emit_event "${log_file}" "error" "test_pass" "${run_id}" "nextest_${pass}" "${pass}" "${rc}" "${dur}" "Pass ${pass} failed with exit ${rc}"
  fi

  LAST_PASS_TESTS="${count}"
  return "${rc}"
}

run_static_gates() {
  local log_file="$1"
  local run_id="$2"
  local failed=0

  run_gate_cmd "${log_file}" "${run_id}" "static-gates" "cargo_fmt" cargo fmt --all -- --check || failed=1
  run_gate_cmd "${log_file}" "${run_id}" "static-gates" "cargo_clippy" cargo clippy --workspace --all-targets -- -D warnings || failed=1
  run_gate_cmd "${log_file}" "${run_id}" "static-gates" "cargo_deny" cargo deny --locked check || failed=1
  run_gate_cmd "${log_file}" "${run_id}" "static-gates" "cargo_audit" cargo audit --deny warnings --file Cargo.lock || failed=1
  check_runtime_zero_deps "${log_file}" "${run_id}" "static-gates" || failed=1
  check_runtime_template_sync "${log_file}" "${run_id}" "static-gates" || failed=1
  run_gate_cmd "${log_file}" "${run_id}" "static-gates" "cargo_check_schema" cargo check -p turtles-model --features schema --locked || failed=1

  if command -v zizmor >/dev/null 2>&1; then
    run_gate_cmd "${log_file}" "${run_id}" "static-gates" "zizmor" zizmor --pedantic .github/workflows || failed=1
  else
    emit_event "${log_file}" "error" "gate_check" "${run_id}" "zizmor" "static-gates" 1 0 "Required tool 'zizmor' not found in PATH"
    failed=1
  fi

  if command -v gitleaks >/dev/null 2>&1; then
    mkdir -p "${TARGET_DIR}"
    local gitleaks_args=(detect --source . --config .gitleaks.toml --report-format json --report-path "${TARGET_DIR}/gitleaks.json" --redact)
    if [ ! -e "${REPO_ROOT}/.git" ]; then
      gitleaks_args+=(--no-git)
    fi
    run_gate_cmd "${log_file}" "${run_id}" "static-gates" "gitleaks" gitleaks "${gitleaks_args[@]}" || failed=1
  elif is_strict_tools; then
    emit_event "${log_file}" "error" "gate_check" "${run_id}" "gitleaks" "static-gates" 1 0 "Required strict-mode tool 'gitleaks' not found in PATH"
    failed=1
  else
    emit_event "${log_file}" "warn" "gate_check" "${run_id}" "gitleaks" "static-gates" 0 0 "Host tool 'gitleaks' not installed locally; skipped outside CI/TURTLES_STRICT_TOOLS"
  fi

  if command -v cargo-shear >/dev/null 2>&1; then
    run_gate_cmd "${log_file}" "${run_id}" "static-gates" "cargo_shear" cargo shear || failed=1
  elif is_strict_tools; then
    emit_event "${log_file}" "error" "gate_check" "${run_id}" "cargo_shear" "static-gates" 1 0 "Required strict-mode tool 'cargo-shear' not found in PATH"
    failed=1
  else
    emit_event "${log_file}" "warn" "gate_check" "${run_id}" "cargo_shear" "static-gates" 0 0 "Host tool 'cargo-shear' not installed locally; skipped outside CI/TURTLES_STRICT_TOOLS"
  fi

  if [ -f "${REPO_ROOT}/supply-chain/config.toml" ] \
    && [ -f "${REPO_ROOT}/supply-chain/audits.toml" ] \
    && [ -f "${REPO_ROOT}/supply-chain/imports.lock" ]; then
    if command -v cargo-vet >/dev/null 2>&1; then
      run_gate_cmd "${log_file}" "${run_id}" "static-gates" "cargo_vet" cargo vet --locked || failed=1
    elif is_strict_tools; then
      emit_event "${log_file}" "error" "gate_check" "${run_id}" "cargo_vet" "static-gates" 1 0 "Required strict-mode tool 'cargo-vet' not found in PATH"
      failed=1
    else
      emit_event "${log_file}" "warn" "gate_check" "${run_id}" "cargo_vet" "static-gates" 0 0 "Host tool 'cargo-vet' not installed locally; skipped outside CI/TURTLES_STRICT_TOOLS"
    fi
  else
    local vet_msg="Required cargo-vet ledger file(s) missing under supply-chain/ (expected config.toml, audits.toml, imports.lock)"
    echo "error: ${vet_msg}" >&2
    emit_event "${log_file}" "error" "gate_check" "${run_id}" "cargo_vet" "static-gates" 1 0 "${vet_msg}"
    failed=1
  fi

  return "${failed}"
}

cmd_run() {
  ensure_state_dirs

  local do_unit=0
  local do_integration=0
  local do_e2e=0
  local do_security=0
  local do_schema=0
  local do_chaos=0
  local do_perf=0
  local do_stand=0
  local do_static=0
  local filter_expr=""
  local any_suite=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --unit) do_unit=1; any_suite=1 ;;
      --integration) do_integration=1; any_suite=1 ;;
      --e2e) do_e2e=1; any_suite=1 ;;
      --security) do_security=1; any_suite=1 ;;
      --schema) do_schema=1; any_suite=1 ;;
      --chaos) do_chaos=1; any_suite=1 ;;
      --perf) do_perf=1; any_suite=1 ;;
      --stand) do_stand=1; any_suite=1 ;;
      --static-gates) do_static=1; any_suite=1 ;;
      --all)
        do_unit=1
        do_integration=1
        do_e2e=1
        do_security=1
        do_schema=1
        do_static=1
        any_suite=1
        ;;
      --filter)
        shift
        if [ "$#" -eq 0 ]; then
          echo "run: --filter requires an argument" >&2
          return 2
        fi
        filter_expr="$1"
        ;;
      *)
        echo "run: unknown option: $1" >&2
        return 2
        ;;
    esac
    shift
  done

  if [ "${any_suite}" -eq 0 ]; then
    do_unit=1
  fi

  local suites=()
  [ "${do_unit}" -eq 1 ] && suites+=("unit")
  [ "${do_integration}" -eq 1 ] && suites+=("integration")
  [ "${do_e2e}" -eq 1 ] && suites+=("e2e")
  [ "${do_security}" -eq 1 ] && suites+=("security")
  [ "${do_schema}" -eq 1 ] && suites+=("schema")
  [ "${do_chaos}" -eq 1 ] && suites+=("chaos")
  [ "${do_perf}" -eq 1 ] && suites+=("perf")
  [ "${do_stand}" -eq 1 ] && suites+=("stand")
  [ "${do_static}" -eq 1 ] && suites+=("static-gates")
  local suite_csv
  suite_csv="$(IFS=,; echo "${suites[*]}")"

  local run_id="run-$(date -u +%Y%m%dT%H%M%SZ)-$$"
  local log_file="${LOGS_DIR}/${run_id}.jsonl"
  local started_at
  started_at="$(now_utc)"
  local t0
  t0="$(now_ms)"
  local rustc_version
  rustc_version="$(rustc --version 2>/dev/null || echo "")"
  local binary_version=""
  if [ -x "${TARGET_DIR}/debug/turtles" ]; then
    binary_version="$("${TARGET_DIR}/debug/turtles" --version 2>/dev/null || echo "")"
  fi

  emit_event "${log_file}" "info" "run_start" "${run_id}" "run" "${suite_csv}" 0 0 "Starting suites: ${suite_csv}"

  local rc=0
  local last_error=""
  local ran_test_pass=0
  local total_tests=0
  LAST_PASS_TESTS=0

  if [ "${do_unit}" -eq 1 ]; then
    ran_test_pass=1
    if ! run_nextest_pass "${log_file}" "${run_id}" "unit" "${filter_expr}" --workspace --lib --bins; then
      rc=1
      last_error="unit pass failed"
    fi
    total_tests=$(( total_tests + LAST_PASS_TESTS ))
  fi

  if [ "${do_integration}" -eq 1 ]; then
    ran_test_pass=1
    local expr='binary(/^int_/)'
    [ -n "${filter_expr}" ] && expr="(${expr}) & (${filter_expr})"
    if ! run_nextest_pass "${log_file}" "${run_id}" "integration" "${expr}" --workspace; then
      rc=1
      last_error="integration pass failed"
    fi
    total_tests=$(( total_tests + LAST_PASS_TESTS ))
  fi

  if [ "${do_security}" -eq 1 ]; then
    ran_test_pass=1
    local expr='binary(/^sec_/)'
    [ -n "${filter_expr}" ] && expr="(${expr}) & (${filter_expr})"
    if ! run_nextest_pass "${log_file}" "${run_id}" "security" "${expr}" --workspace; then
      rc=1
      last_error="security pass failed"
    fi
    total_tests=$(( total_tests + LAST_PASS_TESTS ))
  fi

  if [ "${do_schema}" -eq 1 ]; then
    ran_test_pass=1
    if ! run_nextest_pass "${log_file}" "${run_id}" "schema_model" "${filter_expr}" -p turtles-model --features schema --test int_stores_and_schemas; then
      rc=1
      last_error="schema pass failed"
    fi
    total_tests=$(( total_tests + LAST_PASS_TESTS ))
    if ! run_nextest_pass "${log_file}" "${run_id}" "schema_report" "${filter_expr}" -p turtles-report --test int_exporters_and_schemas; then
      rc=1
      last_error="schema pass failed"
    fi
    total_tests=$(( total_tests + LAST_PASS_TESTS ))
  fi

  if [ "${do_e2e}" -eq 1 ]; then
    ran_test_pass=1
    local expr='binary(/^e2e_/)'
    [ -n "${filter_expr}" ] && expr="(${expr}) & (${filter_expr})"
    if ! run_nextest_pass "${log_file}" "${run_id}" "e2e" "${expr}" --workspace; then
      rc=1
      last_error="e2e pass failed"
    fi
    total_tests=$(( total_tests + LAST_PASS_TESTS ))
  fi

  if [ "${do_chaos}" -eq 1 ]; then
    ran_test_pass=1
    local expr='binary(/^chaos_/)'
    [ -n "${filter_expr}" ] && expr="(${expr}) & (${filter_expr})"
    if ! run_nextest_pass "${log_file}" "${run_id}" "chaos" "${expr}" --workspace --features turtles-exec/chaos-failpoints; then
      rc=1
      last_error="chaos pass failed"
    fi
    total_tests=$(( total_tests + LAST_PASS_TESTS ))
  fi

  if [ "${do_perf}" -eq 1 ]; then
    ran_test_pass=1
    local expr='binary(/^perf_/)'
    [ -n "${filter_expr}" ] && expr="(${expr}) & (${filter_expr})"
    if ! run_nextest_pass "${log_file}" "${run_id}" "perf" "${expr}" --release --workspace --test-threads 1; then
      rc=1
      last_error="perf pass failed"
    fi
    total_tests=$(( total_tests + LAST_PASS_TESTS ))
  fi

  if [ "${do_stand}" -eq 1 ]; then
    ran_test_pass=1
    local expr='binary(/^e2e_real_workspace_stand_parity$/)'
    [ -n "${filter_expr}" ] && expr="(${expr}) & (${filter_expr})"
    if ! run_nextest_pass "${log_file}" "${run_id}" "stand" "${expr}" --release --workspace; then
      rc=1
      last_error="stand pass failed"
    fi
    total_tests=$(( total_tests + LAST_PASS_TESTS ))
  fi

  if [ "${do_static}" -eq 1 ]; then
    if ! run_static_gates "${log_file}" "${run_id}"; then
      rc=1
      last_error="static-gates pass failed"
    fi
  fi

  if [ -n "${filter_expr}" ] && [ "${ran_test_pass}" -eq 1 ] && [ "${total_tests}" -eq 0 ] && [ "${rc}" -eq 0 ]; then
    rc=4
    last_error="filter '${filter_expr}' matched zero tests across selected passes"
    emit_event "${log_file}" "error" "filter_empty" "${run_id}" "run" "${suite_csv}" 4 0 "${last_error}"
  fi

  local finished_at
  finished_at="$(now_utc)"
  local dur=$(( $(now_ms) - t0 ))
  local state="ready"
  if [ "${rc}" -ne 0 ]; then
    state="failed"
    emit_event "${log_file}" "error" "run_complete" "${run_id}" "run" "${suite_csv}" "${rc}" "${dur}" "Run failed: ${last_error}"
  else
    emit_event "${log_file}" "info" "run_complete" "${run_id}" "run" "${suite_csv}" 0 "${dur}" "Run completed cleanly (${total_tests} tests)"
  fi

  rotate_and_mirror_logs "${log_file}"
  write_status_atomic "${state}" "${run_id}" "${suite_csv}" "${rc}" "${started_at}" "${finished_at}" "${dur}" "${binary_version}" "${rustc_version}" "${last_error}" "${log_file}"
  return "${rc}"
}

cmd_status() {
  local report_path=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --report)
        shift
        if [ "$#" -eq 0 ]; then
          echo "status: --report requires a path" >&2
          return 2
        fi
        report_path="$1"
        ;;
      *)
        echo "status: unknown option: $1" >&2
        return 2
        ;;
    esac
    shift
  done

  local base_json
  if [ -f "${STATUS_FILE}" ]; then
    base_json="$(cat "${STATUS_FILE}")"
  else
    local ts
    ts="$(now_utc)"
    base_json="$(jq -n --arg ts "${ts}" '{
      schema_version: 1,
      state: "unbooted",
      run_id: null,
      suite: null,
      exit_code: null,
      started_at: $ts,
      finished_at: $ts,
      duration_ms: 0,
      binary_version: null,
      rustc_version: null,
      last_error: null,
      artifacts: {
        report_json: null,
        outcomes_jsonl: null,
        ci_log: null
      }
    }')"
  fi

  if [ -n "${report_path}" ]; then
    if [ ! -f "${report_path}" ]; then
      echo "status: report file not found: ${report_path}" >&2
      return 1
    fi
    jq -n --argjson status "${base_json}" --slurpfile report "${report_path}" --arg rpath "${report_path}" \
      '$status | .artifacts.report_json = $rpath | .report_summary = $report[0]'
  else
    printf '%s\n' "${base_json}"
  fi
}

cmd_cleanup() {
  local purge_logs=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --purge-logs) purge_logs=1 ;;
      *)
        echo "cleanup: unknown option: $1" >&2
        return 2
        ;;
    esac
    shift
  done

  rm -rf "${SCRATCH_DIR}"
  rm -f "${STATUS_FILE}"

  if [ "${purge_logs}" -eq 1 ]; then
    rm -rf "${LOGS_DIR}"
  fi

  local tmp_base="${TMPDIR:-/tmp}"
  local current_uid
  current_uid="$(id -u)"
  python3 - "${tmp_base}" "${current_uid}" <<'PY'
import os, shutil, sys
tmp_base = sys.argv[1]
uid = int(sys.argv[2])
if os.path.isdir(tmp_base):
    for name in os.listdir(tmp_base):
        if name.startswith("turtles-scratch-"):
            full = os.path.join(tmp_base, name)
            try:
                st = os.lstat(full)
                if st.st_uid == uid:
                    if os.path.isdir(full) and not os.path.islink(full):
                        shutil.rmtree(full, ignore_errors=True)
                    else:
                        os.unlink(full)
            except OSError:
                pass
PY

  local remaining_scratch=0
  [ -e "${SCRATCH_DIR}" ] && remaining_scratch=1

  local remaining_temp
  remaining_temp="$(python3 - "${tmp_base}" "${current_uid}" <<'PY'
import os, sys
tmp_base = sys.argv[1]
uid = int(sys.argv[2])
count = 0
if os.path.isdir(tmp_base):
    for name in os.listdir(tmp_base):
        if name.startswith("turtles-scratch-"):
            full = os.path.join(tmp_base, name)
            try:
                if os.lstat(full).st_uid == uid:
                    count += 1
            except OSError:
                pass
print(count)
PY
)"

  local logs_purged_json="false"
  [ "${purge_logs}" -eq 1 ] && logs_purged_json="true"

  jq -n \
    --argjson remaining_scratch_dirs "${remaining_scratch}" \
    --argjson remaining_temp_artifacts "${remaining_temp}" \
    --argjson logs_purged "${logs_purged_json}" \
    '{
      remaining_scratch_dirs: $remaining_scratch_dirs,
      remaining_temp_artifacts: $remaining_temp_artifacts,
      logs_purged: $logs_purged
    }'

  if [ "${remaining_scratch}" -eq 0 ] && [ "${remaining_temp}" -eq 0 ]; then
    return 0
  fi
  return 1
}

cmd_logs() {
  local run_id=""
  local tail_n=200
  local outcomes_path=""

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --run-id)
        shift
        if [ "$#" -eq 0 ]; then
          echo "logs: --run-id requires a value" >&2
          return 2
        fi
        run_id="$1"
        ;;
      --tail)
        shift
        if [ "$#" -eq 0 ]; then
          echo "logs: --tail requires an integer" >&2
          return 2
        fi
        tail_n="$1"
        ;;
      --outcomes)
        shift
        if [ "$#" -eq 0 ]; then
          echo "logs: --outcomes requires a path" >&2
          return 2
        fi
        outcomes_path="$1"
        ;;
      *)
        echo "logs: unknown option: $1" >&2
        return 2
        ;;
    esac
    shift
  done

  local target_file=""
  if [ -n "${outcomes_path}" ]; then
    target_file="${outcomes_path}"
  elif [ -n "${run_id}" ]; then
    target_file="${LOGS_DIR}/${run_id}.jsonl"
  else
    target_file="${LOGS_DIR}/latest.jsonl"
  fi

  if [ ! -f "${target_file}" ]; then
    echo "logs: file not found: ${target_file}" >&2
    return 1
  fi

  tail -n "${tail_n}" "${target_file}" | jq -c '.'
}

case "${1:-}" in
  boot)
    shift
    cmd_boot "$@"
    ;;
  run)
    shift
    cmd_run "$@"
    ;;
  status)
    shift
    cmd_status "$@"
    ;;
  cleanup)
    shift
    cmd_cleanup "$@"
    ;;
  logs)
    shift
    cmd_logs "$@"
    ;;
  *)
    echo "Usage: $0 {boot|run|status|cleanup|logs}" >&2
    exit 2
    ;;
esac
