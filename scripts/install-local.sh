#!/usr/bin/env bash
set -euo pipefail

export CARGO_TERM_COLOR=never

CALLER_PWD="$(pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: scripts/install-local.sh [OPTIONS]

Build and install release binaries (`turtles` and `cargo-turtles`) from this checkout
using `--locked` and default features only, then verify dual-binary version parity.

Options:
  --root <dir>, --prefix <dir>  Install prefix (default: ${CARGO_HOME:-$HOME/.cargo})
  --offline                     Enforce offline Cargo build (default)
  --allow-network               Allow Cargo to fetch missing locked crates
  -h, --help                    Show this help message and exit
EOF
}

fail_usage() {
  printf 'install-local: error: %s\n' "$1" >&2
  exit 2
}

fail_runtime() {
  printf 'install-local: error: %s\n' "$1" >&2
  exit 1
}

has_control_chars() {
  local value="$1"
  local stripped
  stripped="$(printf '%sx' "${value}" | LC_ALL=C tr -d '\001-\037\177')"
  [ "${stripped}" != "${value}x" ]
}

is_blank() {
  local value="$1"
  local stripped
  stripped="$(printf '%s' "${value}" | LC_ALL=C tr -d ' \t\r\n')"
  [ -z "${stripped}" ]
}

has_parent_segment() {
  local value="$1"
  case "/${value}/" in
    */../*) return 0 ;;
    *) return 1 ;;
  esac
}

strip_trailing_slashes() {
  local p="$1"
  while [ "${#p}" -gt 1 ] && [ "${p%/}" != "${p}" ]; do
    p="${p%/}"
  done
  printf '%s' "${p}"
}

validate_dir_path() {
  local label="$1"
  local raw="$2"
  if is_blank "${raw}"; then
    fail_usage "${label} must not be empty"
  fi
  if has_control_chars "${raw}"; then
    fail_usage "${label} must not contain control characters"
  fi
  if has_parent_segment "${raw}"; then
    fail_usage "${label} must not contain '..' path segments"
  fi
}

INSTALL_ROOT=""
INSTALL_ROOT_SET=0
OFFLINE=1

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --offline)
      OFFLINE=1
      shift
      ;;
    --allow-network)
      OFFLINE=0
      shift
      ;;
    --root|--prefix)
      if [ "$#" -lt 2 ]; then
        fail_usage "$1 requires a directory argument"
      fi
      INSTALL_ROOT="$2"
      INSTALL_ROOT_SET=1
      shift 2
      ;;
    --root=*|--prefix=*)
      INSTALL_ROOT="${1#*=}"
      INSTALL_ROOT_SET=1
      shift
      ;;
    -*)
      fail_usage "unknown option: $1"
      ;;
    *)
      fail_usage "unexpected positional argument: $1"
      ;;
  esac
done

if [ "${INSTALL_ROOT_SET}" -eq 0 ]; then
  if [ -n "${CARGO_HOME:-}" ]; then
    INSTALL_ROOT="${CARGO_HOME}"
  elif [ -n "${HOME:-}" ]; then
    INSTALL_ROOT="${HOME}/.cargo"
  else
    fail_usage "install prefix not specified and neither CARGO_HOME nor HOME is set"
  fi
fi

validate_dir_path "install prefix" "${INSTALL_ROOT}"
if [[ "${INSTALL_ROOT}" != /* ]]; then
  INSTALL_ROOT="${CALLER_PWD}/${INSTALL_ROOT}"
fi
INSTALL_ROOT="$(strip_trailing_slashes "${INSTALL_ROOT}")"

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
validate_dir_path "target directory" "${TARGET_DIR}"
if [[ "${TARGET_DIR}" != /* ]]; then
  TARGET_DIR="${CALLER_PWD}/${TARGET_DIR}"
fi
TARGET_DIR="$(strip_trailing_slashes "${TARGET_DIR}")"

if [ -L "${INSTALL_ROOT}" ]; then
  fail_usage "install prefix must not be a symlink"
fi
if [ -e "${INSTALL_ROOT}" ] && [ ! -d "${INSTALL_ROOT}" ]; then
  fail_usage "install prefix exists and is not a directory"
fi

BIN_DIR="${INSTALL_ROOT}/bin"
if [ -L "${BIN_DIR}" ]; then
  fail_usage "install bin directory must not be a symlink"
fi
if [ -e "${BIN_DIR}" ] && [ ! -d "${BIN_DIR}" ]; then
  fail_usage "install bin path exists and is not a directory"
fi

BIN_TURTLES="${BIN_DIR}/turtles"
BIN_CARGO_TURTLES="${BIN_DIR}/cargo-turtles"
for bin_path in "${BIN_TURTLES}" "${BIN_CARGO_TURTLES}"; do
  if [ -L "${bin_path}" ]; then
    fail_usage "installed binary path must not be a symlink"
  fi
  if [ -e "${bin_path}" ] && [ ! -f "${bin_path}" ]; then
    fail_usage "installed binary path exists and is not a regular file"
  fi
done

if [ -L "${TARGET_DIR}" ]; then
  fail_usage "target directory must not be a symlink"
fi
if [ -e "${TARGET_DIR}" ] && [ ! -d "${TARGET_DIR}" ]; then
  fail_usage "target directory exists and is not a directory"
fi

for required_manifest in \
  "${REPO_ROOT}/Cargo.toml" \
  "${REPO_ROOT}/Cargo.lock" \
  "${REPO_ROOT}/crates/turtles-cli/Cargo.toml"
do
  if [ -L "${required_manifest}" ] || [ ! -f "${required_manifest}" ]; then
    fail_runtime "required workspace file missing or invalid: ${required_manifest}"
  fi
done

parse_workspace_version() {
  local manifest="$1"
  local in_section=0
  local line=""
  local version=""
  while IFS= read -r line || [ -n "${line}" ]; do
    line="${line%$'\r'}"
    if [[ "${line}" =~ ^[[:space:]]*\[workspace\.package\][[:space:]]*(#.*)?$ ]]; then
      in_section=1
      continue
    fi
    if [ "${in_section}" -eq 1 ] && [[ "${line}" =~ ^[[:space:]]*\[ ]]; then
      break
    fi
    if [ "${in_section}" -eq 1 ]; then
      if [[ "${line}" =~ ^[[:space:]]*version[[:space:]]*=[[:space:]]*\"([0-9]+\.[0-9]+\.[0-9]+)\"[[:space:]]*(#.*)?$ ]]; then
        version="${BASH_REMATCH[1]}"
        break
      fi
    fi
  done < "${manifest}"
  if [ -z "${version}" ]; then
    fail_runtime "failed to parse [workspace.package] version from Cargo.toml"
  fi
  printf '%s' "${version}"
}

EXPECTED_VERSION="$(parse_workspace_version "${REPO_ROOT}/Cargo.toml")"
CARGO_BIN="${CARGO:-cargo}"

cd "${REPO_ROOT}"

TREE_ARGS=(tree -p turtles-cli -e normal --locked)
INSTALL_ARGS=(install --path "${REPO_ROOT}/crates/turtles-cli" --bins --profile release --locked)
if [ "${OFFLINE}" -eq 1 ]; then
  TREE_ARGS+=(--offline)
  INSTALL_ARGS+=(--offline)
fi
INSTALL_ARGS+=(--force --no-track --root "${INSTALL_ROOT}" --target-dir "${TARGET_DIR}")

VERIFY_TMP="$(mktemp -d "${TMPDIR:-/tmp}/turtles-install-local.XXXXXX")"
cleanup() {
  rm -rf "${VERIFY_TMP}"
}
trap cleanup EXIT

TREE_OUT="${VERIFY_TMP}/cargo-tree.out"
TREE_ERR="${VERIFY_TMP}/cargo-tree.err"
if ! "${CARGO_BIN}" "${TREE_ARGS[@]}" >"${TREE_OUT}" 2>"${TREE_ERR}"; then
  cat "${TREE_ERR}" >&2
  if [ "${OFFLINE}" -eq 1 ]; then
    fail_runtime "offline dependency check failed; pre-populate the Cargo cache with 'cargo fetch --locked' or re-run with '--allow-network'"
  fi
  fail_runtime "dependency graph check failed"
fi

for forbidden_crate in faultkit loom generator serial_test proptest mockall hdrhistogram; do
  if grep -Eq "(^|[^A-Za-z0-9_-])${forbidden_crate}([^A-Za-z0-9_-]|$)" "${TREE_OUT}"; then
    fail_runtime "forbidden crate '${forbidden_crate}' found in turtles-cli normal dependency graph"
  fi
done

if ! env -u CARGO_INSTALL_ROOT "${CARGO_BIN}" "${INSTALL_ARGS[@]}" >&2; then
  if [ "${OFFLINE}" -eq 1 ]; then
    fail_runtime "offline release install failed; pre-populate the Cargo cache with 'cargo fetch --locked' or re-run with '--allow-network'"
  fi
  fail_runtime "release install failed"
fi

for bin_path in "${BIN_TURTLES}" "${BIN_CARGO_TURTLES}"; do
  if [ -L "${bin_path}" ] || [ ! -f "${bin_path}" ] || [ ! -x "${bin_path}" ]; then
    fail_runtime "installed binary missing, non-executable, or symlink: ${bin_path}"
  fi
done

verify_binary_version() {
  local bin_path="$1"
  shift
  local out_file="${VERIFY_TMP}/verify.out"
  local err_file="${VERIFY_TMP}/verify.err"
  : > "${out_file}"
  : > "${err_file}"
  if ! env -u RUST_LOG -u OTEL_EXPORTER_OTLP_ENDPOINT -u TURTLES_MUTANT_ID -u TURTLES_REACH_OUT \
    "${bin_path}" "$@" >"${out_file}" 2>"${err_file}"; then
    fail_runtime "version check failed for ${bin_path}"
  fi
  if [ -s "${err_file}" ]; then
    fail_runtime "version check emitted non-empty stderr for ${bin_path}"
  fi
  local raw_out
  raw_out="$(cat "${out_file}"; printf 'x')"
  raw_out="${raw_out%x}"
  local expected_out="turtles ${EXPECTED_VERSION}"$'\n'
  if [ "${raw_out}" != "${expected_out}" ]; then
    fail_runtime "version output mismatch for ${bin_path}: expected 'turtles ${EXPECTED_VERSION}'"
  fi
  local line_out="${raw_out%$'\n'}"
  if has_control_chars "${line_out}"; then
    fail_runtime "version output contained control bytes for ${bin_path}"
  fi
}

verify_binary_version "${BIN_TURTLES}" --version
verify_binary_version "${BIN_CARGO_TURTLES}" turtles --version

printf 'install-local: installed turtles %s (turtles, cargo-turtles)\n' "${EXPECTED_VERSION}"
