#!/usr/bin/env bash
# Unified single-command launcher for Antigravity Guard (agy-guard).
# Author: Professor Ash (ash@keyexchange.org)
# License: Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION_FILE="${SCRIPT_DIR}/VERSION"
APP_VERSION="1.2.0"
if [[ -f "${VERSION_FILE}" ]]; then
  APP_VERSION="$(tr -d '[:space:]' < "${VERSION_FILE}")"
fi

print_help() {
  cat <<EOF
Antigravity Guard (${APP_VERSION}) — single-command launcher

Usage:
  ./run.sh [LAUNCHER_OPTIONS] [COMMAND] [COMMAND_OPTIONS]

When COMMAND is omitted (or starts with a flag such as --open or --memory),
the launcher starts the web console and API server (\`serve\`).

Launcher options:
  --edition auto|python|rust   Select backend edition (default: auto)
  --python                     Shorthand for --edition python
  --rust                       Shorthand for --edition rust
  --podman                     Run the Rust edition inside a Podman container
  --build                      Rebuild web/dist (+ sync) and build Rust if selected
  --copy-token                 Copy admin token to clipboard (or generate one in dev)
  -V, --version                Print launcher version and exit
  -h, --help                   Show this help text and exit
  --                           Pass all remaining arguments directly to the edition

Common examples:
  ./run.sh                             Start on http://127.0.0.1:8765 (auto edition)
  ./run.sh --memory --open             Start in RAM-only mode and open the browser
  ./run.sh --copy-token --open         Copy an ephemeral dev token and open the UI
  ./run.sh --python --port 8766        Force the Python edition on port 8766
  ./run.sh --rust --open               Force the Rust edition (native or Podman)
  ./run.sh --rust --podman --open      Run the Rust edition in Podman, open on host
  ./run.sh smart                       One-shot NVMe SMART check
  ./run.sh check --json                One-shot health score JSON
  ./run.sh scan --json                 One-shot Antigravity forensic scan
  ./run.sh doctor                      Verify host tools and permissions
  ./run.sh bench-storage --samples 300 Measure storage write amplification
  ./run.sh serve --help                Show all backend server flags

Convenience wrappers:
  ./run-python.sh [ARGS...]            Equivalent to ./run.sh --python [ARGS...]
  ./run-rust.sh [ARGS...]              Equivalent to ./run.sh --rust [ARGS...]

Production mode:
  Set AGY_GUARD_TOKEN (or pass --token-file PATH) together with --require-token
  or AGY_GUARD_ENV=production. --copy-token never generates an ephemeral token
  when --require-token or AGY_GUARD_ENV=production is active.
EOF
}

edition="${AGY_GUARD_EDITION:-auto}"
explicit_edition=0
use_podman="${AGY_GUARD_USE_PODMAN:-0}"
do_build=0
copy_token=0
forward_args=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --edition)
      if [[ $# -lt 2 ]]; then
        printf 'Error: --edition requires a value (auto, python, or rust).\n' >&2
        exit 2
      fi
      edition="$2"
      explicit_edition=1
      shift 2
      ;;
    --edition=*)
      edition="${1#*=}"
      explicit_edition=1
      shift
      ;;
    --python)
      edition="python"
      explicit_edition=1
      shift
      ;;
    --rust)
      edition="rust"
      explicit_edition=1
      shift
      ;;
    --podman)
      use_podman=1
      if [[ "${edition}" == "auto" ]]; then
        edition="rust"
      fi
      shift
      ;;
    --build)
      do_build=1
      shift
      ;;
    --copy-token)
      copy_token=1
      shift
      ;;
    -h|--help)
      if [[ "${#forward_args[@]}" -eq 0 && "${explicit_edition}" -eq 0 ]]; then
        print_help
        exit 0
      fi
      forward_args+=("$1")
      shift
      ;;
    -V|--version)
      if [[ "${#forward_args[@]}" -eq 0 ]]; then
        printf 'agy-guard %s\n' "${APP_VERSION}"
        exit 0
      fi
      forward_args+=("$1")
      shift
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        forward_args+=("$1")
        shift
      done
      ;;
    *)
      forward_args+=("$1")
      shift
      ;;
  esac
done

case "${edition}" in
  auto|python|rust) ;;
  *)
    printf 'Error: unsupported --edition %q (expected auto, python, or rust).\n' "${edition}" >&2
    exit 2
    ;;
esac

if [[ "${edition}" == "python" && "${use_podman}" == "1" ]]; then
  printf 'Error: --podman applies to the Rust edition only (use deploy/Containerfile.python for containerized Python).\n' >&2
  exit 2
fi

is_python_ready() {
  local py_bin="${PYTHON_BIN:-python3}"
  command -v "${py_bin}" >/dev/null 2>&1 || return 1
  "${py_bin}" -B -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}

is_rust_binary_runnable() {
  local bin="$1"
  [[ -x "${bin}" ]] || return 1
  "${bin}" version >/dev/null 2>&1
}

if [[ "${edition}" == "auto" ]]; then
  rust_rel="${SCRIPT_DIR}/rust/target/release/agy-guard"
  if [[ "${use_podman}" == "1" ]]; then
    edition="rust"
  elif is_rust_binary_runnable "${rust_rel}"; then
    edition="rust"
  elif is_python_ready; then
    if [[ -x "${rust_rel}" ]]; then
      printf 'Note: rust/target/release/agy-guard cannot run on this host; using Python edition.\n' >&2
    fi
    edition="python"
  elif command -v cargo >/dev/null 2>&1 || command -v podman >/dev/null 2>&1; then
    edition="rust"
  else
    printf 'Error: no runnable edition found. Install Python 3.11+, Rust/Cargo, or Podman.\n' >&2
    exit 1
  fi
fi

if [[ "${do_build}" -eq 1 ]]; then
  if command -v npm >/dev/null 2>&1 && [[ -d "${SCRIPT_DIR}/web" ]]; then
    if [[ ! -f "${SCRIPT_DIR}/web/node_modules/typescript/bin/tsc" ]]; then
      printf 'Installing TypeScript compiler in web/...\n' >&2
      (cd "${SCRIPT_DIR}/web" && npm install --no-audit --no-fund --no-package-lock) >&2
    fi
    printf 'Building web/dist...\n' >&2
    (cd "${SCRIPT_DIR}/web" && npm run build) >&2
    if is_python_ready; then
      printf 'Syncing contracts and web assets...\n' >&2
      PYTHONDONTWRITEBYTECODE=1 "${PYTHON_BIN:-python3}" -B "${SCRIPT_DIR}/scripts/sync_assets.py" >&2
    fi
  else
    printf 'Note: npm not found; skipping web/dist rebuild and using committed assets.\n' >&2
  fi
fi

if [[ "${copy_token}" -eq 1 ]]; then
  forward_args=(--copy-token ${forward_args[@]+"${forward_args[@]}"})
fi

if [[ "${edition}" == "python" ]]; then
  exec "${SCRIPT_DIR}/python/run.sh" ${forward_args[@]+"${forward_args[@]}"}
fi

if [[ "${do_build}" -eq 1 ]]; then
  forward_args=(--build ${forward_args[@]+"${forward_args[@]}"})
fi
if [[ "${use_podman}" == "1" ]]; then
  export AGY_GUARD_USE_PODMAN=1
fi
exec "${SCRIPT_DIR}/rust/run.sh" ${forward_args[@]+"${forward_args[@]}"}
