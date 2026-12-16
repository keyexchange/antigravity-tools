#!/usr/bin/env bash
# Standalone launcher for the Antigravity Guard Python edition (agy-guard-py).
# Author: Professor Ash (ash@keyexchange.org)
# License: Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"

if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  printf 'Error: %s was not found on PATH.\n' "${PYTHON_BIN}" >&2
  exit 1
fi

if ! "${PYTHON_BIN}" -B -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  printf 'Error: Python 3.11 or newer is required.\n' >&2
  exit 1
fi

is_implicit_serve() {
  if [[ $# -eq 0 ]]; then
    return 0
  fi
  case "$1" in
    -h|--help|-V|--version) return 1 ;;
    -*) return 0 ;;
    *) return 1 ;;
  esac
}

has_clipboard_tool() {
  command -v pbcopy >/dev/null 2>&1 \
    || command -v wl-copy >/dev/null 2>&1 \
    || command -v xclip >/dev/null 2>&1 \
    || command -v xsel >/dev/null 2>&1
}

copy_to_clipboard() {
  local secret_val="$1"
  if command -v pbcopy >/dev/null 2>&1; then
    printf '%s' "${secret_val}" | pbcopy
    return 0
  fi
  if command -v wl-copy >/dev/null 2>&1; then
    printf '%s' "${secret_val}" | wl-copy
    return 0
  fi
  if command -v xclip >/dev/null 2>&1; then
    printf '%s' "${secret_val}" | xclip -selection clipboard
    return 0
  fi
  if command -v xsel >/dev/null 2>&1; then
    printf '%s' "${secret_val}" | xsel --clipboard --input
    return 0
  fi
  return 1
}

copy_token=0
has_token_file=0
require_token=0
forward_args=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --copy-token)
      copy_token=1
      shift
      ;;
    --token-file)
      has_token_file=1
      forward_args+=("$1")
      if [[ $# -ge 2 ]]; then
        forward_args+=("$2")
        shift 2
      else
        shift
      fi
      ;;
    --token-file=*)
      has_token_file=1
      forward_args+=("$1")
      shift
      ;;
    --require-token)
      require_token=1
      forward_args+=("$1")
      shift
      ;;
    *)
      forward_args+=("$1")
      shift
      ;;
  esac
done

serving=0
cmd_args=()
if is_implicit_serve ${forward_args[@]+"${forward_args[@]}"}; then
  serving=1
  cmd_args=(serve ${forward_args[@]+"${forward_args[@]}"})
else
  cmd_args=(${forward_args[@]+"${forward_args[@]}"})
  if [[ "${#forward_args[@]}" -gt 0 && "${forward_args[0]}" == "serve" ]]; then
    serving=1
  fi
fi

# Never fail-closed-trigger or generate tokens for `serve --help`.
asking_help=0
for arg in ${cmd_args[@]+"${cmd_args[@]}"}; do
  case "${arg}" in
    -h|--help|-V|--version)
      asking_help=1
      ;;
  esac
done

if [[ "${copy_token}" -eq 1 && "${serving}" -eq 1 && "${asking_help}" -eq 0 ]]; then
  if [[ -z "${AGY_GUARD_TOKEN:-}" && "${has_token_file}" -eq 0 ]]; then
    if [[ "${require_token}" -eq 1 || "${AGY_GUARD_ENV:-}" == "production" ]]; then
      printf 'Error: --copy-token cannot generate an ephemeral token when --require-token or AGY_GUARD_ENV=production is set. Provide AGY_GUARD_TOKEN or --token-file.\n' >&2
      exit 2
    fi
    if ! has_clipboard_tool; then
      printf 'Warning: no clipboard tool (pbcopy, wl-copy, xclip, xsel) found; the server will print its ephemeral token to stderr instead.\n' >&2
    else
      generated_token="$("${PYTHON_BIN}" -B -c 'import secrets; print(secrets.token_urlsafe(32))')"
      export AGY_GUARD_TOKEN="${generated_token}"
      printf 'Generated ephemeral AGY_GUARD_TOKEN for this session (instance-isolated).\n' >&2
    fi
  fi
  if [[ -n "${AGY_GUARD_TOKEN:-}" ]]; then
    if copy_to_clipboard "${AGY_GUARD_TOKEN}"; then
      printf 'Copied admin token to clipboard.\n' >&2
    else
      printf 'Warning: no clipboard tool (pbcopy, wl-copy, xclip, xsel) found; token not copied.\n' >&2
    fi
  elif [[ "${has_token_file}" -eq 1 ]]; then
    printf 'Warning: --copy-token skipped because --token-file is set.\n' >&2
  fi
fi

export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"

exec "${PYTHON_BIN}" -B -m agy_guard ${cmd_args[@]+"${cmd_args[@]}"}
