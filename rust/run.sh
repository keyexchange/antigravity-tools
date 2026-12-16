#!/usr/bin/env bash
# Standalone launcher for the Antigravity Guard Rust edition (agy-guard-rs).
# Author: Professor Ash (ash@keyexchange.org)
# License: Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELEASE_BIN="${SCRIPT_DIR}/target/release/agy-guard"
DEBUG_BIN="${SCRIPT_DIR}/target/debug/agy-guard"
WEB_DIR="${AGY_GUARD_WEB_DIR:-${SCRIPT_DIR}/dist}"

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

is_binary_runnable() {
  local bin="$1"
  [[ -x "${bin}" ]] || return 1
  "${bin}" version >/dev/null 2>&1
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

generate_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -B -c 'import secrets; print(secrets.token_urlsafe(32), end="")'
    return 0
  fi
  head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
}

open_url_when_ready() {
  local port="$1"
  local url="http://127.0.0.1:${port}"
  local health="${url}/healthz"
  local opener=""
  if command -v open >/dev/null 2>&1; then
    opener="open"
  elif command -v xdg-open >/dev/null 2>&1; then
    opener="xdg-open"
  else
    printf 'Note: no browser opener (open, xdg-open) found; open %s manually.\n' "${url}" >&2
    return 0
  fi
  local i=0
  while [[ "${i}" -lt 120 ]]; do
    if command -v curl >/dev/null 2>&1; then
      if curl -fsS --max-time 1 "${health}" >/dev/null 2>&1; then
        "${opener}" "${url}" >/dev/null 2>&1 || printf 'Warning: failed to open %s.\n' "${url}" >&2
        return 0
      fi
    elif command -v python3 >/dev/null 2>&1; then
      if python3 -B -c "import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=1)" "${health}" >/dev/null 2>&1; then
        "${opener}" "${url}" >/dev/null 2>&1 || printf 'Warning: failed to open %s.\n' "${url}" >&2
        return 0
      fi
    else
      sleep 1
      "${opener}" "${url}" >/dev/null 2>&1 || true
      return 0
    fi
    sleep 0.5
    i=$((i + 1))
  done
  printf 'Warning: timed out waiting for %s before opening browser.\n' "${health}" >&2
}

copy_token=0
do_build=0
forward_args=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --copy-token)
      copy_token=1
      shift
      ;;
    --build)
      do_build=1
      shift
      ;;
    *)
      forward_args+=("$1")
      shift
      ;;
  esac
done

serving=0
asking_help=0
has_token_file=0
require_token=0
has_web_dir=0
has_host=0
has_port=0
has_allow_remote=0
has_allow_insecure=0
has_tls=0
want_open=0
port_val="8765"
token_file_host=""
OPENER_PID=""

if is_implicit_serve ${forward_args[@]+"${forward_args[@]}"}; then
  serving=1
  cmd_args=(serve ${forward_args[@]+"${forward_args[@]}"})
else
  cmd_args=(${forward_args[@]+"${forward_args[@]}"})
  if [[ "${#forward_args[@]}" -gt 0 && "${forward_args[0]}" == "serve" ]]; then
    serving=1
  fi
fi

# Inspect flags without altering user ordering.
idx=0
total="${#cmd_args[@]}"
while [[ "${idx}" -lt "${total}" ]]; do
  arg="${cmd_args[${idx}]}"
  next=""
  if [[ $((idx + 1)) -lt "${total}" ]]; then
    next="${cmd_args[$((idx + 1))]}"
  fi
  case "${arg}" in
    -h|--help|-V|--version) asking_help=1 ;;
    --require-token) require_token=1 ;;
    --token-file)
      has_token_file=1
      token_file_host="${next}"
      idx=$((idx + 1))
      ;;
    --token-file=*)
      has_token_file=1
      token_file_host="${arg#*=}"
      ;;
    --web-dir)
      has_web_dir=1
      idx=$((idx + 1))
      ;;
    --web-dir=*) has_web_dir=1 ;;
    --host)
      has_host=1
      idx=$((idx + 1))
      ;;
    --host=*) has_host=1 ;;
    --port)
      has_port=1
      port_val="${next}"
      idx=$((idx + 1))
      ;;
    --port=*)
      has_port=1
      port_val="${arg#*=}"
      ;;
    --allow-remote) has_allow_remote=1 ;;
    --allow-insecure-remote) has_allow_insecure=1 ;;
    --tls-cert)
      has_tls=1
      idx=$((idx + 1))
      ;;
    --tls-cert=*) has_tls=1 ;;
    --open) want_open=1 ;;
  esac
  idx=$((idx + 1))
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
      generated_token="$(generate_token)"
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

run_in_podman() {
  local image="${AGY_GUARD_RUST_IMAGE:-docker.io/library/rust:1.99.1-trixie}"
  local cache_vol="${AGY_GUARD_CARGO_VOLUME:-agy-guard-cargo-cache}"
  local jobs="${CARGO_BUILD_JOBS:-3}"
  local -a pod_flags=(
    --rm
    -v "${SCRIPT_DIR}:/workspace"
    -v "${cache_vol}:/usr/local/cargo/registry"
    -w /workspace
    -e "CARGO_BUILD_JOBS=${jobs}"
    -e AGY_GUARD_TOKEN
    -e AGY_GUARD_VIEWER_TOKEN
    -e AGY_GUARD_ENV
    -e AGY_GUARD_RATE_LIMIT
    -e AGY_GUARD_LOGIN_RATE_LIMIT
    -e AGY_GUARD_QUOTA_CACHE
  )
  if [[ -t 0 && -t 1 ]]; then
    pod_flags+=(-it)
  fi

  # Mount the final --token-file once (if readable on host) and rewrite host-only flags.
  local token_file_mounted=0
  if [[ -n "${token_file_host}" && -f "${token_file_host}" ]]; then
    local tf_abs
    tf_abs="$(cd "$(dirname "${token_file_host}")" && pwd)/$(basename "${token_file_host}")"
    pod_flags+=(-v "${tf_abs}:/run/secrets/agy-guard-token:ro")
    token_file_mounted=1
  fi

  local -a pod_args=()
  local i=0
  local n="${#cmd_args[@]}"
  while [[ "${i}" -lt "${n}" ]]; do
    local a="${cmd_args[${i}]}"
    case "${a}" in
      --open)
        i=$((i + 1))
        ;;
      --token-file)
        if [[ "${token_file_mounted}" -eq 1 ]]; then
          pod_args+=(--token-file /run/secrets/agy-guard-token)
        else
          pod_args+=("${a}")
          if [[ $((i + 1)) -lt "${n}" ]]; then
            pod_args+=("${cmd_args[$((i + 1))]}")
          fi
        fi
        i=$((i + 2))
        ;;
      --token-file=*)
        if [[ "${token_file_mounted}" -eq 1 ]]; then
          pod_args+=(--token-file=/run/secrets/agy-guard-token)
        else
          pod_args+=("${a}")
        fi
        i=$((i + 1))
        ;;
      *)
        pod_args+=("${a}")
        i=$((i + 1))
        ;;
    esac
  done

  if [[ "${serving}" -eq 1 && "${asking_help}" -eq 0 ]]; then
    if ! [[ "${port_val}" =~ ^[0-9]+$ ]] || [[ "${port_val}" -lt 1 || "${port_val}" -gt 65535 ]]; then
      printf 'Error: Podman mode requires --port between 1 and 65535 (got %q).\n' "${port_val}" >&2
      exit 2
    fi
    pod_flags+=(-p "127.0.0.1:${port_val}:${port_val}")
    if [[ "${has_host}" -eq 0 ]]; then
      pod_args+=(--host 0.0.0.0)
    fi
    if [[ "${has_port}" -eq 0 ]]; then
      pod_args+=(--port "${port_val}")
    fi
    if [[ "${has_allow_remote}" -eq 0 ]]; then
      pod_args+=(--allow-remote)
    fi
    if [[ "${has_allow_insecure}" -eq 0 && "${has_tls}" -eq 0 ]]; then
      pod_args+=(--allow-insecure-remote)
    fi
    if [[ "${has_web_dir}" -eq 0 ]]; then
      pod_args+=(--web-dir /workspace/dist)
    fi
  fi

  if [[ "${serving}" -eq 1 && "${asking_help}" -eq 0 && "${want_open}" -eq 1 ]]; then
    if [[ "${has_tls}" -eq 1 ]]; then
      printf 'Note: --open with TLS in Podman skipped; open https://127.0.0.1:%s manually.\n' "${port_val}" >&2
    else
      open_url_when_ready "${port_val}" &
      OPENER_PID="$!"
      trap 'if [[ -n "${OPENER_PID:-}" ]]; then kill "${OPENER_PID}" >/dev/null 2>&1 || true; fi' EXIT
    fi
  fi

  local build_flag="${do_build}"
  # shellcheck disable=SC2016
  local entry='export PATH="/usr/local/cargo/bin:$PATH"; if [ "${1}" = "1" ] || ! /workspace/target/release/agy-guard version >/dev/null 2>&1; then cargo build --release --bin agy-guard >&2; fi; shift; exec /workspace/target/release/agy-guard "$@"'

  if [[ -n "${OPENER_PID}" ]]; then
    local rc=0
    podman run ${pod_flags[@]+"${pod_flags[@]}"} "${image}" bash -c "${entry}" _ "${build_flag}" ${pod_args[@]+"${pod_args[@]}"} || rc=$?
    kill "${OPENER_PID}" >/dev/null 2>&1 || true
    OPENER_PID=""
    exit "${rc}"
  fi
  exec podman run ${pod_flags[@]+"${pod_flags[@]}"} "${image}" bash -c "${entry}" _ "${build_flag}" ${pod_args[@]+"${pod_args[@]}"}
}

if [[ "${AGY_GUARD_USE_PODMAN:-0}" == "1" ]]; then
  if ! command -v podman >/dev/null 2>&1; then
    printf 'Error: AGY_GUARD_USE_PODMAN=1 is set, but podman was not found.\n' >&2
    exit 1
  fi
  run_in_podman
fi

local_args=(${cmd_args[@]+"${cmd_args[@]}"})
if [[ "${serving}" -eq 1 && "${asking_help}" -eq 0 && "${has_web_dir}" -eq 0 && -f "${WEB_DIR}/index.html" ]]; then
  local_args+=(--web-dir "${WEB_DIR}")
fi

if [[ "${do_build}" -eq 1 ]]; then
  if command -v cargo >/dev/null 2>&1; then
    printf 'Building Rust release binary...\n' >&2
    cargo build --manifest-path "${SCRIPT_DIR}/Cargo.toml" --release --bin agy-guard >&2
  elif command -v podman >/dev/null 2>&1; then
    run_in_podman
  else
    printf 'Error: --build requested, but neither cargo nor podman was found.\n' >&2
    exit 1
  fi
fi

if is_binary_runnable "${RELEASE_BIN}"; then
  exec "${RELEASE_BIN}" ${local_args[@]+"${local_args[@]}"}
fi

if [[ "${do_build}" -eq 0 ]] && is_binary_runnable "${DEBUG_BIN}"; then
  exec "${DEBUG_BIN}" ${local_args[@]+"${local_args[@]}"}
fi

if [[ "${do_build}" -eq 0 ]] && command -v cargo >/dev/null 2>&1; then
  # If a release binary already exists but cannot run on this host (e.g., cross-OS ELF or host execution policy),
  # prefer Podman rather than rebuilding a binary the host still cannot execute.
  if [[ -x "${RELEASE_BIN}" ]] && command -v podman >/dev/null 2>&1; then
    printf 'Note: %s cannot execute on this host; falling back to Podman.\n' "${RELEASE_BIN}" >&2
    run_in_podman
  fi
  exec cargo run --manifest-path "${SCRIPT_DIR}/Cargo.toml" --release --bin agy-guard -- ${local_args[@]+"${local_args[@]}"}
fi

if command -v podman >/dev/null 2>&1; then
  printf 'Note: launching Rust edition via Podman (no runnable host binary).\n' >&2
  run_in_podman
fi

printf 'Error: no runnable agy-guard binary, cargo, or podman found.\n' >&2
exit 1
