#!/usr/bin/env bash
# Single-command launcher for the Antigravity Guard Python edition.
# Author: Professor Ash (ash@keyexchange.org)
# License: Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/run.sh" --python "$@"
