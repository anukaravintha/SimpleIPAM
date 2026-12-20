#!/usr/bin/env bash
set -Eeuo pipefail

# Keep a simple, stable installation entry point at the repository root.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
exec bash "${SCRIPT_DIR}/scripts/install.sh" "$@"
