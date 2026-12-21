#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tool_bin="${AIRED_TOOL_BIN:-${HOME}/.local/bin}"

mkdir -p "${tool_bin}"
python3 "${repo_root}/scripts/install-release-tools.py" \
    --lock "${repo_root}/tools.lock.json" \
    --destination "${tool_bin}"

"${tool_bin}/nuclei" -update-templates

if ! command -v nmap >/dev/null 2>&1; then
    echo "nmap is still required; install it with the operating-system package manager." >&2
fi

echo "Installed locked release tools in ${tool_bin}"
echo "Run 'make doctor' after ensuring that directory is in PATH."
