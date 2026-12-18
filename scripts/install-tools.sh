#!/usr/bin/env bash
set -euo pipefail

if ! command -v go >/dev/null 2>&1; then
    echo "Go is required. Install a current Go toolchain, then rerun this script." >&2
    exit 1
fi

tool_bin="${AIRED_TOOL_BIN:-${HOME}/.local/bin}"
mkdir -p "${tool_bin}"

export GOBIN="${tool_bin}"

go install github.com/projectdiscovery/httpx/cmd/httpx@v1.13.0
go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1
go install github.com/ffuf/ffuf/v2@v2.3.0

"${tool_bin}/nuclei" -update-templates

if ! command -v nmap >/dev/null 2>&1; then
    echo "nmap is still required; install it with the operating-system package manager." >&2
fi

echo "Installed Go tools in ${tool_bin}"
echo "Run 'make doctor' after ensuring that directory is in PATH."
