#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs the example: builds capsulectl from this checkout, then follows one MCP
# tools/call (main.go). It uses no network. GOPROXY=off makes any module the
# local Go module cache does not hold an error instead of a download; the
# first run on a new machine needs the modules once (go mod download, in
# ../../capsulectl and in this directory).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export GOPROXY=off GOFLAGS=-mod=readonly
(cd "$root/capsulectl" && go build -o "$work/bin/capsulectl" ./cmd/capsulectl)
(cd "$here" && go build -o "$work/bin/mcp-tool-call-go" .)
"$work/bin/mcp-tool-call-go" -capsulectl "$work/bin/capsulectl" -example "$here" -work "$work/run"
